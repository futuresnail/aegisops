package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

var terminalWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  8192,
	WriteBufferSize: 16384,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type terminalWSClientMsg struct {
	Type          string `json:"type"` // "auth" | "input" | "resize" | "ping"
	Token         string `json:"token,omitempty"`
	SSHHost       string `json:"ssh_host,omitempty"`
	SSHPort       int    `json:"ssh_port,omitempty"`
	SSHUser       string `json:"ssh_user,omitempty"`
	SSHPassword   string `json:"ssh_password,omitempty"`
	SSHPrivateKey string `json:"ssh_private_key,omitempty"`
	SSHPassphrase string `json:"ssh_passphrase,omitempty"`
	Data          string `json:"data,omitempty"`
	Cols          int    `json:"cols,omitempty"`
	Rows          int    `json:"rows,omitempty"`
}

func (s *Server) authenticateAdminJWT(tokenStr string) (*model.User, error) {
	tokenStr = strings.TrimSpace(strings.TrimPrefix(tokenStr, "Bearer "))
	if tokenStr == "" {
		return nil, fmt.Errorf("缺少登录凭据，请重新登录后再试")
	}
	tok, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		return []byte(s.cfg.JWTSecret), nil
	})
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("登录会话已失效，请刷新页面重新登录")
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("登录凭据格式无效")
	}
	mfaOK, _ := claims["mfa"].(bool)
	smsOK, _ := claims["sms"].(bool)
	if !mfaOK || !smsOK {
		return nil, fmt.Errorf("未完成多因子安全认证")
	}
	uidFloat, ok := claims["uid"].(float64)
	if !ok {
		return nil, fmt.Errorf("无效的用户标识")
	}
	var user model.User
	if err := s.db.First(&user, uint(uidFloat)).Error; err != nil || !user.Active {
		return nil, fmt.Errorf("账号不存在或已停用")
	}
	if tverRaw, ok := claims["tver"].(float64); ok {
		if int(tverRaw) != user.TokenVersion {
			return nil, fmt.Errorf("登录会话已失效，请重新登录")
		}
	} else if user.TokenVersion > 1 {
		return nil, fmt.Errorf("登录会话已失效，请重新登录")
	}
	if user.Role != "admin" {
		return nil, fmt.Errorf("需要管理员权限")
	}
	return &user, nil
}

// handleNodeTerminalWS upgrades to WebSocket and bridges a full interactive SSH PTY (xterm-256color)
// supporting password, private key file, passphrase, ANSI colors, Tab completion, Ctrl+C, vim/top, and resize.
func (s *Server) handleNodeTerminalWS(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}

	ws, err := terminalWSUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	var writeMu sync.Mutex
	sendJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return ws.WriteJSON(v)
	}
	sendBin := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return ws.WriteMessage(websocket.BinaryMessage, b)
	}

	// Step 1: Wait for auth + SSH credential frame (never sent in URL query string)
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, rawInit, err := ws.ReadMessage()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "终端握手超时，请重试"})
		return
	}
	var initMsg terminalWSClientMsg
	if err := json.Unmarshal(rawInit, &initMsg); err != nil || initMsg.Type != "auth" {
		_ = sendJSON(map[string]any{"type": "error", "message": "无效的终端认证请求"})
		return
	}

	user, err := s.authenticateAdminJWT(initMsg.Token)
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": err.Error()})
		return
	}

	client, sshUser, addr, err := dialNodeSSH(&node, sshDialParams{
		Host:       initMsg.SSHHost,
		Port:       initMsg.SSHPort,
		User:       initMsg.SSHUser,
		Password:   initMsg.SSHPassword,
		PrivateKey: initMsg.SSHPrivateKey,
		Passphrase: initMsg.SSHPassphrase,
	})
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": err.Error()})
		return
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "创建 SSH PTY 会话失败: " + err.Error()})
		return
	}
	defer session.Close()

	cols := initMsg.Cols
	if cols <= 0 || cols > 500 {
		cols = 120
	}
	rows := initMsg.Rows
	if rows <= 0 || rows > 200 {
		rows = 32
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "申请 PTY 终端失败: " + err.Error()})
		return
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "打开终端输入通道失败: " + err.Error()})
		return
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "打开终端输出通道失败: " + err.Error()})
		return
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "打开终端错误通道失败: " + err.Error()})
		return
	}

	if err := session.Shell(); err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "启动远程 Shell 失败: " + err.Error()})
		return
	}

	authKind := "密码"
	if strings.TrimSpace(initMsg.SSHPrivateKey) != "" {
		authKind = "密钥文件"
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "node_terminal_pty_open",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("建立交互式 Web SSH PTY 会话（%s@%s，认证=%s，凭据仅内存使用未落库）", sshUser, addr, authKind),
	})

	_ = sendJSON(map[string]any{
		"type": "ready",
		"host": fmt.Sprintf("%s@%s", sshUser, addr),
		"auth": authKind,
	})

	// Clear read deadline for interactive session
	_ = ws.SetReadDeadline(time.Time{})

	done := make(chan struct{})
	var closeOnce sync.Once
	finish := func() {
		closeOnce.Do(func() {
			close(done)
			_ = stdin.Close()
			_ = session.Close()
			_ = client.Close()
		})
	}

	pipeOut := func(r io.Reader) {
		buf := make([]byte, 8192)
		for {
			n, readErr := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if err := sendBin(chunk); err != nil {
					finish()
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	}

	var outWG sync.WaitGroup
	outWG.Add(2)
	go func() {
		defer outWG.Done()
		pipeOut(stdout)
	}()
	go func() {
		defer outWG.Done()
		pipeOut(stderr)
	}()

	// Notify client when remote shell exits cleanly (e.g. user typed `exit`)
	go func() {
		_ = session.Wait()
		outWG.Wait()
		_ = sendJSON(map[string]any{"type": "closed", "message": "远程 Shell 会话已退出"})
		finish()
		_ = ws.Close()
	}()

	// Read WebSocket frames from browser (input / resize / ping)
	for {
		mt, raw, err := ws.ReadMessage()
		if err != nil {
			break
		}
		if mt == websocket.BinaryMessage {
			if _, werr := stdin.Write(raw); werr != nil {
				break
			}
			continue
		}
		var msg terminalWSClientMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "input":
			if msg.Data != "" {
				if _, werr := stdin.Write([]byte(msg.Data)); werr != nil {
					finish()
					return
				}
			}
		case "resize":
			if msg.Cols > 0 && msg.Rows > 0 && msg.Cols <= 500 && msg.Rows <= 200 {
				_ = session.WindowChange(msg.Rows, msg.Cols)
			}
		case "ping":
			_ = sendJSON(map[string]any{"type": "pong"})
		}
	}

	finish()
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "node_terminal_pty_close",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("关闭交互式 Web SSH PTY 会话（%s@%s）", sshUser, addr),
	})
}
