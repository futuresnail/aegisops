package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
)

type nginxGateReply struct {
	RequestID      string `json:"request_id"`
	OK             bool   `json:"ok"`
	Error          string `json:"error"`
	NginxSitesJSON string `json:"nginx_sites_json"`
}

type terminalExecReply struct {
	RequestID string `json:"request_id"`
	Output    string `json:"output"`
	Cwd       string `json:"cwd"`
	ExitCode  int    `json:"exit_code"`
}

var (
	nodeOpsMu       sync.Mutex
	nginxGateWaiter = make(map[string]chan nginxGateReply)
	terminalWaiter  = make(map[string]chan terminalExecReply)
)

func (s *Server) resolveNginxGateResult(nodeID uint, payload json.RawMessage) {
	var rep nginxGateReply
	if err := json.Unmarshal(payload, &rep); err != nil || rep.RequestID == "" {
		return
	}
	if strings.TrimSpace(rep.NginxSitesJSON) != "" {
		_ = s.db.Model(&model.Node{}).Where("id = ?", nodeID).Update("nginx_sites_json", rep.NginxSitesJSON).Error
	}
	nodeOpsMu.Lock()
	ch, ok := nginxGateWaiter[rep.RequestID]
	delete(nginxGateWaiter, rep.RequestID)
	nodeOpsMu.Unlock()
	if ok {
		select {
		case ch <- rep:
		default:
		}
	}
}

func (s *Server) resolveTerminalOutput(payload json.RawMessage) {
	var rep terminalExecReply
	if err := json.Unmarshal(payload, &rep); err != nil || rep.RequestID == "" {
		return
	}
	nodeOpsMu.Lock()
	ch, ok := terminalWaiter[rep.RequestID]
	delete(terminalWaiter, rep.RequestID)
	nodeOpsMu.Unlock()
	if ok {
		select {
		case ch <- rep:
		default:
		}
	}
}

func (s *Server) handleToggleNginxGate(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"ok": false, "error": "节点不存在"})
		return
	}

	var req struct {
		ConfPath string `json:"conf_path" binding:"required"`
		Service  string `json:"service"`
		Enable   bool   `json:"enable"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "参数不完整"})
		return
	}
	svc := strings.ToLower(strings.TrimSpace(req.Service))
	if svc == "" {
		svc = "git"
	}

	reqID := "ng_" + crypto.GenerateRandomToken(10)
	ch := make(chan nginxGateReply, 1)
	nodeOpsMu.Lock()
	nginxGateWaiter[reqID] = ch
	nodeOpsMu.Unlock()
	defer func() {
		nodeOpsMu.Lock()
		delete(nginxGateWaiter, reqID)
		nodeOpsMu.Unlock()
	}()

	if !s.hub.SendToNode(node.ID, "toggle_nginx_gate", map[string]any{
		"request_id": reqID,
		"conf_path":  req.ConfPath,
		"service":    svc,
		"enable":     req.Enable,
	}) {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": "节点 WSS 控制通道未连接，请确认 Agent 在线并已升级至最新版"})
		return
	}

	select {
	case rep := <-ch:
		actionText := "关闭"
		if req.Enable {
			actionText = "开启"
		}
		s.db.Create(&model.AuditLog{
			Actor:    user.Username,
			Action:   "nginx_gate_toggle",
			Target:   fmt.Sprintf("%s (%s)", node.Name, req.ConfPath),
			ClientIP: s.clientIP(c),
			Detail:   fmt.Sprintf("%s Nginx 444 隐身门禁（服务=%s，结果=%v %s）", actionText, svc, rep.OK, rep.Error),
		})
		if !rep.OK {
			c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": rep.Error, "nginx_sites_json": rep.NginxSitesJSON})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ok":               true,
			"message":          fmt.Sprintf("已%s该站点 Nginx 444 隐身门禁并重载生效", actionText),
			"nginx_sites_json": rep.NginxSitesJSON,
		})
	case <-time.After(20 * time.Second):
		c.JSON(http.StatusGatewayTimeout, gin.H{"ok": false, "error": "等待节点执行超时（请确认该节点已升级至最新版 Agent）"})
	}
}

func (s *Server) handleExecNodeTerminal(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"ok": false, "error": "节点不存在"})
		return
	}

	var req struct {
		Command       string `json:"command" binding:"required"`
		Cwd           string `json:"cwd"`
		Mode          string `json:"mode"` // "agent" (default) | "ssh"
		SSHHost       string `json:"ssh_host"`
		SSHPort       int    `json:"ssh_port"`
		SSHUser       string `json:"ssh_user"`
		SSHPassword   string `json:"ssh_password"`
		SSHPrivateKey string `json:"ssh_private_key"`
		SSHPassphrase string `json:"ssh_passphrase"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Command) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请输入要执行的命令"})
		return
	}

	if strings.EqualFold(strings.TrimSpace(req.Mode), "ssh") {
		client, sshUser, addr, err := dialNodeSSH(&node, sshDialParams{
			Host:       req.SSHHost,
			Port:       req.SSHPort,
			User:       req.SSHUser,
			Password:   req.SSHPassword,
			PrivateKey: req.SSHPrivateKey,
			Passphrase: req.SSHPassphrase,
		})
		if err != nil {
			status := http.StatusBadGateway
			if addr == "" {
				status = http.StatusBadRequest
			}
			c.JSON(status, gin.H{"ok": false, "error": err.Error()})
			return
		}
		defer client.Close()

		session, err := client.NewSession()
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": "创建 SSH 会话失败: " + err.Error()})
			return
		}
		defer session.Close()

		cwd := strings.TrimSpace(req.Cwd)
		if cwd == "" {
			cwd = "/root"
		}
		escapedCwd := strings.ReplaceAll(cwd, "'", "'\"'\"'")
		wrapped := fmt.Sprintf(
			"cd '%s' 2>/dev/null || true\n%s\n__aegisops_ec=$?\nprintf '\\n__AEGISOPS_CWD__:%%s\\n' \"$PWD\"\nexit $__aegisops_ec\n",
			escapedCwd, req.Command,
		)

		var outBuf bytes.Buffer
		session.Stdout = &outBuf
		session.Stderr = &outBuf

		done := make(chan error, 1)
		go func() {
			done <- session.Run(wrapped)
		}()

		var runErr error
		select {
		case runErr = <-done:
		case <-time.After(30 * time.Second):
			_ = session.Signal(ssh.SIGKILL)
			runErr = fmt.Errorf("命令执行超时（30秒）")
		}

		exitCode := 0
		if runErr != nil {
			if ee, ok := runErr.(*ssh.ExitError); ok {
				exitCode = ee.ExitStatus()
			} else {
				exitCode = 1
			}
		}

		rawOut := outBuf.String()
		newCwd := cwd
		if idx := strings.LastIndex(rawOut, "\n__AEGISOPS_CWD__:"); idx >= 0 {
			tail := strings.TrimSpace(rawOut[idx+len("\n__AEGISOPS_CWD__:"):])
			if nl := strings.IndexByte(tail, '\n'); nl >= 0 {
				tail = strings.TrimSpace(tail[:nl])
			}
			if tail != "" {
				newCwd = tail
			}
			rawOut = rawOut[:idx]
		}
		if len(rawOut) > 32768 {
			rawOut = rawOut[len(rawOut)-32768:]
		}
		if runErr != nil && exitCode == 1 && strings.Contains(runErr.Error(), "超时") {
			if rawOut != "" {
				rawOut += "\n"
			}
			rawOut += runErr.Error()
		}

		cmdSummary := strings.TrimSpace(req.Command)
		if len(cmdSummary) > 120 {
			cmdSummary = cmdSummary[:120] + "..."
		}
		authKind := "密码"
		if strings.TrimSpace(req.SSHPrivateKey) != "" {
			authKind = "密钥文件"
		}
		s.db.Create(&model.AuditLog{
			Actor:    user.Username,
			Action:   "node_terminal_ssh_exec",
			Target:   node.Name,
			ClientIP: s.clientIP(c),
			Detail:   fmt.Sprintf("通过 SSH 直连（%s@%s，%s，exit=%d）执行命令: %s", sshUser, addr, authKind, exitCode, cmdSummary),
		})

		c.JSON(http.StatusOK, gin.H{
			"ok":        true,
			"output":    rawOut,
			"cwd":       newCwd,
			"exit_code": exitCode,
			"channel":   "ssh",
		})
		return
	}

	reqID := "term_" + crypto.GenerateRandomToken(10)
	ch := make(chan terminalExecReply, 1)
	nodeOpsMu.Lock()
	terminalWaiter[reqID] = ch
	nodeOpsMu.Unlock()
	defer func() {
		nodeOpsMu.Lock()
		delete(terminalWaiter, reqID)
		nodeOpsMu.Unlock()
	}()

	if !s.hub.SendToNode(node.ID, "exec_terminal", map[string]any{
		"request_id": reqID,
		"command":    req.Command,
		"cwd":        req.Cwd,
	}) {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": "节点 WSS 控制通道未连接，无法执行虚拟终端命令"})
		return
	}

	select {
	case rep := <-ch:
		cmdSummary := strings.TrimSpace(req.Command)
		if len(cmdSummary) > 120 {
			cmdSummary = cmdSummary[:120] + "..."
		}
		s.db.Create(&model.AuditLog{
			Actor:    user.Username,
			Action:   "node_terminal_exec",
			Target:   node.Name,
			ClientIP: s.clientIP(c),
			Detail:   fmt.Sprintf("通过虚拟终端在节点 %s 执行命令（exit=%d）: %s", node.Name, rep.ExitCode, cmdSummary),
		})
		c.JSON(http.StatusOK, gin.H{
			"ok":        true,
			"output":    rep.Output,
			"cwd":       rep.Cwd,
			"exit_code": rep.ExitCode,
		})
	case <-time.After(35 * time.Second):
		c.JSON(http.StatusGatewayTimeout, gin.H{"ok": false, "error": "虚拟终端执行超时（请确认该节点已升级至最新版 Agent）"})
	}
}
