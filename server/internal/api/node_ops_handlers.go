package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"sort"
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

type RemoteFSEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	IsLink  bool   `json:"is_link"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

func parseRemoteFSOutput(baseDir, raw string, showHidden bool) []RemoteFSEntry {
	entries := make([]RemoteFSEntry, 0, 64)
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) != 4 {
			continue
		}
		typ := strings.TrimSpace(parts[0])
		sizeVal, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		mtimeSec := strings.Split(strings.TrimSpace(parts[2]), ".")[0]
		mtUnix, _ := strconv.ParseInt(mtimeSec, 10, 64)
		name := strings.TrimSpace(parts[3])
		if name == "" || name == "." || name == ".." {
			continue
		}
		if !showHidden && strings.HasPrefix(name, ".") {
			continue
		}
		fullPath := path.Join(baseDir, name)
		if seen[fullPath] {
			continue
		}
		seen[fullPath] = true
		modStr := ""
		if mtUnix > 0 {
			modStr = time.Unix(mtUnix, 0).Local().Format("2006-01-02 15:04")
		}
		entries = append(entries, RemoteFSEntry{
			Name:    name,
			Path:    fullPath,
			IsDir:   typ == "d",
			IsLink:  typ == "l",
			Size:    sizeVal,
			ModTime: modStr,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries
}

// handleListNodeFS lists files and directories on a managed node (via WSS免密通道 or SSH密码/密钥)
// for the visual backup tree-transfer file picker.
func (s *Server) handleListNodeFS(c *gin.Context) {
	nodeID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "invalid node id"})
		return
	}
	var node model.Node
	if err := s.db.First(&node, nodeID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"ok": false, "error": "node not found"})
		return
	}

	var req struct {
		Path          string `json:"path"`
		ShowHidden    *bool  `json:"show_hidden"`
		Mode          string `json:"mode"` // "auto" (default: wss then ssh) | "agent" | "ssh"
		SSHHost       string `json:"ssh_host"`
		SSHPort       int    `json:"ssh_port"`
		SSHUser       string `json:"ssh_user"`
		SSHPassword   string `json:"ssh_password"`
		SSHPrivateKey string `json:"ssh_private_key"`
		SSHPassphrase string `json:"ssh_passphrase"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "参数格式错误"})
		return
	}

	dirPath := strings.TrimSpace(req.Path)
	if dirPath == "" {
		dirPath = "/"
	}
	if strings.ContainsRune(dirPath, '\x00') {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "非法路径"})
		return
	}
	dirPath = path.Clean(dirPath)
	if !strings.HasPrefix(dirPath, "/") {
		dirPath = "/" + dirPath
	}
	showHidden := true
	if req.ShowHidden != nil {
		showHidden = *req.ShowHidden
	}

	escapedDir := strings.ReplaceAll(dirPath, "'", "'\"'\"'")
	// Read-only listing: emit "type\tsize\tmtime\tname", treating symlink-to-dir as "d" when stat confirms directory
	listCmd := fmt.Sprintf(
		"if [ ! -d '%s' ]; then echo '__AEGISOPS_FS_ERR__:目录不存在或无访问权限'; exit 2; fi; "+
			"LC_ALL=C find '%s' -maxdepth 1 -mindepth 1 -printf '%%y\\t%%s\\t%%T@\\t%%f\\n' 2>/dev/null | head -n 500",
		escapedDir, escapedDir,
	)

	useSSH := strings.EqualFold(strings.TrimSpace(req.Mode), "ssh") ||
		strings.TrimSpace(req.SSHPassword) != "" ||
		strings.TrimSpace(req.SSHPrivateKey) != ""

	var rawOut string
	channel := "wss"

	if useSSH {
		channel = "ssh"
		client, _, addr, dialErr := dialNodeSSH(&node, sshDialParams{
			Host:       req.SSHHost,
			Port:       req.SSHPort,
			User:       req.SSHUser,
			Password:   req.SSHPassword,
			PrivateKey: req.SSHPrivateKey,
			Passphrase: req.SSHPassphrase,
		})
		if dialErr != nil {
			status := http.StatusBadGateway
			if addr == "" {
				status = http.StatusBadRequest
			}
			c.JSON(status, gin.H{"ok": false, "error": dialErr.Error()})
			return
		}
		defer client.Close()

		session, sessErr := client.NewSession()
		if sessErr != nil {
			c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": "创建 SSH 会话失败: " + sessErr.Error()})
			return
		}
		defer session.Close()

		var outBuf bytes.Buffer
		session.Stdout = &outBuf
		session.Stderr = &outBuf

		done := make(chan error, 1)
		go func() { done <- session.Run(listCmd) }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = session.Signal(ssh.SIGKILL)
			c.JSON(http.StatusGatewayTimeout, gin.H{"ok": false, "error": "SSH 读取目录超时（15 秒）"})
			return
		}
		rawOut = outBuf.String()
	} else {
		reqID := "fs_" + crypto.GenerateRandomToken(10)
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
			"command":    listCmd,
			"cwd":        "/",
		}) {
			c.JSON(http.StatusBadGateway, gin.H{
				"ok":        false,
				"need_ssh":  true,
				"error":     "节点 WSS 免密通道未在线，可点击上方「SSH 登录」使用密码或密钥浏览文件",
			})
			return
		}

		select {
		case rep := <-ch:
			rawOut = rep.Output
		case <-time.After(15 * time.Second):
			c.JSON(http.StatusGatewayTimeout, gin.H{
				"ok":       false,
				"need_ssh": true,
				"error":    "读取远程目录超时，可尝试切换「SSH 登录」方式浏览",
			})
			return
		}
	}

	if idx := strings.Index(rawOut, "__AEGISOPS_FS_ERR__:"); idx >= 0 {
		msg := strings.TrimSpace(rawOut[idx+len("__AEGISOPS_FS_ERR__:"):])
		if nl := strings.IndexByte(msg, '\n'); nl >= 0 {
			msg = strings.TrimSpace(msg[:nl])
		}
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": msg})
		return
	}

	entries := parseRemoteFSOutput(dirPath, rawOut, showHidden)
	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"path":    dirPath,
		"channel": channel,
		"entries": entries,
	})
}
