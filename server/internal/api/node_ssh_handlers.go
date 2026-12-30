package api

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
)

func (s *Server) handleUpdateNode(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}

	var req struct {
		Name       string `json:"name"`
		Provider   string `json:"provider"`
		Region     string `json:"region"`
		RoleTag    string `json:"role_tag"`
		PublicIP   string `json:"public_ip"`
		PrivateIP  string `json:"private_ip"`
		SSHPort    int    `json:"ssh_port"`
		GitSSHPort int    `json:"git_ssh_port"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式无效: " + err.Error()})
		return
	}

	updates := map[string]any{}
	if v := strings.TrimSpace(req.Name); v != "" {
		updates["name"] = v
	}
	if v := strings.TrimSpace(req.Provider); v != "" {
		updates["provider"] = v
	}
	if req.Region != "" {
		updates["region"] = strings.TrimSpace(req.Region)
	}
	if req.RoleTag != "" {
		updates["role_tag"] = strings.TrimSpace(req.RoleTag)
	}
	if v := strings.TrimSpace(req.PublicIP); v != "" {
		updates["public_ip"] = v
	}
	if req.PrivateIP != "" {
		updates["private_ip"] = strings.TrimSpace(req.PrivateIP)
	}
	if req.SSHPort > 0 && req.SSHPort <= 65535 {
		updates["ssh_port"] = req.SSHPort
	}
	if req.GitSSHPort >= 0 && req.GitSSHPort <= 65535 {
		updates["git_ssh_port"] = req.GitSSHPort
	}

	if len(updates) > 0 {
		if err := s.db.Model(&node).Updates(updates).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "更新节点信息失败: " + err.Error()})
			return
		}
		_ = s.db.First(&node, node.ID).Error
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "node_update",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("更新节点 #%d 信息（别名=%s，厂商=%s，IP=%s，SSH=%d）", node.ID, node.Name, node.Provider, node.PublicIP, node.SSHPort),
	})

	node.Token = ""
	c.JSON(http.StatusOK, node)
}

func (s *Server) centerCertIsSelfSigned() (bool, []byte) {
	if s.cfg == nil || strings.TrimSpace(s.cfg.SSLDir) == "" {
		return false, nil
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.SSLDir, "server.crt"))
	if err != nil || len(raw) == 0 {
		return false, nil
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false, nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, nil
	}
	return cert.Subject.String() == cert.Issuer.String(), raw
}

func (s *Server) handleSSHInstallNodeAgent(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"ok": false, "error": "节点不存在"})
		return
	}

	var req struct {
		SSHHost       string `json:"ssh_host"`
		SSHPort       int    `json:"ssh_port"`
		SSHUser       string `json:"ssh_user"`
		SSHPassword   string `json:"ssh_password"`
		SSHPrivateKey string `json:"ssh_private_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请求参数无效"})
		return
	}

	host := strings.TrimSpace(req.SSHHost)
	if host == "" {
		host = strings.TrimSpace(node.PublicIP)
	}
	if host == "" {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写目标服务器 SSH IP 或域名"})
		return
	}
	port := req.SSHPort
	if port <= 0 || port > 65535 {
		if node.SSHPort > 0 {
			port = node.SSHPort
		} else {
			port = 22
		}
	}
	sshUser := strings.TrimSpace(req.SSHUser)
	if sshUser == "" {
		sshUser = "root"
	}

	var authMethods []ssh.AuthMethod
	if keyPEM := strings.TrimSpace(req.SSHPrivateKey); keyPEM != "" {
		signer, err := ssh.ParsePrivateKey([]byte(keyPEM))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "SSH 私钥解析失败，请确认私钥格式正确且未加密: " + err.Error()})
			return
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if req.SSHPassword != "" {
		pw := req.SSHPassword
		authMethods = append(authMethods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = pw
				}
				return ans, nil
			}),
		)
	}
	if len(authMethods) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写 SSH 登录密码或私钥（仅用于本次一次性远程安装，绝不落库保存）"})
		return
	}

	sshCfg := &ssh.ClientConfig{
		User:            sshUser,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Explicit user-initiated one-shot onboarding
		Timeout:         12 * time.Second,
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	client, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": fmt.Sprintf("SSH 连接 %s@%s 失败: %v", sshUser, addr, err)})
		return
	}
	defer client.Close()

	// Issue a fresh 15-minute one-time registration token for this node
	rawRegToken, _, err := s.issueRegistrationToken(node.ID, 15*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"ok": false, "error": "签发一次性注册凭据失败"})
		return
	}

	baseURL := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	selfSigned, certPEM := s.centerCertIsSelfSigned()

	var script strings.Builder
	script.WriteString("set -e\n")
	curlExtra := ""
	agentExtra := ""
	if selfSigned && len(certPEM) > 0 {
		b64 := base64.StdEncoding.EncodeToString(certPEM)
		script.WriteString(fmt.Sprintf("printf '%%s' '%s' | base64 -d > /tmp/aegisops-center-ca.crt\n", b64))
		curlExtra = "--cacert /tmp/aegisops-center-ca.crt "
		agentExtra = " --ca-cert /tmp/aegisops-center-ca.crt"
	}
	sudoPrefix := ""
	if sshUser != "root" {
		sudoPrefix = "sudo -n "
	}
	script.WriteString(fmt.Sprintf(
		"curl -fsSL %s%s/deploy/install-agent.sh | %sbash -s -- --server %s --register-token %s%s\n",
		curlExtra, baseURL, sudoPrefix, baseURL, rawRegToken, agentExtra,
	))

	session, err := client.NewSession()
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": "创建 SSH 会话失败: " + err.Error()})
		return
	}
	defer session.Close()

	var outBuf bytes.Buffer
	session.Stdout = &outBuf
	session.Stderr = &outBuf

	done := make(chan error, 1)
	go func() {
		done <- session.Run(script.String())
	}()

	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(90 * time.Second):
		_ = session.Signal(ssh.SIGKILL)
		runErr = fmt.Errorf("远程安装超时（90秒）")
	}

	output := outBuf.String()
	if len(output) > 8192 {
		output = output[len(output)-8192:]
	}

	if runErr != nil {
		s.db.Create(&model.AuditLog{
			Actor:    user.Username,
			Action:   "node_ssh_install_failed",
			Target:   node.Name,
			ClientIP: s.clientIP(c),
			Detail:   fmt.Sprintf("通过 SSH (%s@%s) 自动安装 Agent 失败: %v（密码已脱敏未保存）", sshUser, addr, runErr),
		})
		c.JSON(http.StatusBadGateway, gin.H{
			"ok":     false,
			"error":  fmt.Sprintf("远程安装执行失败: %v", runErr),
			"output": output,
		})
		return
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "node_ssh_install",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("通过 SSH (%s@%s) 自动安装并注册节点 %s Agent 成功（密码仅内存使用未落库）", sshUser, addr, node.Name),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"message": fmt.Sprintf("已通过 SSH 在 %s 上自动完成 Agent 安装并接入监控", addr),
		"output":  output,
	})
}
