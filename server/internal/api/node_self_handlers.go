package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
)

func (s *Server) detectCenterHostIP() (ip string, hostLabel string) {
	if envIP := strings.TrimSpace(os.Getenv("OPS_CENTER_HOST_IP")); envIP != "" {
		return envIP, envIP
	}
	if s.cfg != nil && strings.TrimSpace(s.cfg.PublicBaseURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(s.cfg.PublicBaseURL)); err == nil {
			h := u.Hostname()
			if h != "" && h != "localhost" && h != "127.0.0.1" {
				hostLabel = h
				if parsed := net.ParseIP(h); parsed != nil {
					return parsed.String(), h
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", h); err == nil && len(addrs) > 0 {
					return addrs[0].String(), h
				}
			}
		}
	}
	// Fallback: outbound local IP
	if conn, err := net.DialTimeout("udp", "223.5.5.5:53", 1*time.Second); err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			return ua.IP.String(), hostLabel
		}
	}
	return "", hostLabel
}

func isBareMetalSystemdHost() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return false
	}
	if st, err := os.Stat("/run/systemd/system"); err == nil && st.IsDir() {
		return os.Geteuid() == 0
	}
	return false
}

// handleGetSelfHostStatus checks whether the center server itself is already enrolled & online as a monitored node.
func (s *Server) handleGetSelfHostStatus(c *gin.Context) {
	centerIP, hostLabel := s.detectCenterHostIP()
	bareMetal := isBareMetalSystemdHost()

	var node model.Node
	enrolled := false
	online := false
	var nodeID uint
	nodeName := ""

	if centerIP != "" {
		if err := s.db.Where("public_ip = ?", centerIP).First(&node).Error; err == nil {
			enrolled = true
			nodeID = node.ID
			nodeName = node.Name
			online = node.Status == "online" || node.ControlChannel == "ws"
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"center_ip":          centerIP,
		"center_host":        hostLabel,
		"enrolled":           enrolled,
		"node_id":            nodeID,
		"node_name":          nodeName,
		"node_online":        online,
		"can_direct_install": bareMetal,
	})
}

// handleEnrollSelfHost creates (or reuses) the center host node, issues a one-time registration command,
// and on bare-metal directly installs the monitor-only Agent locally without needing SSH credentials.
func (s *Server) handleEnrollSelfHost(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		Region   string `json:"region"`
		SSHPort  int    `json:"ssh_port"`
	}
	_ = c.ShouldBindJSON(&req)

	centerIP, hostLabel := s.detectCenterHostIP()
	if centerIP == "" {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "未能自动识别中心服务器公网 IP，请手动填写公网 IP 纳管"})
		return
	}

	var node model.Node
	created := false
	if err := s.db.Where("public_ip = ?", centerIP).First(&node).Error; err != nil {
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "中心主站"
		}
		provider := strings.TrimSpace(req.Provider)
		if provider == "" {
			provider = "其他云"
		}
		sshPort := req.SSHPort
		if sshPort <= 0 || sshPort > 65535 {
			sshPort = 22
		}
		node = model.Node{
			Name:      name,
			Provider:  provider,
			Region:    strings.TrimSpace(req.Region),
			RoleTag:   "中心端本机",
			PublicIP:  centerIP,
			PrivateIP: "待上报",
			SSHPort:   sshPort,
			Status:    "pending",
			OSInfo:    "等待本机 Agent 首次心跳上报",
		}
		if err := s.db.Create(&node).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"ok": false, "error": "创建本机节点记录失败: " + err.Error()})
			return
		}
		created = true
	}

	rawRegToken, expiresAt, err := s.issueRegistrationToken(node.ID, 15*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"ok": false, "error": "签发本机一次性注册凭据失败"})
		return
	}

	baseURL := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	selfSigned, certPEM := s.centerCertIsSelfSigned()
	installCmd := fmt.Sprintf(
		"curl -fsSL %s/deploy/install-agent.sh | sudo bash -s -- --server %s --register-token %s",
		baseURL, baseURL, rawRegToken,
	)

	// If running directly on a bare-metal systemd host as root, execute install locally with zero SSH required!
	if isBareMetalSystemdHost() {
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
		script.WriteString(fmt.Sprintf(
			"curl -fsSL %s%s/deploy/install-agent.sh | bash -s -- --server %s --register-token %s%s\n",
			curlExtra, baseURL, baseURL, rawRegToken, agentExtra,
		))

		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "-c", script.String())
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		runErr := cmd.Run()
		output := outBuf.String()
		if len(output) > 8192 {
			output = output[len(output)-8192:]
		}
		if runErr == nil {
			s.db.Create(&model.AuditLog{
				Actor:    user.Username,
				Action:   "node_enroll_self",
				Target:   node.Name,
				ClientIP: s.clientIP(c),
				Detail:   fmt.Sprintf("裸机一键纳管中心端本机（%s，无需 SSH）并安装 Agent 成功", centerIP),
			})
			c.JSON(http.StatusOK, gin.H{
				"ok":               true,
				"installed":        true,
				"created":          created,
				"node_id":          node.ID,
				"center_ip":        centerIP,
				"center_host":      hostLabel,
				"message":          fmt.Sprintf("已自动在中心端本机 (%s) 完成监控 Agent 安装并接入监控", centerIP),
				"output":           output,
				"install_cmd":      installCmd,
				"expires_at":       expiresAt.Format(time.RFC3339),
			})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ok":          true,
			"installed":   false,
			"created":     created,
			"node_id":     node.ID,
			"center_ip":   centerIP,
			"center_host": hostLabel,
			"message":     "已创建本机节点记录，但自动本地安装未完成，可复制下方命令在服务器执行或使用 SSH 一键安装",
			"error":       runErr.Error(),
			"output":      output,
			"install_cmd": installCmd,
			"expires_at":  expiresAt.Format(time.RFC3339),
		})
		return
	}

	// Docker deployment: container cannot directly run host systemd, so return node_id + 1-click install command
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "node_enroll_self",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("一键纳管中心端本机（%s，Docker 容器模式），已签发 15 分钟一次性注册命令", centerIP),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"installed":   false,
		"created":     created,
		"node_id":     node.ID,
		"center_ip":   centerIP,
		"center_host": hostLabel,
		"message":     fmt.Sprintf("已自动纳管中心端本机 (%s)，可复制下方单行命令在本机终端执行，或点击「用本机 SSH 密码/密钥一键安装」", centerIP),
		"install_cmd": installCmd,
		"expires_at":  expiresAt.Format(time.RFC3339),
	})
}
