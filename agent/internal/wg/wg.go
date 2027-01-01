package wg

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const InterfaceName = "wg0"

type PeerSpec struct {
	PublicKey  string `json:"public_key"`
	VirtualIP  string `json:"virtual_ip"`
	AllowedIPs string `json:"allowed_ips"`
	Endpoint   string `json:"endpoint,omitempty"`
}

type NodeConfig struct {
	Enabled           bool       `json:"enabled"`
	Role              string     `json:"role"` // direct | hub
	ListenPort        int        `json:"listen_port"`
	VirtualIP         string     `json:"virtual_ip"`
	PrivateKey        string     `json:"private_key,omitempty"`
	Peers             []PeerSpec `json:"peers,omitempty"`
	AllowedVirtualIPs []string   `json:"allowed_virtual_ips,omitempty"`
}

type Manager struct {
	mu      sync.Mutex
	confDir string
}

func New(confDir string) *Manager {
	if strings.TrimSpace(confDir) == "" {
		confDir = "/var/lib/ops-agent"
	}
	return &Manager{confDir: confDir}
}

// Apply reconciles the Linux kernel wg0 interface with the center-pushed NodeConfig.
// - Never breaks firewall sync if wireguard-tools is missing; returns a friendly hint instead.
// - Only enables net.ipv4.ip_forward=1 when Role == "hub" (zero kernel pollution in direct mode).
func (m *Manager) Apply(cfg *NodeConfig) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if runtime.GOOS != "linux" {
		if cfg != nil && cfg.Enabled {
			return "非 Linux 宿主机，跳过 wg0 虚拟网卡配置", nil
		}
		return "", nil
	}

	if cfg == nil || !cfg.Enabled {
		// Cleanly tear down wg0 if it exists
		if _, err := exec.LookPath("ip"); err == nil {
			if exec.Command("ip", "link", "show", InterfaceName).Run() == nil {
				_ = exec.Command("ip", "link", "set", "down", "dev", InterfaceName).Run()
				_ = exec.Command("ip", "link", "delete", "dev", InterfaceName).Run()
				log.Printf("[WG] torn down %s interface", InterfaceName)
				return "已关闭并清理 wg0 虚拟网卡", nil
			}
		}
		return "", nil
	}

	autoInstalled := false
	if _, err := exec.LookPath("wg"); err != nil {
		log.Printf("[WG] wg binary not found, attempting automatic installation of wireguard-tools...")
		if installErr := autoInstallWireGuardTools(); installErr != nil {
			return "", fmt.Errorf("自动安装 wireguard-tools 失败: %v（请检查宿主机软件源网络）", installErr)
		}
		if _, err2 := exec.LookPath("wg"); err2 != nil {
			return "", fmt.Errorf("已尝试自动安装 wireguard-tools 但仍未找到 wg 命令，请手动检查软件源")
		}
		autoInstalled = true
		log.Printf("[WG] wireguard-tools auto-installed successfully")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return "", fmt.Errorf("未检测到 iproute2 (ip 命令)")
	}

	port := cfg.ListenPort
	if port <= 0 {
		port = 443
	}
	vip := strings.TrimSpace(cfg.VirtualIP)
	priv := strings.TrimSpace(cfg.PrivateKey)
	if vip == "" || priv == "" {
		return "", fmt.Errorf("WireGuard 配置不完整（缺少虚拟 IP 或私钥）")
	}

	// 1. Ensure wg0 device exists (try loading kernel module if needed)
	if exec.Command("ip", "link", "show", InterfaceName).Run() != nil {
		if out, err := exec.Command("ip", "link", "add", "dev", InterfaceName, "type", "wireguard").CombinedOutput(); err != nil {
			_ = exec.Command("modprobe", "wireguard").Run()
			if out2, err2 := exec.Command("ip", "link", "add", "dev", InterfaceName, "type", "wireguard").CombinedOutput(); err2 != nil {
				return "", fmt.Errorf("创建 wg0 虚拟网卡失败（请确认内核支持 WireGuard）: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
			}
		}
	}

	// 2. Write restricted 0600 wg-quick-free config for `wg setconf wg0`
	if err := os.MkdirAll(m.confDir, 0o700); err != nil {
		return "", fmt.Errorf("创建 wg 配置目录失败: %w", err)
	}
	confPath := fmt.Sprintf("%s/%s.conf", strings.TrimRight(m.confDir, "/"), InterfaceName)
	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString(fmt.Sprintf("PrivateKey = %s\n", priv))
	sb.WriteString(fmt.Sprintf("ListenPort = %d\n", port))
	for _, p := range cfg.Peers {
		pub := strings.TrimSpace(p.PublicKey)
		allowed := strings.TrimSpace(p.AllowedIPs)
		if pub == "" || allowed == "" {
			continue
		}
		sb.WriteString("\n[Peer]\n")
		sb.WriteString(fmt.Sprintf("PublicKey = %s\n", pub))
		sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", allowed))
		if ep := strings.TrimSpace(p.Endpoint); ep != "" {
			sb.WriteString(fmt.Sprintf("Endpoint = %s\n", ep))
			sb.WriteString("PersistentKeepalive = 25\n")
		}
	}
	if err := os.WriteFile(confPath, []byte(sb.String()), 0o600); err != nil {
		return "", fmt.Errorf("写入 %s 失败: %w", confPath, err)
	}

	// 3. Atomically apply WireGuard peers & listen port without dropping existing handshakes
	if out, err := exec.Command("wg", "setconf", InterfaceName, confPath).CombinedOutput(); err != nil {
		return "", fmt.Errorf("wg setconf 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 4. Configure virtual IPv4 address (10.99.0.x/24) & bring interface UP
	_ = exec.Command("ip", "address", "replace", vip+"/24", "dev", InterfaceName).Run()
	_ = exec.Command("ip", "link", "set", "mtu", "1380", "dev", InterfaceName).Run()
	if out, err := exec.Command("ip", "link", "set", "up", "dev", InterfaceName).CombinedOutput(); err != nil {
		return "", fmt.Errorf("启动 wg0 网卡失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 5. Only enable IPv4 forwarding when node is explicitly configured as a centralized Hub relay
	if strings.ToLower(strings.TrimSpace(cfg.Role)) == "hub" {
		_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()
		_ = exec.Command("iptables", "-C", "FORWARD", "-i", InterfaceName, "-o", InterfaceName, "-j", "ACCEPT").Run()
		if exec.Command("iptables", "-C", "FORWARD", "-i", InterfaceName, "-o", InterfaceName, "-j", "ACCEPT").Run() != nil {
			_ = exec.Command("iptables", "-I", "FORWARD", "1", "-i", InterfaceName, "-o", InterfaceName, "-j", "ACCEPT").Run()
		}
	}

	note := fmt.Sprintf("wg0 已就绪 (%s, UDP %d, peers=%d, active_vip=%d)", vip, port, len(cfg.Peers), len(cfg.AllowedVirtualIPs))
	if autoInstalled {
		note = "已自动安装 wireguard-tools 且 " + note
	}
	log.Printf("[WG] %s", note)
	return note, nil
}

// autoInstallWireGuardTools detects the host Linux package manager and installs wireguard-tools silently.
func autoInstallWireGuardTools() error {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	run := func(name string, env []string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		if len(env) > 0 {
			cmd.Env = append(os.Environ(), env...)
		}
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	if _, err := exec.LookPath("dnf"); err == nil {
		if out, err := run("dnf", nil, "install", "-y", "wireguard-tools"); err == nil {
			return nil
		} else {
			// Some RHEL/OpenCloudOS images need epel-release first
			_, _ = run("dnf", nil, "install", "-y", "epel-release")
			if out2, err2 := run("dnf", nil, "install", "-y", "wireguard-tools"); err2 == nil {
				return nil
			} else {
				return fmt.Errorf("dnf: %v (%s / %s)", err2, tailStr(out, 160), tailStr(out2, 160))
			}
		}
	}
	if _, err := exec.LookPath("yum"); err == nil {
		if out, err := run("yum", nil, "install", "-y", "wireguard-tools"); err == nil {
			return nil
		} else {
			_, _ = run("yum", nil, "install", "-y", "epel-release")
			if out2, err2 := run("yum", nil, "install", "-y", "wireguard-tools"); err2 == nil {
				return nil
			} else {
				return fmt.Errorf("yum: %v (%s / %s)", err2, tailStr(out, 160), tailStr(out2, 160))
			}
		}
	}
	if _, err := exec.LookPath("apt-get"); err == nil {
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		_, _ = run("apt-get", env, "update", "-qq")
		if out, err := run("apt-get", env, "install", "-y", "-qq", "wireguard-tools"); err == nil {
			return nil
		} else {
			return fmt.Errorf("apt-get: %v (%s)", err, tailStr(out, 160))
		}
	}
	if _, err := exec.LookPath("apk"); err == nil {
		if out, err := run("apk", nil, "add", "--no-cache", "wireguard-tools"); err == nil {
			return nil
		} else {
			return fmt.Errorf("apk: %v (%s)", err, tailStr(out, 160))
		}
	}
	return fmt.Errorf("未识别的包管理器（不支持 dnf/yum/apt-get/apk）")
}

func tailStr(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}
