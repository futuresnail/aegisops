package accessarchive

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

// AccessRouteHop represents one network hop in an IP access chain.
type AccessRouteHop struct {
	ID       string `json:"id"`
	Role     string `json:"role"`     // Chinese role label, e.g. 来源终端 / 代理路由 / 云边界网关 / 宿主机防火墙 / Nginx 444 门禁 / 目标服务
	Label    string `json:"label"`    // Primary node label
	SubLabel string `json:"sub"`      // Protocol / status / port detail
	Status   string `json:"status"`   // "pass" | "blocked" | "target" | "unreached"
	Kind     string `json:"kind"`     // "client" | "router" | "gateway" | "firewall" | "nginx" | "service"
}

// AccessRouteChain describes how an external/internal client reached (or was blocked by) a host/service.
type AccessRouteChain struct {
	Method     string           `json:"method"`
	Protocol   string           `json:"protocol"`
	SummaryZH  string           `json:"summary_zh"`
	Compressed bool             `json:"compressed"`
	RawBytes   int              `json:"raw_bytes"`
	CompBytes  int              `json:"comp_bytes"`
	Hops       []AccessRouteHop `json:"hops"`
}

// ChainContext holds the raw metadata used to synthesize a structured Chinese access route chain.
type ChainContext struct {
	Action       string
	ClientIP     string
	SourceCity   string
	TargetNode   string
	TargetIP     string
	Provider     string
	FirewallMode string // read_only | partial | full
	SSHPort      int
	Actor        string
	Detail       string
	RequestHost  string
	ForwardedFor string
	Protocol     string
	UserAgent    string
}

var domainParenRe = regexp.MustCompile(`\(([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\)`)

func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func isDockerIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	_, dockerNet, _ := net.ParseCIDR("172.16.0.0/12")
	return dockerNet != nil && dockerNet.Contains(ip)
}

func firewallModeZH(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "full":
		return "全部接管"
	case "partial":
		return "部分接管"
	default:
		return "只读观察"
	}
}

func shortUA(ua string) string {
	u := strings.ToLower(strings.TrimSpace(ua))
	if u == "" {
		return ""
	}
	switch {
	case strings.Contains(u, "curl/"):
		return "curl 客户端"
	case strings.Contains(u, "python"):
		return "Python 脚本"
	case strings.Contains(u, "git/"):
		return "Git CLI"
	case strings.Contains(u, "micromessenger"):
		return "微信内置浏览器"
	case strings.Contains(u, "edg/"):
		return "Edge 浏览器"
	case strings.Contains(u, "chrome/"):
		return "Chrome 浏览器"
	case strings.Contains(u, "safari/") && !strings.Contains(u, "chrome/"):
		return "Safari 浏览器"
	case strings.Contains(u, "firefox/"):
		return "Firefox 浏览器"
	default:
		return "HTTP 客户端"
	}
}

// SynthesizeRouteChain builds a human-readable Chinese explanation and hop-by-hop network topology.
func SynthesizeRouteChain(ctx ChainContext) AccessRouteChain {
	ip := strings.TrimSpace(ctx.ClientIP)
	if ip == "" {
		ip = "未知 IP"
	}
	city := strings.TrimSpace(ctx.SourceCity)
	if city == "" {
		if isDockerIP(ip) {
			city = "Docker 容器内网"
		} else if isPrivateIP(ip) {
			city = "局域网/内网"
		} else {
			city = "公网"
		}
	}
	targetNode := strings.TrimSpace(ctx.TargetNode)
	if targetNode == "" {
		targetNode = strings.TrimSpace(ctx.TargetIP)
	}
	if targetNode == "" {
		targetNode = "中心主机"
	}
	provider := strings.TrimSpace(ctx.Provider)
	if provider == "" {
		provider = "云服务器"
	}
	fwLabel := firewallModeZH(ctx.FirewallMode)
	sshPort := ctx.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}

	// Detect proxy hops from X-Forwarded-For if present
	proxyHops := []string{}
	if strings.TrimSpace(ctx.ForwardedFor) != "" {
		for _, p := range strings.Split(ctx.ForwardedFor, ",") {
			p = strings.TrimSpace(p)
			if p != "" && p != ip {
				proxyHops = append(proxyHops, p)
			}
		}
	}

	clientSub := "公网直连"
	if isDockerIP(ip) {
		clientSub = "Docker 桥接网段"
	} else if isPrivateIP(ip) {
		clientSub = "内网私网地址"
	} else if ua := shortUA(ctx.UserAgent); ua != "" {
		clientSub = ua
	}

	clientHop := AccessRouteHop{
		ID:       "client",
		Role:     "来源终端",
		Label:    fmt.Sprintf("%s · %s", city, ip),
		SubLabel: clientSub,
		Status:   "pass",
		Kind:     "client",
	}

	var middleRouter AccessRouteHop
	if isDockerIP(ip) {
		middleRouter = AccessRouteHop{
			ID:       "router",
			Role:     "Docker 虚拟网关",
			Label:    "Docker Bridge / veth",
			SubLabel: "容器内网转发",
			Status:   "pass",
			Kind:     "router",
		}
	} else if len(proxyHops) > 0 {
		middleRouter = AccessRouteHop{
			ID:       "router",
			Role:     "代理 / 转发路由",
			Label:    fmt.Sprintf("经 %d 级代理转发", len(proxyHops)),
			SubLabel: "XFF: " + strings.Join(proxyHops, " → "),
			Status:   "pass",
			Kind:     "router",
		}
	} else if isPrivateIP(ip) {
		middleRouter = AccessRouteHop{
			ID:       "router",
			Role:     "内网交换路由",
			Label:    "VPC / 局域网网关",
			SubLabel: "私网直连路由",
			Status:   "pass",
			Kind:     "router",
		}
	} else {
		middleRouter = AccessRouteHop{
			ID:       "router",
			Role:     "公网骨干路由",
			Label:    fmt.Sprintf("%s 运营商边界", city),
			SubLabel: "公网 BGP / NAT 路由",
			Status:   "pass",
			Kind:     "router",
		}
	}

	edgeHop := AccessRouteHop{
		ID:       "edge",
		Role:     "云边界网关",
		Label:    fmt.Sprintf("%s公网入口", provider),
		SubLabel: ctx.TargetIP,
		Status:   "pass",
		Kind:     "gateway",
	}

	lowerDetail := strings.ToLower(ctx.Detail)
	domain := strings.TrimSpace(ctx.RequestHost)
	if domain == "" {
		if m := domainParenRe.FindStringSubmatch(ctx.Detail); len(m) >= 2 {
			domain = m[1]
		}
	}

	switch ctx.Action {
	case "gate_444_block":
		svcName := "受保护 Web 应用"
		if strings.Contains(lowerDetail, "git") {
			svcName = "Git 仓库服务"
		} else if strings.Contains(lowerDetail, "jenkins") {
			svcName = "Jenkins 构建平台"
		} else if strings.Contains(lowerDetail, "admin") {
			svcName = "管理后台"
		}
		gateSub := "HTTP 444 静默断连"
		if domain != "" {
			gateSub = domain + " · 444 阻断"
		}
		chain := AccessRouteChain{
			Method:   "HTTPS 域名访问 · Nginx 444 隐身拦截",
			Protocol: "HTTPS / TCP 443",
			SummaryZH: fmt.Sprintf(
				"来自 %s 的终端（%s）经由公网路由与 %s 边界网关抵达宿主机「%s」的 80/443 入口，命中本机 Nginx 444 隐身门禁（%s）；由于来源 IP 未在动态放行白名单中，门禁直接返回 444 静默断连，请求未能触达后端「%s」。",
				city, ip, provider, targetNode, defaultDomainStr(domain, "受保护站点"), svcName,
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				edgeHop,
				{
					ID:       "nginx",
					Role:     "Nginx 444 隐身门禁",
					Label:    "未授权 IP 静默阻断",
					SubLabel: gateSub,
					Status:   "blocked",
					Kind:     "nginx",
				},
				{
					ID:       "service",
					Role:     "目标业务服务",
					Label:    svcName,
					SubLabel: "未触达（已隔离保护）",
					Status:   "unreached",
					Kind:     "service",
				},
			},
		}
		return chain

	case "firewall_drop":
		portLabel := "受保护端口"
		if idx := strings.Index(ctx.Detail, "DPT="); idx >= 0 {
			rest := ctx.Detail[idx+4:]
			var digits strings.Builder
			for _, ch := range rest {
				if ch >= '0' && ch <= '9' {
					digits.WriteRune(ch)
				} else {
					break
				}
			}
			if digits.Len() > 0 {
				portLabel = "TCP " + digits.String()
			}
		}
		return AccessRouteChain{
			Method:   fmt.Sprintf("四层防火墙静默阻断（OPS_GUARD · %s）", portLabel),
			Protocol: portLabel,
			SummaryZH: fmt.Sprintf(
				"来自 %s 的终端（%s）经由公网路由与 %s 边界网关向宿主机「%s」发起 %s 连接，由于来源 IP 不在白名单内，在 Linux 内核宿主机防火墙（OPS_GUARD · %s）层被直接静默 DROP 阻断，请求未触达任何上层应用服务。",
				city, ip, provider, targetNode, portLabel, fwLabel,
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				edgeHop,
				{
					ID:       "firewall",
					Role:     "宿主机防火墙",
					Label:    fmt.Sprintf("OPS_GUARD (%s)", fwLabel),
					SubLabel: fmt.Sprintf("%s · 内核 DROP", portLabel),
					Status:   "blocked",
					Kind:     "firewall",
				},
				{
					ID:       "service",
					Role:     "目标主机服务",
					Label:    fmt.Sprintf("%s (%s)", targetNode, portLabel),
					SubLabel: "未触达（内核层已隔离）",
					Status:   "unreached",
					Kind:     "service",
				},
			},
		}

	case "ssh_brute":
		return AccessRouteChain{
			Method:   fmt.Sprintf("SSH 端口探测 / 暴力破解 · TCP %d", sshPort),
			Protocol: fmt.Sprintf("SSH / TCP %d", sshPort),
			SummaryZH: fmt.Sprintf(
				"来自 %s 的来源 IP（%s）通过公网直连尝试撞库/连接宿主机「%s」的 SSH 服务（TCP %d），被宿主机安全引擎与防火墙（OPS_GUARD · %s）识别为异常暴力破解行为并立即阻断，未能登录系统。",
				city, ip, targetNode, sshPort, fwLabel,
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				edgeHop,
				{
					ID:       "firewall",
					Role:     "宿主机防火墙 / 防护",
					Label:    fmt.Sprintf("OPS_GUARD (%s)", fwLabel),
					SubLabel: fmt.Sprintf("TCP %d · 暴破拦截", sshPort),
					Status:   "blocked",
					Kind:     "firewall",
				},
				{
					ID:       "service",
					Role:     "目标系统服务",
					Label:    fmt.Sprintf("SSH 守护进程 (%s)", targetNode),
					SubLabel: "未触达（已阻断）",
					Status:   "unreached",
					Kind:     "service",
				},
			},
		}

	case "intrusion_block":
		return AccessRouteChain{
			Method:   "异常入侵行为 · 宿主机防火墙阻断",
			Protocol: "TCP / UDP",
			SummaryZH: fmt.Sprintf(
				"来自 %s 的 IP（%s）经由云边界网关访问宿主机「%s」时触发安全入侵策略，在宿主机防火墙（OPS_GUARD · %s）层被拦截并记录审计。",
				city, ip, targetNode, fwLabel,
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				edgeHop,
				{
					ID:       "firewall",
					Role:     "宿主机防火墙",
					Label:    fmt.Sprintf("OPS_GUARD (%s)", fwLabel),
					SubLabel: "安全策略拦截",
					Status:   "blocked",
					Kind:     "firewall",
				},
				{
					ID:       "service",
					Role:     "目标主机服务",
					Label:    targetNode,
					SubLabel: "未触达（已阻断）",
					Status:   "unreached",
					Kind:     "service",
				},
			},
		}

	case "login":
		proto := strings.TrimSpace(ctx.Protocol)
		if proto == "" {
			proto = "HTTPS / TLS"
		}
		viaDesc := "公网直连"
		if len(proxyHops) > 0 {
			viaDesc = fmt.Sprintf("经代理网关（%s）转发", strings.Join(proxyHops, " → "))
		}
		return AccessRouteChain{
			Method:   "Web 控制台登录 · 2FA/OTP 鉴权放行",
			Protocol: proto,
			SummaryZH: fmt.Sprintf(
				"管理员「%s」从 %s（%s）%s访问海滩云卫控制台（%s），通过中心端 Nginx HTTPS 反代网关与三层身份校验（滑块验证 + 密码 + 短信/邮箱/2FA 动态口令），成功建立安全管理会话。",
				defaultDomainStr(ctx.Actor, "admin"), city, ip, viaDesc, defaultDomainStr(domain, "ops.haitansoft.com"),
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				{
					ID:       "nginx",
					Role:     "中心端反代网关",
					Label:    "Nginx HTTPS 入口",
					SubLabel: defaultDomainStr(domain, "TLS 加密传输"),
					Status:   "pass",
					Kind:     "nginx",
				},
				{
					ID:       "firewall",
					Role:     "零信任鉴权层",
					Label:    "2FA / OTP 会话签发",
					SubLabel: "校验通过",
					Status:   "pass",
					Kind:     "firewall",
				},
				{
					ID:       "service",
					Role:     "海滩云卫中心端",
					Label:    "运维监控控制台",
					SubLabel: "已放行访问",
					Status:   "target",
					Kind:     "service",
				},
			},
		}

	case "grant_fixed_ip":
		method := "固定白名单直通放行"
		if isDockerIP(ip) {
			method = "Docker 内网白名单定向放行"
		}
		return AccessRouteChain{
			Method:   method,
			Protocol: "TCP / 白名单直通",
			SummaryZH: fmt.Sprintf(
				"来自 %s 的受信任地址（%s）已加入宿主机「%s」的永久固定白名单，经由路由网关进入宿主机防火墙（OPS_GUARD · %s）后直接命中放行规则，畅通访问受保护业务端口。",
				city, ip, targetNode, fwLabel,
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				{
					ID:       "firewall",
					Role:     "宿主机防火墙",
					Label:    fmt.Sprintf("OPS_GUARD (%s)", fwLabel),
					SubLabel: "固定白名单放行",
					Status:   "pass",
					Kind:     "firewall",
				},
				{
					ID:       "service",
					Role:     "目标主机服务",
					Label:    targetNode,
					SubLabel: "已放行直通",
					Status:   "target",
					Kind:     "service",
				},
			},
		}

	default: // grant_ip and others
		return AccessRouteChain{
			Method:   "动态零信任白名单放行（OPS_GUARD）",
			Protocol: "HTTPS / SSH / 动态 ACL",
			SummaryZH: fmt.Sprintf(
				"操作人「%s」已为来自 %s 的终端 IP（%s）签发动态访问凭据，策略经 WSS 实时下发至目标节点「%s」的宿主机防火墙（OPS_GUARD · %s）与 Nginx 门禁，验证通过后放行访问受保护业务。",
				defaultDomainStr(ctx.Actor, "管理员"), city, ip, targetNode, fwLabel,
			),
			Hops: []AccessRouteHop{
				clientHop,
				middleRouter,
				edgeHop,
				{
					ID:       "firewall",
					Role:     "防火墙 & 门禁联动",
					Label:    fmt.Sprintf("OPS_GUARD (%s)", fwLabel),
					SubLabel: "动态白名单命中",
					Status:   "pass",
					Kind:     "firewall",
				},
				{
					ID:       "service",
					Role:     "受保护业务服务",
					Label:    targetNode,
					SubLabel: "已放行访问",
					Status:   "target",
					Kind:     "service",
				},
			},
		}
	}
}

func defaultDomainStr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

// EncodeRouteChain compresses an AccessRouteChain into a compact Base64(Gzip(JSON)) string for lightweight DB/archive storage.
func EncodeRouteChain(chain AccessRouteChain) (encoded string, rawBytes int, compBytes int) {
	// Strip transient stats before encoding
	clean := chain
	clean.Compressed = false
	clean.RawBytes = 0
	clean.CompBytes = 0

	raw, err := json.Marshal(clean)
	if err != nil {
		return "", 0, 0
	}
	rawBytes = len(raw)

	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return "", rawBytes, 0
	}
	_, _ = gw.Write(raw)
	_ = gw.Close()

	compBytes = buf.Len()
	return base64.StdEncoding.EncodeToString(buf.Bytes()), rawBytes, compBytes
}

// DecodeRouteChain decompresses a Base64(Gzip(JSON)) string back into AccessRouteChain.
func DecodeRouteChain(encoded string) (*AccessRouteChain, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, fmt.Errorf("empty route chain")
	}
	gzBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return nil, err
	}
	defer gr.Close()

	raw, err := io.ReadAll(io.LimitReader(gr, 64*1024))
	if err != nil {
		return nil, err
	}
	var chain AccessRouteChain
	if err := json.Unmarshal(raw, &chain); err != nil {
		return nil, err
	}
	chain.Compressed = true
	chain.RawBytes = len(raw)
	chain.CompBytes = len(gzBytes)
	return &chain, nil
}
