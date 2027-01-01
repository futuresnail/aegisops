package wg

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// GenerateKeyPair creates a standard WireGuard Curve25519 private/public keypair encoded in Base64.
func GenerateKeyPair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("generate random key failed: %w", err)
	}
	// Standard WireGuard clamping (RFC 7748)
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub[:]), nil
}

// NodeEndpointSpec describes one WireGuard-enabled server node for client .conf generation.
type NodeEndpointSpec struct {
	Name       string
	PublicKey  string
	Endpoint   string // host:port, e.g. 49.233.79.116:443
	VirtualIP  string // e.g. 10.99.0.2
	Role       string // "direct" | "hub"
}

// RenderClientConfig builds a clean Split-Tunnel WireGuard .conf file.
// - In "direct" (decentralized) mode: emits one [Peer] per target node with AllowedIPs = <node_vip>/32
//   so traffic goes directly to each node with zero center relay and zero internet hijacking.
// - In "hub" (centralized) mode: emits one [Peer] pointing to the hub node with AllowedIPs = 10.99.0.0/24.
func RenderClientConfig(clientPrivKey, clientVirtualIP, mode string, nodes []NodeEndpointSpec, hubNode *NodeEndpointSpec) string {
	var sb strings.Builder
	sb.WriteString("# AegisOps 海滩云卫 · 零信任虚拟网卡配置 (Split-Tunnel 精准分流)\n")
	if mode == "hub" {
		sb.WriteString("# 模式：中心化中转网关模式（仅分流 10.99.0.0/24 受管虚拟内网，不影响日常上网）\n")
	} else {
		sb.WriteString("# 模式：去中心化直连模式（推荐 · 直连各受管节点，0 中心转发压力，不影响日常上网）\n")
	}
	sb.WriteString("[Interface]\n")
	sb.WriteString(fmt.Sprintf("PrivateKey = %s\n", strings.TrimSpace(clientPrivKey)))
	sb.WriteString(fmt.Sprintf("Address = %s/24\n", strings.TrimSpace(clientVirtualIP)))
	sb.WriteString("MTU = 1380\n")

	if mode == "hub" && hubNode != nil {
		sb.WriteString(fmt.Sprintf("\n# 中心化中转网关：%s (%s)\n", hubNode.Name, hubNode.VirtualIP))
		sb.WriteString("[Peer]\n")
		sb.WriteString(fmt.Sprintf("PublicKey = %s\n", strings.TrimSpace(hubNode.PublicKey)))
		sb.WriteString(fmt.Sprintf("Endpoint = %s\n", strings.TrimSpace(hubNode.Endpoint)))
		sb.WriteString("AllowedIPs = 10.99.0.0/24\n")
		sb.WriteString("PersistentKeepalive = 25\n")
		return sb.String()
	}

	for _, n := range nodes {
		if strings.TrimSpace(n.PublicKey) == "" || strings.TrimSpace(n.Endpoint) == "" || strings.TrimSpace(n.VirtualIP) == "" {
			continue
		}
		sb.WriteString(fmt.Sprintf("\n# 直连节点：%s (%s)\n", n.Name, n.VirtualIP))
		sb.WriteString("[Peer]\n")
		sb.WriteString(fmt.Sprintf("PublicKey = %s\n", strings.TrimSpace(n.PublicKey)))
		sb.WriteString(fmt.Sprintf("Endpoint = %s\n", strings.TrimSpace(n.Endpoint)))
		sb.WriteString(fmt.Sprintf("AllowedIPs = %s/32\n", strings.TrimSpace(n.VirtualIP)))
		sb.WriteString("PersistentKeepalive = 25\n")
	}
	return sb.String()
}
