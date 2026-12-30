package gate

import (
	"encoding/binary"
	"io"
	"log"
	"net"
	"strings"
	"time"
)

// SNIGatewayConfig configures the Agent's built-in Layer-4.5 TLS SNI transparent stealth gate.
// It inspects only the cleartext ClientHello SNI hostname (no certificate decryption required):
//   - Public domains (e.g. official website) are forwarded transparently to UpstreamAddr.
//   - Protected internal domains (e.g. git/jenkins) check gate.Server.IsAllowed; unauthorized IPs
//     have their TCP socket closed immediately with zero response bytes (stronger stealth than HTTP 444).
type SNIGatewayConfig struct {
	ListenAddr       string            // e.g. ":443"
	UpstreamAddr     string            // e.g. "127.0.0.1:4443" (local Nginx/Caddy)
	ProtectedDomains map[string]string // lowercase domain -> service name ("git" / "jenkins")
}

func ParseProtectedDomains(raw string) map[string]string {
	res := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "=", 2)
		domain := strings.ToLower(strings.TrimSpace(parts[0]))
		svc := "git"
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			svc = strings.ToLower(strings.TrimSpace(parts[1]))
		}
		if domain != "" {
			res[domain] = svc
		}
	}
	return res
}

func (s *Server) StartSNIGateway(cfg SNIGatewayConfig) {
	if cfg.ListenAddr == "" || cfg.UpstreamAddr == "" {
		return
	}
	go func() {
		ln, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			log.Printf("[SNI-GATE] listen %s failed: %v", cfg.ListenAddr, err)
			return
		}
		log.Printf("[SNI-GATE] transparent TLS SNI gate listening on %s -> %s (%d protected domains)",
			cfg.ListenAddr, cfg.UpstreamAddr, len(cfg.ProtectedDomains))
		for {
			conn, err := ln.Accept()
			if err != nil {
				continue
			}
			go s.handleSNIConn(conn, cfg)
		}
	}()
}

func (s *Server) handleSNIConn(clientConn net.Conn, cfg SNIGatewayConfig) {
	defer clientConn.Close()
	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))

	buf := make([]byte, 4096)
	n, err := clientConn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	sni := strings.ToLower(extractClientHelloSNI(buf[:n]))
	if svc, isProtected := cfg.ProtectedDomains[sni]; isProtected {
		host, _, _ := net.SplitHostPort(clientConn.RemoteAddr().String())
		if !s.IsAllowed(host, svc) {
			// Zero-byte silent TCP close before ServerHello/certificate is ever sent
			return
		}
	}

	upstream, err := net.DialTimeout("tcp", cfg.UpstreamAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	if _, err := upstream.Write(buf[:n]); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		done <- struct{}{}
	}()
	<-done
}

// extractClientHelloSNI parses a TLS ClientHello record to extract the SNI server_name (extension 0x0000).
func extractClientHelloSNI(data []byte) string {
	if len(data) < 5 || data[0] != 0x16 { // 0x16 = TLS Handshake
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recordLen {
		data = data[5:]
	} else {
		data = data[5 : 5+recordLen]
	}
	if len(data) < 4 || data[0] != 0x01 { // 0x01 = ClientHello
		return ""
	}
	pos := 4 + 2 + 32 // handshake header + version + random
	if pos >= len(data) {
		return ""
	}
	// Session ID
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > len(data) {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(data) {
		return ""
	}
	// Compression Methods
	cmLen := int(data[pos])
	pos += 1 + cmLen
	if pos+2 > len(data) {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(data) {
		end = len(data)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listPos := pos + 2
			if listPos+3 <= pos+extLen && data[listPos] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(data[listPos+1 : listPos+3]))
				if listPos+3+nameLen <= pos+extLen {
					return string(data[listPos+3 : listPos+3+nameLen])
				}
			}
		}
		pos += extLen
	}
	return ""
}
