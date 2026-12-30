package gate

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type PortRule struct {
	Protocol string      `json:"protocol"` // tcp, udp, both
	AllPorts bool        `json:"all_ports,omitempty"`
	Ranges   []PortRange `json:"ranges,omitempty"`
	Spec     string      `json:"spec,omitempty"`
}

type Rule struct {
	IP        string     `json:"ip"`
	Services  []string   `json:"services"`
	PortRules []PortRule `json:"port_rules,omitempty"`
	Type      string     `json:"type"`
	ExpiresAt int64      `json:"expires_at"` // Unix timestamp; 0 means permanent
}

// Server provides a sub-millisecond local HTTP endpoint (127.0.0.1:18900/verify)
// used by Nginx auth_request to protect Git and Jenkins domains on mixed-deployment hosts.
type Server struct {
	mu         sync.RWMutex
	allowed    map[string]map[string]int64 // service -> ip -> expiresAt (0 = permanent)
	listenAddr string
}

func New(listenAddr string, _ []string) *Server {
	return &Server{
		allowed:    make(map[string]map[string]int64),
		listenAddr: listenAddr,
	}
}

func (s *Server) UpdateRules(rules []Rule) {
	next := make(map[string]map[string]int64)
	for _, r := range rules {
		ip := normalizeSingleIP(r.IP)
		if ip == "" {
			continue
		}
		for _, svc := range r.Services {
			svc = strings.ToLower(strings.TrimSpace(svc))
			if next[svc] == nil {
				next[svc] = make(map[string]int64)
			}
			// Keep the longest expiry if multiple rules match the same IP+service
			prev, exists := next[svc][ip]
			if !exists || r.ExpiresAt == 0 || (prev != 0 && r.ExpiresAt > prev) {
				next[svc][ip] = r.ExpiresAt
			}
		}
	}
	s.mu.Lock()
	s.allowed = next
	s.mu.Unlock()
	log.Printf("[GATE] updated in-memory ACL rules (%d total entries)", len(rules))
}

func (s *Server) Start() {
	mux := http.NewServeMux()
	mux.HandleFunc("/verify", s.handleVerify)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	go func() {
		log.Printf("[GATE] Nginx auth_request gate listening on %s", s.listenAddr)
		if err := http.ListenAndServe(s.listenAddr, mux); err != nil {
			log.Printf("[GATE] stopped: %v", err)
		}
	}()
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	service := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Gate-Service")))
	if service == "" {
		service = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	}
	clientIP := normalizeSingleIP(r.Header.Get("X-Real-IP"))
	if clientIP == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil {
			clientIP = normalizeSingleIP(host)
		}
	}
	if clientIP == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if s.IsAllowed(clientIP, service) {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusForbidden)
}

// IsAllowed checks whether clientIP is currently permitted for the given service.
func (s *Server) IsAllowed(clientIP, service string) bool {
	ip := normalizeSingleIP(clientIP)
	if ip == "" {
		return false
	}
	if ip == "127.0.0.1" || ip == "::1" {
		return true
	}
	now := time.Now().Unix()
	s.mu.RLock()
	svcMap := s.allowed[strings.ToLower(strings.TrimSpace(service))]
	exp, ok := svcMap[ip]
	s.mu.RUnlock()
	return ok && (exp == 0 || exp > now)
}

func normalizeSingleIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	return ip.String()
}
