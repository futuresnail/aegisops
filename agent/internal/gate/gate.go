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
type cidrAllow struct {
	net       *net.IPNet
	expiresAt int64
}

type Server struct {
	mu           sync.RWMutex
	allowed      map[string]map[string]int64 // service -> ip -> expiresAt (0 = permanent)
	allowedCIDRs map[string][]cidrAllow      // service -> CIDR rules
	listenAddr   string
	onDenied     func(ip, service, host string)
	deniedMu     sync.Mutex
	lastDeniedAt map[string]time.Time
}

func New(listenAddr string, _ []string) *Server {
	return &Server{
		allowed:      make(map[string]map[string]int64),
		listenAddr:   listenAddr,
		lastDeniedAt: make(map[string]time.Time),
	}
}

func (s *Server) SetOnDenied(fn func(ip, service, host string)) {
	s.mu.Lock()
	s.onDenied = fn
	s.mu.Unlock()
}

func (s *Server) UpdateRules(rules []Rule) {
	next := make(map[string]map[string]int64)
	nextCIDRs := make(map[string][]cidrAllow)
	for _, r := range rules {
		raw := strings.TrimSpace(r.IP)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			_, ipNet, err := net.ParseCIDR(raw)
			if err != nil || ipNet == nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if (bits == 32 && ones < 16) || (bits == 128 && ones < 48) {
				continue
			}
			for _, svc := range r.Services {
				svc = strings.ToLower(strings.TrimSpace(svc))
				nextCIDRs[svc] = append(nextCIDRs[svc], cidrAllow{
					net:       ipNet,
					expiresAt: r.ExpiresAt,
				})
			}
			continue
		}
		ip := normalizeSingleIP(raw)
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
	s.allowedCIDRs = nextCIDRs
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
	s.notifyDenied(clientIP, service, strings.TrimSpace(r.Header.Get("X-Gate-Host")))
	w.WriteHeader(http.StatusForbidden)
}

func (s *Server) notifyDenied(ip, service, host string) {
	s.mu.RLock()
	fn := s.onDenied
	s.mu.RUnlock()
	if fn == nil {
		return
	}
	key := ip + "|" + service
	now := time.Now()
	s.deniedMu.Lock()
	if prev, ok := s.lastDeniedAt[key]; ok && now.Sub(prev) < 60*time.Second {
		s.deniedMu.Unlock()
		return
	}
	if len(s.lastDeniedAt) > 2000 {
		for k, t := range s.lastDeniedAt {
			if now.Sub(t) > 5*time.Minute {
				delete(s.lastDeniedAt, k)
			}
		}
	}
	s.lastDeniedAt[key] = now
	s.deniedMu.Unlock()
	go fn(ip, service, host)
}

// IsAllowed checks whether clientIP is currently permitted for the given service (exact IP or CIDR subnet).
func (s *Server) IsAllowed(clientIP, service string) bool {
	ip := normalizeSingleIP(clientIP)
	if ip == "" {
		return false
	}
	if ip == "127.0.0.1" || ip == "::1" {
		return true
	}
	parsedIP := net.ParseIP(ip)
	svc := strings.ToLower(strings.TrimSpace(service))
	now := time.Now().Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if starMap := s.allowed["*"]; starMap != nil {
		if exp, ok := starMap[ip]; ok && (exp == 0 || exp > now) {
			return true
		}
	}
	if svcMap := s.allowed[svc]; svcMap != nil {
		if exp, ok := svcMap[ip]; ok && (exp == 0 || exp > now) {
			return true
		}
	}
	if parsedIP != nil {
		for _, c := range s.allowedCIDRs["*"] {
			if (c.expiresAt == 0 || c.expiresAt > now) && c.net.Contains(parsedIP) {
				return true
			}
		}
		for _, c := range s.allowedCIDRs[svc] {
			if (c.expiresAt == 0 || c.expiresAt > now) && c.net.Contains(parsedIP) {
				return true
			}
		}
	}
	return false
}

func normalizeSingleIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	return ip.String()
}
