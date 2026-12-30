package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

func main() {
	listenAddr := os.Getenv("NGINX_RELOAD_LISTEN")
	if listenAddr == "" {
		listenAddr = "0.0.0.0:18081"
	}
	token := strings.TrimSpace(os.Getenv("OPS_NGINX_RELOAD_TOKEN"))
	if token == "" {
		log.Println("[NGINX-RELOADER] OPS_NGINX_RELOAD_TOKEN not set; reloader disabled for safety")
		select {}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		got := strings.TrimSpace(r.Header.Get("X-Reload-Token"))
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "nginx -t failed: " + strings.TrimSpace(string(out))})
			return
		}
		if out, err := exec.Command("nginx", "-s", "reload").CombinedOutput(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "nginx -s reload failed: " + strings.TrimSpace(string(out))})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})

	log.Printf("[NGINX-RELOADER] listening on internal %s (no docker.sock)", listenAddr)
	if err := http.ListenAndServe(listenAddr, mux); err != nil {
		log.Fatalf("[NGINX-RELOADER] exited: %v", err)
	}
}
