package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/api"
	"ops-monitor/server/internal/config"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/ws"
)

type liveCertReloader struct {
	certPath string
	keyPath  string
	mu       sync.RWMutex
	cert     *tls.Certificate
}

func newLiveCertReloader(certPath, keyPath string) (*liveCertReloader, error) {
	r := &liveCertReloader{certPath: certPath, keyPath: keyPath}
	if err := r.Reload(context.Background()); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *liveCertReloader) Reload(_ context.Context) error {
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("failed to load TLS certificate (%s): %w", r.certPath, err)
	}
	r.mu.Lock()
	r.cert = &cert
	r.mu.Unlock()
	log.Printf("[TLS] Native HTTPS certificate reloaded from %s", r.certPath)
	return nil
}

func (r *liveCertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, fmt.Errorf("TLS certificate not loaded")
	}
	return r.cert, nil
}

func startHTTPRedirectServer(listenAddr, publicBaseURL string) {
	if strings.TrimSpace(listenAddr) == "" {
		return
	}
	go func() {
		srv := &http.Server{
			Addr:              listenAddr,
			ReadHeaderTimeout: 10 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host := r.Host
				if host == "" {
					host = strings.TrimPrefix(strings.TrimPrefix(publicBaseURL, "https://"), "http://")
					host = strings.Split(host, "/")[0]
				}
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				target := "https://" + host + r.URL.RequestURI()
				http.Redirect(w, r, target, http.StatusMovedPermanently)
			}),
		}
		log.Printf("[SERVER] HTTP -> HTTPS redirector listening on %s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("[WARN] HTTP redirector on %s stopped: %v", listenAddr, err)
		}
	}()
}

func main() {
	recoverLogin := flag.Bool("recover-login", false, "Clear misconfigured SMS/SMTP channels to restore local bootstrap OTP login")
	reset2FA := flag.Bool("reset-2fa", false, "Also disable TOTP 2FA for admin accounts when running --recover-login")
	flag.Parse()

	cfg := config.Load()

	db, err := model.InitDB(cfg.DBDriver, cfg.DBDSN, cfg.DefaultAdminUser, cfg.DefaultAdminPass, cfg.DefaultAdminPhone, cfg.DefaultAdminEmail)
	if err != nil {
		log.Fatalf("[FATAL] failed to connect database (%s): %v", cfg.DBDriver, err)
	}

	if *recoverLogin {
		if err := db.Where("1 = 1").Delete(&model.EmailReportConfig{}).Error; err != nil {
			log.Fatalf("clear email_report_configs failed: %v", err)
		}
		if err := db.Model(&model.SMSGatewayConfig{}).Where("1 = 1").Update("enabled", false).Error; err != nil {
			log.Fatalf("disable sms_gateway_configs failed: %v", err)
		}
		if err := db.Model(&model.AlertChannel{}).Where("type = ?", "tencent_sms").Update("enabled", false).Error; err != nil {
			log.Fatalf("disable legacy sms alert_channels failed: %v", err)
		}
		if *reset2FA {
			if err := db.Model(&model.User{}).Where("role = ?", "admin").Update("totp_enabled", false).Error; err != nil {
				log.Fatalf("reset admin 2fa failed: %v", err)
			}
			fmt.Println("[OK] 已重置短信/SMTP 登录通道并解绑管理员 2FA，现在可返回浏览器重新登录并使用 aegisops otp 获取 6 位引导验证码。")
		} else {
			fmt.Println("[OK] 已清除误配的 SMTP 邮箱配置并暂停短信网关，现在可返回浏览器重新登录并使用 aegisops otp 获取 6 位引导验证码。")
			fmt.Println("     （如已开启 2FA 且丢失手机验证器，请执行：aegisops recover --reset-2fa）")
		}
		os.Exit(0)
	}

	hub := ws.NewHub()
	alertEngine := alert.NewEngine(db, cfg.EncryptKey)
	srv := api.NewServer(cfg, db, hub, alertEngine)
	sched := scheduler.New(db, hub, alertEngine, cfg.EncryptKey, cfg.OfflineThreshold, cfg.MetricsKeepDays)
	sched.SetTLSChecker(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		srv.TLSManager().CheckAndAutoRenew(ctx)
	})
	sched.Start()

	if cfg.TLSEnable {
		certPath := filepath.Join(cfg.SSLDir, "server.crt")
		keyPath := filepath.Join(cfg.SSLDir, "server.key")
		reloader, err := newLiveCertReloader(certPath, keyPath)
		if err != nil {
			log.Fatalf("[FATAL] native TLS enabled but failed to load cert/key: %v", err)
		}
		// Wire native in-process TLS reload so SSL Panel (ACME / Upload / Self-Signed / Rollback)
		// takes effect immediately without Nginx or Docker.
		srv.TLSManager().ReloadFn = reloader.Reload

		startHTTPRedirectServer(cfg.HTTPRedirectAddr, cfg.PublicBaseURL)

		httpSrv := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           srv.Router(),
			ReadHeaderTimeout: 15 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: reloader.GetCertificate,
			},
		}
		log.Printf("[SERVER] Ops Monitor Center (Native HTTPS) listening on %s", cfg.ListenAddr)
		if err := httpSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] native TLS server exited: %v", err)
		}
		return
	}

	log.Printf("[SERVER] Ops Monitor Center listening on %s", cfg.ListenAddr)
	if err := srv.Router().Run(cfg.ListenAddr); err != nil {
		log.Fatalf("[FATAL] server exited: %v", err)
	}
}
