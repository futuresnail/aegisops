package main

import (
	"context"
	"log"
	"time"

	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/api"
	"ops-monitor/server/internal/config"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/ws"
)

func main() {
	cfg := config.Load()

	db, err := model.InitDB(cfg.DBDriver, cfg.DBDSN, cfg.DefaultAdminUser, cfg.DefaultAdminPass, cfg.DefaultAdminPhone, cfg.DefaultAdminEmail)
	if err != nil {
		log.Fatalf("[FATAL] failed to connect database (%s): %v", cfg.DBDriver, err)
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

	log.Printf("[SERVER] Ops Monitor Center listening on %s", cfg.ListenAddr)
	if err := srv.Router().Run(cfg.ListenAddr); err != nil {
		log.Fatalf("[FATAL] server exited: %v", err)
	}
}
