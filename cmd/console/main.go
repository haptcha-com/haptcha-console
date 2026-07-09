// Command console runs the haptcha CAPTCHA SaaS: admin pages + public captcha API.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/haptcha-com/haptcha-console/auth"
	"github.com/haptcha-com/haptcha-console/captcha"
	"github.com/haptcha-com/haptcha-console/db"
	"github.com/haptcha-com/haptcha-console/server"
	"github.com/haptcha-com/haptcha-console/sites"
)

func main() {
	ctx := context.Background()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL not set")
	}
	secret := os.Getenv("CONSOLE_SECRET")
	if secret == "" {
		log.Fatal("CONSOLE_SECRET not set (session signing key)")
	}
	port := getenv("PORT", "8792")
	apiBase := getenv("HAPTCHA_API_BASE", "http://127.0.0.1:"+port)

	pool, err := db.Open(ctx, dbURL)
	if err != nil {
		log.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		log.Fatal(err)
	}
	demoKey := os.Getenv("HAPTCHA_DEMO_SITEKEY")
	if demoKey != "" {
		if err := sites.EnsureDemoSite(ctx, pool, demoKey); err != nil {
			log.Printf("demo seed: %v", err)
		}
	}
	cfg := server.Config{
		APIBase:     apiBase,
		LandingPath: os.Getenv("HAPTCHA_LANDING_PATH"), // external landing html; empty = login-only (self-host)
		StudyURL:    getenv("HAPTCHA_STUDY_URL", "http://127.0.0.1:8791/"),
		DemoSiteKey: demoKey,
	}
	capSvc := captcha.New(pool)
	capSvc.StartReaper(ctx)
	srv := server.New(pool, auth.New([]byte(secret)), capSvc, cfg)
	hs := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("haptcha-console on http://127.0.0.1:%s (api base: %s, landing: %v)", port, apiBase, cfg.LandingPath != "")
	log.Fatal(hs.ListenAndServe())
}

func getenv(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
