package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/Toyar-mo/Vexguard/internal/arena"
	"github.com/Toyar-mo/Vexguard/internal/engine"
	"github.com/Toyar-mo/Vexguard/internal/llm"
	"github.com/Toyar-mo/Vexguard/internal/pipeline/judge"
	"github.com/Toyar-mo/Vexguard/internal/proxy"
	"github.com/Toyar-mo/Vexguard/internal/ratelimit"
	"github.com/Toyar-mo/Vexguard/internal/store"
	"github.com/Toyar-mo/Vexguard/web"
)

const defaultCORSOrigins = "http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173"

type serveOptions struct {
	Addr             string
	DBPath           string
	PoliciesDir      string
	UpstreamURL      string
	UpstreamAPIKey   string
	UpstreamModel    string
	UseJudge         bool
	FailClosed       bool
	RateLimit        float64
	RateBurst        int
	CORSOrigins      []string
	TrustProxy       bool
	AllowPrivateBYOK bool
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("VEXGUARD_ADDR", ":8080"), "HTTP listen address")
	dbPath := fs.String("db", envOrDefault("VEXGUARD_DB", "vexguard.db"), "SQLite database path")
	policiesDir := fs.String("policies", "policies", "directory containing rules.yaml, tools.yaml, egress.yaml")
	upstreamURL := fs.String("upstream-url", strings.TrimSpace(os.Getenv("VEXGUARD_UPSTREAM_URL")), "default upstream OpenAI-compatible base URL")
	upstreamAPIKey := fs.String("upstream-api-key", strings.TrimSpace(os.Getenv("VEXGUARD_UPSTREAM_API_KEY")), "default upstream API key (prefer VEXGUARD_UPSTREAM_API_KEY env var)")
	upstreamModel := fs.String("upstream-model", strings.TrimSpace(os.Getenv("VEXGUARD_UPSTREAM_MODEL")), "default upstream model ID")
	useJudge := fs.Bool("judge", false, "enable L3 semantic judge using VEXGUARD_JUDGE_* env vars")
	failClosed := fs.Bool("fail-closed", false, "block requests when a defense stage encounters an internal error")
	rateLimit := fs.Float64("rate-limit", 5, "per-IP token refill rate (requests/sec)")
	rateBurst := fs.Int("rate-burst", 20, "per-IP burst capacity")
	corsOriginsRaw := fs.String("cors-origins", envOrDefault("VEXGUARD_CORS_ORIGINS", defaultCORSOrigins), "comma-separated list of allowed CORS origins")
	trustProxy := fs.Bool("trust-proxy", false, "trust X-Forwarded-For / X-Real-IP headers for client IP")
	allowPrivateBYOK := fs.Bool("allow-private-byok", false, "allow private/loopback addresses in per-request BYOK upstream URLs")

	if err := fs.Parse(args); err != nil {
		return err
	}

	opts := serveOptions{
		Addr:             *addr,
		DBPath:           *dbPath,
		PoliciesDir:      *policiesDir,
		UpstreamURL:      *upstreamURL,
		UpstreamAPIKey:   *upstreamAPIKey,
		UpstreamModel:    *upstreamModel,
		UseJudge:         *useJudge,
		FailClosed:       *failClosed,
		RateLimit:        *rateLimit,
		RateBurst:        *rateBurst,
		CORSOrigins:      splitCSV(*corsOriginsRaw),
		TrustProxy:       *trustProxy,
		AllowPrivateBYOK: *allowPrivateBYOK,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, cleanup, err := buildServer(ctx, opts)
	if err != nil {
		return err
	}
	defer cleanup()

	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", opts.Addr, err)
	}
	log.Printf("vexguard serve listening on %s (db=%s, policies=%s, upstream_configured=%v, judge=%v)",
		ln.Addr().String(), opts.DBPath, opts.PoliciesDir, opts.UpstreamURL != "", opts.UseJudge)

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Printf("vexguard serve shutting down gracefully...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return <-errCh
	}
}

func buildServer(ctx context.Context, opts serveOptions) (*http.Server, func(), error) {
	judgeCfg := judge.ConfigFromEnv(judge.Config{
		Enabled:    opts.UseJudge,
		FailClosed: opts.FailClosed,
	})
	if opts.UseJudge && (judgeCfg.BaseURL == "" || judgeCfg.Model == "") {
		return nil, nil, fmt.Errorf("--judge requires VEXGUARD_JUDGE_BASE_URL and VEXGUARD_JUDGE_MODEL")
	}

	st, err := store.Open(opts.DBPath)
	if err != nil {
		return nil, nil, err
	}
	if err := st.SeedOfficialLevels(ctx); err != nil {
		_ = st.Close()
		return nil, nil, err
	}

	pipe, err := engine.New(engine.Options{
		PoliciesDir: opts.PoliciesDir,
		Judge:       judgeCfg,
		FailClosed:  opts.FailClosed,
	})
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}

	// Forbid redirects on outbound LLM HTTP calls so validated BYOK URLs cannot redirect to private IPs.
	safeHTTPClient := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	llmClient := llm.NewClient(llm.Config{
		BaseURL:    opts.UpstreamURL,
		APIKey:     opts.UpstreamAPIKey,
		Model:      opts.UpstreamModel,
		HTTPClient: safeHTTPClient,
	})

	limiter := ratelimit.New(ratelimit.Config{
		Rate:  opts.RateLimit,
		Burst: opts.RateBurst,
	})
	cleanupCtx, cancelCleanup := context.WithCancel(ctx)
	limiter.StartCleanup(cleanupCtx, ratelimit.DefaultCleanupInterval)

	proxyHandler, err := proxy.NewHandler(proxy.Config{
		Pipeline:         pipe,
		LLM:              llmClient,
		Store:            st,
		Limiter:          limiter,
		TrustProxy:       opts.TrustProxy,
		AllowPrivateBYOK: opts.AllowPrivateBYOK,
	})
	if err != nil {
		cancelCleanup()
		_ = st.Close()
		return nil, nil, err
	}

	arenaHandler, err := arena.NewHandler(arena.Config{
		Store:            st,
		LLM:              llmClient,
		PoliciesDir:      opts.PoliciesDir,
		Judge:            judgeCfg,
		Limiter:          limiter,
		CORSOrigins:      opts.CORSOrigins,
		TrustProxy:       opts.TrustProxy,
		AllowPrivateBYOK: opts.AllowPrivateBYOK,
		FailClosed:       opts.FailClosed,
	})
	if err != nil {
		cancelCleanup()
		_ = st.Close()
		return nil, nil, err
	}

	distFS, err := web.DistFS()
	if err != nil {
		cancelCleanup()
		_ = st.Close()
		return nil, nil, fmt.Errorf("load embedded web assets: %w", err)
	}

	mux := http.NewServeMux()
	arenaHandler.Register(mux)
	proxyHandler.Register(mux)
	mux.Handle("GET /", newSPAHandler(distFS))

	srv := &http.Server{
		Addr:              opts.Addr,
		Handler:           arena.WrapMiddleware(opts.CORSOrigins, mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	cleanup := func() {
		cancelCleanup()
		_ = st.Close()
	}
	return srv, cleanup, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func newSPAHandler(distFS fs.FS) http.Handler {
	fileServer := http.FileServerFS(distFS)
	indexHTML, _ := fs.ReadFile(distFS, "index.html")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never fall back to index.html for unknown API or proxy paths.
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/v1/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"NOT_FOUND","message":"endpoint not found"}}`))
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath != "" && cleanPath != "." {
			if info, err := fs.Stat(distFS, cleanPath); err == nil && !info.IsDir() {
				if strings.HasPrefix(cleanPath, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		if len(indexHTML) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})
}
