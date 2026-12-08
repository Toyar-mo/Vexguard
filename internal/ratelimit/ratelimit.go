package ratelimit

import (
	"context"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	DefaultTTL             = 10 * time.Minute
	DefaultCleanupInterval = 1 * time.Minute
	DefaultMaxEntries      = 10000
)

type bucket struct {
	tokens   float64
	lastFill time.Time
	lastSeen time.Time
}

// Config configures a per-key token bucket rate limiter.
type Config struct {
	Rate            float64       // tokens refilled per second (must be > 0)
	Burst           int           // maximum bucket capacity (must be >= 1)
	TTL             time.Duration // idle duration after which a key is evicted
	CleanupInterval time.Duration // minimum interval between lazy sweeps
	MaxEntries      int           // hard cap on tracked keys to bound memory
	Now             func() time.Time
}

// Limiter enforces per-key token bucket rate limits in memory.
// shortcut: in-memory per-process limiter; upgrade to a shared store (e.g. Redis) before horizontal scaling.
type Limiter struct {
	mu              sync.Mutex
	rate            float64
	burst           float64
	ttl             time.Duration
	cleanupInterval time.Duration
	maxEntries      int
	now             func() time.Time
	lastCleanup     time.Time
	buckets         map[string]*bucket
}

// New creates a Limiter with sensible defaults for zero-valued optional fields.
func New(cfg Config) *Limiter {
	rate := cfg.Rate
	if rate <= 0 {
		rate = 1
	}
	burst := cfg.Burst
	if burst < 1 {
		burst = 1
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	cleanupInterval := cfg.CleanupInterval
	if cleanupInterval <= 0 {
		cleanupInterval = DefaultCleanupInterval
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Limiter{
		rate:            rate,
		burst:           float64(burst),
		ttl:             ttl,
		cleanupInterval: cleanupInterval,
		maxEntries:      maxEntries,
		now:             nowFn,
		lastCleanup:     nowFn(),
		buckets:         make(map[string]*bucket),
	}
}

// Allow reports whether a single request for key may proceed.
func (l *Limiter) Allow(key string) bool {
	ok, _ := l.AllowWithRetry(key)
	return ok
}

// AllowWithRetry consumes one token for key if available; otherwise it returns
// false and the estimated wait duration until one token is available.
func (l *Limiter) AllowWithRetry(key string) (bool, time.Duration) {
	if key == "" {
		key = "unknown"
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if now.Sub(l.lastCleanup) >= l.cleanupInterval {
		l.cleanupLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxEntries {
			l.cleanupLocked(now)
			if len(l.buckets) >= l.maxEntries {
				l.evictOldestLocked()
			}
		}
		b = &bucket{
			tokens:   l.burst,
			lastFill: now,
			lastSeen: now,
		}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastFill).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
			b.lastFill = now
		}
		b.lastSeen = now
	}

	if b.tokens >= 1 {
		b.tokens -= 1
		return true, 0
	}

	deficit := 1 - b.tokens
	wait := time.Duration(math.Ceil((deficit / l.rate) * float64(time.Second)))
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return false, wait
}

// Cleanup evicts all buckets idle longer than TTL.
func (l *Limiter) Cleanup() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cleanupLocked(l.now())
}

// StartCleanup runs periodic bucket eviction until ctx is cancelled.
func (l *Limiter) StartCleanup(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = l.cleanupInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.Cleanup()
			}
		}
	}()
}

// Len returns the current number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) cleanupLocked(now time.Time) int {
	removed := 0
	for k, b := range l.buckets {
		if now.Sub(b.lastSeen) >= l.ttl {
			delete(l.buckets, k)
			removed++
		}
	}
	l.lastCleanup = now
	return removed
}

func (l *Limiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range l.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}

// ClientIP extracts the client's IP address from r.
// Proxy headers (X-Forwarded-For, X-Real-IP) are only trusted when trustProxy is true.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[0])); ip != nil {
				return ip.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}

	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if trimmed := strings.TrimSpace(r.RemoteAddr); trimmed != "" {
		return trimmed
	}
	return "unknown"
}
