package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestLimiterBurstAndRefill(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(Config{
		Rate:  2, // 2 req/sec (500ms per token)
		Burst: 3,
		Now:   func() time.Time { return now },
	})

	for i := 0; i < 3; i++ {
		if !l.Allow("10.0.0.1") {
			t.Fatalf("expected burst token %d to be allowed", i)
		}
	}

	ok, retry := l.AllowWithRetry("10.0.0.1")
	if ok {
		t.Fatalf("expected 4th request to be rate-limited")
	}
	if retry <= 0 || retry > time.Second {
		t.Fatalf("unexpected retry duration: %v", retry)
	}

	// Independent IP still has its own bucket.
	if !l.Allow("10.0.0.2") {
		t.Fatalf("expected separate IP to be allowed")
	}

	// Advance 500ms -> 1 token refilled.
	now = now.Add(500 * time.Millisecond)
	if !l.Allow("10.0.0.1") {
		t.Fatalf("expected refilled token to be allowed")
	}
	if l.Allow("10.0.0.1") {
		t.Fatalf("expected bucket to be empty again")
	}
}

func TestLimiterLazyAndExplicitCleanup(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(Config{
		Rate:            1,
		Burst:           2,
		TTL:             time.Minute,
		CleanupInterval: 30 * time.Second,
		Now:             func() time.Time { return now },
	})

	l.Allow("ip-a")
	l.Allow("ip-b")
	if got := l.Len(); got != 2 {
		t.Fatalf("Len() = %d, want 2", got)
	}

	// Advance past TTL and trigger lazy cleanup via a new key.
	now = now.Add(2 * time.Minute)
	l.Allow("ip-c")
	if got := l.Len(); got != 1 {
		t.Fatalf("Len() after lazy cleanup = %d, want 1", got)
	}

	now = now.Add(2 * time.Minute)
	if removed := l.Cleanup(); removed != 1 {
		t.Fatalf("Cleanup() removed = %d, want 1", removed)
	}
	if got := l.Len(); got != 0 {
		t.Fatalf("Len() after explicit cleanup = %d, want 0", got)
	}
}

func TestLimiterMaxEntriesEviction(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(Config{
		Rate:       1,
		Burst:      1,
		MaxEntries: 2,
		Now:        func() time.Time { return now },
	})

	l.Allow("ip-1")
	now = now.Add(time.Second)
	l.Allow("ip-2")
	now = now.Add(time.Second)
	l.Allow("ip-3")

	if got := l.Len(); got != 2 {
		t.Fatalf("Len() = %d, want 2", got)
	}
}

func TestLimiterConcurrentAccessAndBackgroundCleanup(t *testing.T) {
	l := New(Config{
		Rate:            100,
		Burst:           10,
		TTL:             20 * time.Millisecond,
		CleanupInterval: 10 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	l.StartCleanup(ctx, 10*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				l.Allow("shared-ip")
			}
		}(i)
	}
	wg.Wait()

	time.Sleep(45 * time.Millisecond)
	if got := l.Len(); got != 0 {
		t.Fatalf("expected background cleanup to evict idle entries, got Len()=%d", got)
	}
}

func TestClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/arena/attack", nil)
	req.RemoteAddr = "192.0.2.10:54321"
	req.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")

	if got := ClientIP(req, false); got != "192.0.2.10" {
		t.Fatalf("ClientIP(trustProxy=false) = %q, want 192.0.2.10", got)
	}
	if got := ClientIP(req, true); got != "198.51.100.7" {
		t.Fatalf("ClientIP(trustProxy=true) = %q, want 198.51.100.7", got)
	}

	reqInvalidXFF := httptest.NewRequest(http.MethodGet, "/", nil)
	reqInvalidXFF.RemoteAddr = "192.0.2.11:1234"
	reqInvalidXFF.Header.Set("X-Forwarded-For", "not-an-ip")
	reqInvalidXFF.Header.Set("X-Real-IP", "203.0.113.5")
	if got := ClientIP(reqInvalidXFF, true); got != "203.0.113.5" {
		t.Fatalf("ClientIP(fallback X-Real-IP) = %q, want 203.0.113.5", got)
	}
}
