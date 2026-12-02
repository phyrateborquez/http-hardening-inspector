package httpapi

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	limiterSweepInterval = 5 * time.Minute
	limiterEntryTTL      = 10 * time.Minute
	retryAfterSeconds    = 60
)

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

type Limiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	perSecond float64
	burst     float64
	now       func() time.Time
	lastSweep time.Time
}

func NewLimiter(perMinute int, burst int) *Limiter {
	if perMinute <= 0 {
		perMinute = 60
	}

	if burst <= 0 {
		burst = 5
	}

	return &Limiter{
		buckets:   make(map[string]*bucket),
		perSecond: float64(perMinute) / 60,
		burst:     float64(burst),
		now:       time.Now,
	}
}

func (l *Limiter) Allow(key string) bool {
	if l == nil {
		return true
	}

	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	l.sweepLocked(now)

	entry, ok := l.buckets[key]
	if !ok {
		entry = &bucket{tokens: l.burst, lastSeen: now}
		l.buckets[key] = entry
	} else {
		elapsed := now.Sub(entry.lastSeen).Seconds()
		if elapsed > 0 {
			entry.tokens = minFloat(entry.tokens+elapsed*l.perSecond, l.burst)
		}
		entry.lastSeen = now
	}

	if entry.tokens < 1 {
		return false
	}

	entry.tokens--

	return true
}

func (l *Limiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < limiterSweepInterval {
		return
	}

	l.lastSweep = now

	for key, entry := range l.buckets {
		if now.Sub(entry.lastSeen) > limiterEntryTTL {
			delete(l.buckets, key)
		}
	}
}

func minFloat(a float64, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// flyClientIPHeader la inyecta el proxy de Fly.io en cada peticion. Solo es
// fiable cuando Fly es la unica entrada al proceso: X-Forwarded-For se ignora
// a proposito porque es falsificable sin un proxy conocido.
const flyClientIPHeader = "Fly-Client-IP"

func clientKey(r *http.Request) string {
	if ip := net.ParseIP(r.Header.Get(flyClientIPHeader)); ip != nil {
		return ip.String()
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		if r.RemoteAddr == "" {
			return "unknown"
		}
		return r.RemoteAddr
	}

	return host
}

func withRateLimit(next http.Handler, limiter *Limiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow(clientKey(r)) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate_limited")
			return
		}

		next.ServeHTTP(w, r)
	})
}
