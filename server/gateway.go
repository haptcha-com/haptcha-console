package server

import (
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"

	"golang.org/x/time/rate"
)

// gateway is the cheap perimeter in front of the public API and auth POSTs: a per-IP
// token bucket plus a request body cap. HAPTCHA_RATE_RPS overrides the default 20 rps
// (burst 40).
type gateway struct {
	mu    sync.Mutex
	lims  map[string]*rate.Limiter
	rps   rate.Limit
	burst int
}

func newGateway() *gateway {
	rps := 20.0
	if v := os.Getenv("HAPTCHA_RATE_RPS"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			rps = f
		}
	}
	return &gateway{lims: map[string]*rate.Limiter{}, rps: rate.Limit(rps), burst: 40}
}

func (g *gateway) allow(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	// ponytail: lazy eviction — flush the whole map past 100k IPs instead of tracking
	// last-seen per limiter; move to an LRU if a real flood makes this thrash.
	if len(g.lims) > 100_000 {
		g.lims = map[string]*rate.Limiter{}
	}
	l := g.lims[ip]
	if l == nil {
		l = rate.NewLimiter(g.rps, g.burst)
		g.lims[ip] = l
	}
	return l.Allow()
}

// limit wraps h with the per-IP rate gate and a body size cap. on429 writes the
// rate-limited response in the right shape for the route (page vs JSON vs CORS JSON).
func (g *gateway) limit(maxBody int64, on429 func(http.ResponseWriter), h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ponytail: keys on RemoteAddr; add X-Forwarded-For parsing when deployed
		// behind a trusted proxy.
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		if !g.allow(ip) {
			on429(w)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h(w, r)
	}
}

func page429(w http.ResponseWriter) { http.Error(w, "rate limited", http.StatusTooManyRequests) }
func api429(w http.ResponseWriter) {
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate-limited"})
}
func cors429(w http.ResponseWriter) {
	allowCORS(w)
	api429(w)
}
