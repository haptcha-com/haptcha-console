// Package server wires the console HTTP surface: authed admin pages + the public captcha
// API + the widget script.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/haptcha-com/haptcha-console/auth"
	"github.com/haptcha-com/haptcha-console/captcha"
	"github.com/haptcha-com/haptcha-console/db"
	"github.com/haptcha-com/haptcha-console/sites"
)

// BehaviorSink is the optional analytics hook. The open console ships WITHOUT one — a
// self-host deployment has no analytics module at all, and /behavior is not mounted. Only
// the commercial deployment injects an implementation (behavioral capture is a paid-core
// feature), which enables POST /behavior.
type BehaviorSink interface {
	Store(ctx context.Context, siteKey, challenge string, trace json.RawMessage) error
}

// Plan is an account's quota envelope. The open console has no plans of its own;
// self-host runs unlimited (Config.Plans == nil).
type Plan struct {
	Name                 string
	MaxSites             int
	MonthlyVerifications int
	BehaviorOptOut       bool
}

// PlanProvider resolves the plan of a user. Injected by the commercial deployment.
type PlanProvider interface {
	PlanOf(ctx context.Context, userID int64) (Plan, error)
}

// TraceCounter reports how many behavioral traces exist for a site. Injected by the
// private analytics module; when nil the console never mentions traces.
type TraceCounter interface {
	TraceCount(ctx context.Context, siteID int64) (int64, error)
}

//go:embed templates/*.html
var tmplFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	cookieName = "hc_session"
	sessionTTL = 24 * time.Hour
	// sdkVersion pins the embed script and travels with the widget's requests; bump the
	// major on a breaking wire-contract change so old embeds can be served/branched.
	sdkVersion = "2"
)

// Config holds deployment-facing options. LandingPath points to an EXTERNAL landing HTML
// file served at / — this is how haptcha's private deployment plugs in its own marketing
// + research landing without baking it into the open console. Empty (the self-host
// default) means / goes straight to the admin login. StudyURL is where "participate" links.
type Config struct {
	APIBase     string
	LandingPath string
	StudyURL    string
	DemoSiteKey string       // public site key for the landing's live captcha demo; also enables /challenge sandbox overrides
	Sink        BehaviorSink // optional; nil in self-host (no analytics module)
	Plans       PlanProvider // optional; nil = self-host, unlimited
	Traces      TraceCounter // optional; nil = never show trace counts
}

type Server struct {
	pool  *db.Pool
	auth  *auth.Auth
	cap   *captcha.Service
	cfg   Config
	pages map[string]*template.Template
	gw    *gateway
	dev   bool // HAPTCHA_DEV=1: allow the session cookie over plain http
}

// New builds the console server.
func New(pool *db.Pool, a *auth.Auth, cap *captcha.Service, cfg Config) *Server {
	s := &Server{
		pool: pool, auth: a, cap: cap, cfg: cfg,
		pages: map[string]*template.Template{},
		gw:    newGateway(),
		dev:   os.Getenv("HAPTCHA_DEV") == "1",
	}
	for _, p := range []string{"signup", "login", "dashboard", "sites_list", "site_new", "site_detail", "account", "playground"} {
		s.pages[p] = template.Must(template.ParseFS(tmplFS, "templates/layout.html", "templates/"+p+".html"))
	}
	if cfg.Plans != nil {
		cap.OverQuota = s.overQuota
	}
	return s
}

// overQuota reports whether the site's owner has exhausted their monthly verification
// quota. ponytail: a count(*) query per verify — cache per site-month when it matters.
func (s *Server) overQuota(ctx context.Context, site sites.Site) bool {
	plan, err := s.cfg.Plans.PlanOf(ctx, site.UserID)
	if err != nil {
		return false // fail open: a plans outage must not break verification
	}
	var n int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM verifications WHERE site_id=$1 AND ts >= date_trunc('month', now())`,
		site.ID).Scan(&n); err != nil {
		return false
	}
	return n >= plan.MonthlyVerifications
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	const formCap = 16 << 10
	mux.HandleFunc("GET /", s.getIndex)
	mux.HandleFunc("GET /signup", s.getSignup)
	mux.HandleFunc("POST /signup", s.gw.limit(formCap, page429, s.postSignup))
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.gw.limit(formCap, page429, s.postLogin))
	mux.HandleFunc("POST /logout", s.postLogout)
	mux.HandleFunc("GET /dashboard", s.authed(s.getDashboard))
	mux.HandleFunc("GET /sites", s.authed(s.getSitesList))
	mux.HandleFunc("GET /sites/new", s.authed(s.getSiteNew))
	mux.HandleFunc("POST /sites/new", s.authed(s.postSiteNew))
	mux.HandleFunc("GET /sites/{key}", s.authed(s.getSiteDetail))
	mux.HandleFunc("GET /sites/{key}/export.csv", s.authed(s.getSiteExport))
	mux.HandleFunc("POST /sites/{key}", s.authed(s.postSiteUpdate))
	mux.HandleFunc("POST /sites/{key}/rotate", s.authed(s.postSiteRotate))
	mux.HandleFunc("POST /sites/{key}/delete", s.authed(s.postSiteDelete))
	mux.HandleFunc("POST /sites/{key}/members", s.authed(s.postMemberAdd))
	mux.HandleFunc("POST /sites/{key}/members/remove", s.authed(s.postMemberRemove))
	mux.HandleFunc("GET /account", s.authed(s.getAccount))
	mux.HandleFunc("POST /account", s.authed(s.postAccount))
	mux.HandleFunc("GET /playground", s.authed(s.getPlayground))
	mux.HandleFunc("GET /playground/verify", s.authed(s.getPlaygroundVerify))
	mux.HandleFunc("POST /playground/config", s.authed(s.postPlaygroundConfig))
	// public captcha API (cross-origin: the widget runs on customer sites)
	mux.HandleFunc("GET /challenge", s.gw.limit(formCap, cors429, s.getChallenge))
	mux.HandleFunc("POST /token", s.gw.limit(256<<10, cors429, s.postToken))
	mux.HandleFunc("POST /siteverify", s.gw.limit(formCap, api429, s.postSiteVerify))
	mux.HandleFunc("OPTIONS /token", cors) // preflight for the JSON POST
	mux.HandleFunc("OPTIONS /siteverify", cors)
	mux.HandleFunc("GET /demo", s.getDemo)
	mux.HandleFunc("GET /haptcha.js", s.getWidget)
	mux.HandleFunc("GET /arena.js", s.getArena)
	// analytics endpoint exists ONLY when a sink is injected (commercial deployment).
	if s.cfg.Sink != nil {
		mux.HandleFunc("POST /behavior", s.gw.limit(512<<10, cors429, s.postBehavior))
		mux.HandleFunc("OPTIONS /behavior", cors)
	}
	return mux
}

// ---- sessions / middleware ----

func (s *Server) uid(r *http.Request) int64 {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return 0
	}
	uid, ok := s.auth.Verify(c.Value, time.Now())
	if !ok {
		return 0
	}
	return uid
}

// SessionUID returns the logged-in user id for the request's console session cookie
// (0 = not logged in). Exported so private wrappers (e.g. billing) can gate their own
// routes on the same session.
func (s *Server) SessionUID(r *http.Request) int64 { return s.uid(r) }

func (s *Server) setSession(w http.ResponseWriter, uid int64) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.auth.Sign(uid, sessionTTL, time.Now()),
		Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: !s.dev, // HAPTCHA_DEV=1 for local plain-http development
	})
}

func (s *Server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.uid(r) == 0 {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		h(w, r)
	}
}

// ---- rendering ----

type page struct {
	Title    string
	UID      int64
	Nav      string // active sidebar item: sites | new | account
	SDKVer   string // embed script version pin
	Error    string
	Ok       string
	Sites    any
	Site     any
	APIBase  string
	Total    int
	Passes   int
	Fails    int
	PassRate string
	AvgScore string
	Variants    []string
	VarChoices  []varChoice // variant multi-select with per-option checked state + description
	Themes      []string
	Sizes    []string
	Daily    []dayCount
	DailyMax int64
	Range    int
	Hosts    []hostRow
	Events   []eventRow
	IsOwner  bool
	Members  []sites.Member
	Email    string
	// trace count row shows only when the deployment injects a TraceCounter
	HasTraceCount bool
	TraceCount    int64
	Overview      overviewStats
	Hist          []binCount
	HistN         int64
	MinScorePct   int64 // histogram threshold marker position, 0–100
	FirstDay      string
	LastDay       string
}

type dayCount struct {
	Day   string
	N     int64
	Pass  int64
	Fails int64
	// Pct is the bar height as a percent of the busiest day (0–100). PassOfN is the passed
	// share of that day (0–100). Both are precomputed so the template stays logic-free.
	Pct     int64
	PassOfN int64
}

// varChoice is one option in the variant multi-select.
type varChoice struct {
	Name, Desc string
	On         bool
}

// variantDescs are the short one-liners shown next to each variant in the picker.
var variantDescs = map[string]string{
	"pow": "one tap", "slider": "drag to target", "mouse": "just move",
	"reaction": "wait & click", "track": "trace a path", "sequence": "memorise", "grid": "recall cells",
}

// varChoices builds the picker options with `selected` pre-checked. Empty selected → pow on.
func varChoices(selected []string) []varChoice {
	on := map[string]bool{}
	for _, v := range selected {
		on[v] = true
	}
	if len(selected) == 0 {
		on["pow"] = true
	}
	out := make([]varChoice, 0, len(sites.Variants))
	for _, v := range sites.Variants {
		out = append(out, varChoice{Name: v, Desc: variantDescs[v], On: on[v]})
	}
	return out
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, fill func(*page)) {
	p := &page{Title: title, UID: s.uid(r), APIBase: s.cfg.APIBase, SDKVer: sdkVersion, Variants: sites.Variants, VarChoices: varChoices(nil), Themes: sites.Themes, Sizes: sites.Sizes}
	if fill != nil {
		fill(p)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.pages[name].ExecuteTemplate(w, "layout", p)
}

func (s *Server) getIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.uid(r) != 0 {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	if s.cfg.LandingPath != "" {
		s.serveHTML(w, s.cfg.LandingPath)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// getDemo serves the live challenge gallery (demo.html, alongside the landing). It exists
// only where a landing is configured — i.e. the commercial deployment. Self-host has none.
func (s *Server) getDemo(w http.ResponseWriter, r *http.Request) {
	if s.cfg.LandingPath == "" {
		http.NotFound(w, r)
		return
	}
	s.serveHTML(w, filepath.Join(filepath.Dir(s.cfg.LandingPath), "demo.html"))
}

// serveHTML writes an external HTML file (haptcha's private marketing/research pages),
// substituting the configured study URL, demo site key, and API base. Console links in it
// are same-origin.
func (s *Server) serveHTML(w http.ResponseWriter, path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "page unavailable", http.StatusInternalServerError)
		return
	}
	html := strings.ReplaceAll(string(b), "__STUDY_URL__", s.cfg.StudyURL)
	html = strings.ReplaceAll(html, "__DEMO_SITEKEY__", s.cfg.DemoSiteKey)
	html = strings.ReplaceAll(html, "__API_BASE__", s.cfg.APIBase)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html))
}

// cors answers a CORS preflight for the public captcha API.
func cors(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "content-type")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getWidget(w http.ResponseWriter, r *http.Request) {
	b, err := staticFS.ReadFile("static/haptcha.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*") // loaded cross-origin from customer sites
	w.Write(b)
}

// getArena serves the shared "you vs the bot" playground component (same file used by the
// in-account /playground and the public landing demo).
func (s *Server) getArena(w http.ResponseWriter, r *http.Request) {
	b, err := staticFS.ReadFile("static/arena.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Write(b)
}
