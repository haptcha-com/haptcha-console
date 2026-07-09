package server

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/haptcha-com/haptcha-console/auth"
	"github.com/haptcha-com/haptcha-console/captcha"
	"github.com/haptcha-com/haptcha-console/sites"
	"github.com/jackc/pgx/v5/pgconn"
)

// ---- auth pages ----

func (s *Server) getSignup(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "signup", "Sign up", nil)
}

// validEmail is a minimal shape check — real validation is the confirmation the
// address never gets; this only rejects obvious garbage.
func validEmail(e string) bool {
	at := strings.IndexByte(e, '@')
	return at > 0 && at < len(e)-1 && !strings.ContainsAny(e, " \t") && len(e) <= 254
}

func (s *Server) postSignup(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	pw := r.FormValue("password")
	fail := func(msg string) { s.render(w, r, "signup", "Sign up", func(p *page) { p.Error = msg }) }
	if !validEmail(email) || len(pw) < 8 {
		fail("Enter a valid email and a password of at least 8 characters.")
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		fail("Could not create the account. Try again.")
		return
	}
	var uid int64
	err = s.pool.QueryRow(r.Context(),
		`INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id`, email, hash).Scan(&uid)
	if err != nil {
		var pge *pgconn.PgError
		if errors.As(err, &pge) && pge.Code == "23505" { // unique_violation
			fail("That email is already registered.")
		} else {
			log.Printf("signup: insert user: %v", err)
			fail("Could not create the account. Try again later.")
		}
		return
	}
	s.setSession(w, uid)
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "login", "Log in", nil)
}

// dummyHash is compared against when the email is unknown, so login takes the same
// bcrypt time either way (no account-enumeration timing oracle).
var dummyHash, _ = auth.HashPassword("haptcha-no-such-user")

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	pw := r.FormValue("password")
	var uid int64
	hash := dummyHash
	err := s.pool.QueryRow(r.Context(),
		`SELECT id,password_hash FROM users WHERE email=$1`, email).Scan(&uid, &hash)
	if !auth.CheckPassword(hash, pw) || err != nil {
		s.render(w, r, "login", "Log in", func(p *page) { p.Error = "Wrong email or password." })
		return
	}
	s.setSession(w, uid)
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusFound)
}

// ---- sites ----

// siteRow decorates a site with its 30-day verification count and sparkline for the
// dashboard table.
type siteRow struct {
	sites.Site
	Count30 int64
	Spark   string // SVG polyline points; empty = no traffic
}

// getDashboard is the Overview: aggregate metrics + traffic chart. It carries the plain
// site list only so the page can show a count and empty state; the full table lives at /sites.
func (s *Server) getDashboard(w http.ResponseWriter, r *http.Request) {
	list, err := sites.ListAccessibleByUser(r.Context(), s.pool, s.uid(r))
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	ids := make([]int64, len(list))
	for i, st := range list {
		ids[i] = st.ID
	}
	ov := computeOverviewStats(r.Context(), s.pool, ids)
	s.render(w, r, "dashboard", "Overview", func(p *page) {
		p.Nav = "overview"
		p.Sites = list
		p.Overview = ov
	})
}

// getSitesList is the dedicated Sites page: the full table with per-site config, 30-day
// trend sparkline, and volume.
func (s *Server) getSitesList(w http.ResponseWriter, r *http.Request) {
	list, err := sites.ListAccessibleByUser(r.Context(), s.pool, s.uid(r))
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	ids := make([]int64, len(list))
	for i, st := range list {
		ids[i] = st.ID
	}
	counts := map[int64]int64{}
	rows, err := s.pool.Query(r.Context(),
		`SELECT site_id, count(*) FROM verifications
		 WHERE site_id = ANY($1) AND ts >= now() - interval '30 days' GROUP BY site_id`, ids)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, n int64
			if rows.Scan(&id, &n) == nil {
				counts[id] = n
			}
		}
	}
	sparks := sparkPoints(r.Context(), s.pool, ids)
	view := make([]siteRow, len(list))
	for i, st := range list {
		view[i] = siteRow{Site: st, Count30: counts[st.ID], Spark: sparks[st.ID]}
	}
	s.render(w, r, "sites_list", "Sites", func(p *page) {
		p.Nav = "sites"
		p.Sites = view
	})
}

func (s *Server) getSiteNew(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "site_new", "New site", func(p *page) { p.Nav = "sites" })
}

func (s *Server) postSiteNew(w http.ResponseWriter, r *http.Request) {
	uid := s.uid(r)
	fail := func(msg string) { s.render(w, r, "site_new", "New site", func(p *page) { p.Nav = "sites"; p.Error = msg }) }
	if s.cfg.Plans != nil {
		if plan, err := s.cfg.Plans.PlanOf(r.Context(), uid); err == nil {
			var n int
			s.pool.QueryRow(r.Context(), `SELECT count(*) FROM sites WHERE user_id=$1`, uid).Scan(&n)
			if n >= plan.MaxSites {
				fail(fmt.Sprintf("Your %s plan allows %d sites. Upgrade to add more.", plan.Name, plan.MaxSites))
				return
			}
		}
	}
	name := strings.TrimSpace(r.FormValue("name"))
	difficulty, _ := strconv.Atoi(r.FormValue("difficulty"))
	domains := sites.ParseDomains(r.FormValue("domains"))
	site, err := sites.Create(r.Context(), s.pool, uid, name, r.Form["variant"], difficulty, domains)
	if err != nil {
		msg := "Could not create the site."
		if errors.Is(err, sites.ErrBadVariant) {
			msg = "Unknown challenge variant."
		}
		fail(msg)
		return
	}
	http.Redirect(w, r, "/sites/"+site.SiteKey, http.StatusFound)
}

func (s *Server) getSiteDetail(w http.ResponseWriter, r *http.Request) {
	site, owner, err := sites.AccessibleBySiteKey(r.Context(), s.pool, r.PathValue("key"), s.uid(r))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.renderSiteDetail(w, r, site, owner, "")
}

func (s *Server) renderSiteDetail(w http.ResponseWriter, r *http.Request, site sites.Site, isOwner bool, errMsg string) {
	days := normRange(r.URL.Query().Get("range"))
	st := computeSiteStats(r.Context(), s.pool, site.ID, days)
	var members []sites.Member
	if isOwner {
		members, _ = sites.Members(r.Context(), s.pool, site.ID)
	}
	var traceCount int64
	hasTraces := false
	if s.cfg.Traces != nil {
		if n, err := s.cfg.Traces.TraceCount(r.Context(), site.ID); err == nil {
			traceCount, hasTraces = n, true
		}
	}
	s.render(w, r, "site_detail", site.Name, func(p *page) {
		p.Nav = "sites"
		p.Site = site
		p.VarChoices = varChoices(site.Variants)
		p.Range = days
		p.Total = st.Total
		p.Passes = st.Passes
		p.Fails = st.Fails
		p.PassRate = st.PassRate
		p.AvgScore = st.AvgScore
		p.Daily = st.Daily
		p.DailyMax = st.DailyMax
		p.Hosts = st.Hosts
		p.Events = st.Events
		p.HasTraceCount = hasTraces
		p.TraceCount = traceCount
		p.Hist = st.Hist
		p.HistN = st.HistN
		p.FirstDay = st.FirstDay
		p.LastDay = st.LastDay
		p.MinScorePct = int64(site.MinScore * 100)
		p.IsOwner = isOwner
		p.Members = members
		p.Error = errMsg
	})
}

func (s *Server) siteFromPath(r *http.Request) (sites.Site, error) {
	return sites.GetBySiteKeyOwned(r.Context(), s.pool, r.PathValue("key"), s.uid(r))
}

// getSiteExport streams the site's verification log as CSV (owner-scoped). Bounded to the
// selected window so an export can't trigger an unbounded table scan.
func (s *Server) getSiteExport(w http.ResponseWriter, r *http.Request) {
	site, err := s.siteFromPath(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	days := normRange(r.URL.Query().Get("range"))
	rows, err := s.pool.Query(r.Context(),
		`SELECT ts, outcome, score, hostname FROM verifications
		 WHERE site_id=$1 AND ts >= now() - $2::interval ORDER BY ts DESC`,
		site.ID, fmt.Sprintf("%d days", days))
	if err != nil {
		http.Error(w, "export failed", 500)
		return
	}
	defer rows.Close()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s-verifications-%dd.csv\"", site.SiteKey, days))
	cw := csv.NewWriter(w)
	cw.Write([]string{"timestamp", "outcome", "score", "hostname"})
	for rows.Next() {
		var ts time.Time
		var pass bool
		var score *float64
		var host string
		if rows.Scan(&ts, &pass, &score, &host) != nil {
			continue
		}
		outcome := "fail"
		if pass {
			outcome = "pass"
		}
		sc := ""
		if score != nil {
			sc = strconv.FormatFloat(*score, 'f', 3, 64)
		}
		cw.Write([]string{ts.UTC().Format(time.RFC3339), outcome, sc, host})
	}
	cw.Flush()
}

func (s *Server) postSiteUpdate(w http.ResponseWriter, r *http.Request) {
	site, err := s.siteFromPath(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	difficulty, _ := strconv.Atoi(r.FormValue("difficulty"))
	minScore, _ := strconv.ParseFloat(r.FormValue("min_score"), 64)
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = site.Name
	}
	_, err = sites.Update(r.Context(), s.pool, s.uid(r), site.ID, sites.SiteUpdate{
		Name:       name,
		Variants:   r.Form["variant"],
		Difficulty: difficulty,
		MinScore:   minScore,
		Domains:    sites.ParseDomains(r.FormValue("domains")),
		Theme:      r.FormValue("theme"),
		Size:       r.FormValue("size"),
	})
	if err != nil {
		msg := "Could not save the config."
		if errors.Is(err, sites.ErrBadVariant) {
			msg = "Unknown challenge variant."
		}
		s.renderSiteDetail(w, r, site, true, msg)
		return
	}
	http.Redirect(w, r, "/sites/"+site.SiteKey, http.StatusFound)
}

func (s *Server) postSiteRotate(w http.ResponseWriter, r *http.Request) {
	site, err := s.siteFromPath(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := sites.RotateSecret(r.Context(), s.pool, s.uid(r), site.ID); err != nil {
		s.renderSiteDetail(w, r, site, true, "Could not rotate the secret.")
		return
	}
	http.Redirect(w, r, "/sites/"+site.SiteKey, http.StatusFound)
}

func (s *Server) postSiteDelete(w http.ResponseWriter, r *http.Request) {
	site, err := s.siteFromPath(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// name-retype confirmation, no JS involved
	if strings.TrimSpace(r.FormValue("confirm")) != site.Name {
		s.renderSiteDetail(w, r, site, true, "Type the site name exactly to confirm deletion.")
		return
	}
	if err := sites.Delete(r.Context(), s.pool, s.uid(r), site.ID); err != nil {
		s.renderSiteDetail(w, r, site, true, "Could not delete the site.")
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

// ---- team members (owner-only) ----

func (s *Server) postMemberAdd(w http.ResponseWriter, r *http.Request) {
	site, err := s.siteFromPath(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	err = sites.AddMemberByEmail(r.Context(), s.pool, site.ID, s.uid(r), r.FormValue("email"))
	if err != nil {
		msg := "Could not add the member."
		switch {
		case errors.Is(err, sites.ErrNoSuchUser):
			msg = "No haptcha account with that email. They must sign up first."
		case errors.Is(err, sites.ErrSelf):
			msg = "You already own this site."
		}
		s.renderSiteDetail(w, r, site, true, msg)
		return
	}
	http.Redirect(w, r, "/sites/"+site.SiteKey, http.StatusFound)
}

func (s *Server) postMemberRemove(w http.ResponseWriter, r *http.Request) {
	site, err := s.siteFromPath(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	memberID, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	if err := sites.RemoveMember(r.Context(), s.pool, site.ID, s.uid(r), memberID); err != nil {
		s.renderSiteDetail(w, r, site, true, "Could not remove the member.")
		return
	}
	http.Redirect(w, r, "/sites/"+site.SiteKey, http.StatusFound)
}

// ---- account ----

// getPlayground renders the in-account "you vs the bot" arena. The user plays against
// their own sites (site picker) — the arena drives the real challenge/token/verify flow.
func (s *Server) getPlayground(w http.ResponseWriter, r *http.Request) {
	list, err := sites.ListAccessibleByUser(r.Context(), s.pool, s.uid(r))
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	s.render(w, r, "playground", "Playground", func(p *page) {
		p.Nav = "playground"
		p.Sites = list
	})
}

// getPlaygroundVerify redeems a token for one of the caller's OWN sites, returning the
// score so the arena can show it. Owner-scoped: the secret is looked up server-side and
// never exposed; a token for a site the user doesn't own simply fails to match.
func (s *Server) getPlaygroundVerify(w http.ResponseWriter, r *http.Request) {
	site, _, err := sites.AccessibleBySiteKey(r.Context(), s.pool, r.URL.Query().Get("sitekey"), s.uid(r))
	token := r.URL.Query().Get("token")
	if err != nil || token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]bool{"success": false})
		return
	}
	v := s.cap.SiteVerify(r.Context(), site.Secret, token)
	out := map[string]any{"success": v.Success}
	if v.Score >= 0 {
		out["score"] = v.Score
	}
	if len(v.ErrorCodes) > 0 {
		out["error-codes"] = v.ErrorCodes
	}
	writeJSON(w, http.StatusOK, out)
}

// postPlaygroundConfig saves variant set + difficulty to one of the caller's OWN sites
// straight from the playground, so the change goes live on the very next challenge. Owner-
// scoped; other fields (name, min score, domains, theme, size) are preserved.
func (s *Server) postPlaygroundConfig(w http.ResponseWriter, r *http.Request) {
	site, err := sites.GetBySiteKeyOwned(r.Context(), s.pool, r.FormValue("sitekey"), s.uid(r))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]bool{"ok": false})
		return
	}
	difficulty, _ := strconv.Atoi(r.FormValue("difficulty"))
	updated, err := sites.Update(r.Context(), s.pool, s.uid(r), site.ID, sites.SiteUpdate{
		Name:       site.Name,
		Variants:   r.Form["variant"],
		Difficulty: difficulty,
		MinScore:   site.MinScore,
		Domains:    site.AllowedDomains,
		Theme:      site.Theme,
		Size:       site.Size,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]bool{"ok": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "variants": updated.Variants, "difficulty": updated.Difficulty,
	})
}

func (s *Server) getAccount(w http.ResponseWriter, r *http.Request) {
	s.renderAccount(w, r, "", "")
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, errMsg, okMsg string) {
	var email string
	s.pool.QueryRow(r.Context(), `SELECT email FROM users WHERE id=$1`, s.uid(r)).Scan(&email)
	s.render(w, r, "account", "Account", func(p *page) {
		p.Nav = "account"
		p.Email = email
		p.Error = errMsg
		p.Ok = okMsg
	})
}

// postAccount changes the email or password. Both require the current password — a
// standard re-auth so a hijacked session can't silently take over the account.
func (s *Server) postAccount(w http.ResponseWriter, r *http.Request) {
	uid := s.uid(r)
	current := r.FormValue("current")
	var hash string
	if err := s.pool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, uid).Scan(&hash); err != nil {
		s.renderAccount(w, r, "Could not load your account.", "")
		return
	}
	if !auth.CheckPassword(hash, current) {
		s.renderAccount(w, r, "Current password is incorrect.", "")
		return
	}
	switch r.FormValue("action") {
	case "email":
		email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
		if !validEmail(email) {
			s.renderAccount(w, r, "Enter a valid email.", "")
			return
		}
		if _, err := s.pool.Exec(r.Context(), `UPDATE users SET email=$2 WHERE id=$1`, uid, email); err != nil {
			var pge *pgconn.PgError
			if errors.As(err, &pge) && pge.Code == "23505" {
				s.renderAccount(w, r, "That email is already registered.", "")
			} else {
				s.renderAccount(w, r, "Could not update your email.", "")
			}
			return
		}
		s.renderAccount(w, r, "", "Email updated.")
	case "password":
		np := r.FormValue("new_password")
		if len(np) < 8 {
			s.renderAccount(w, r, "New password must be at least 8 characters.", "")
			return
		}
		nh, err := auth.HashPassword(np)
		if err != nil {
			s.renderAccount(w, r, "Could not update your password.", "")
			return
		}
		if _, err := s.pool.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1`, uid, nh); err != nil {
			s.renderAccount(w, r, "Could not update your password.", "")
			return
		}
		s.renderAccount(w, r, "", "Password updated.")
	default:
		s.renderAccount(w, r, "", "")
	}
}

// ---- public captcha API ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// allowCORS marks a response readable cross-origin. Only /challenge, /token and
// /behavior get it — the widget runs on customer pages. NEVER /siteverify: that is a
// server-to-server call carrying the secret.
func allowCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func (s *Server) getChallenge(w http.ResponseWriter, r *http.Request) {
	allowCORS(w)
	q := r.URL.Query()
	key := q.Get("sitekey")
	// Sandbox overrides (variant/difficulty per request) are honored for the demo site,
	// or — for the in-account Playground — when the caller's session owns this site. A
	// cross-origin production widget carries no session cookie, so its overrides are ignored.
	var sbVariant string
	var sbDifficulty int
	if key != "" && (q.Has("variant") || q.Has("difficulty")) {
		allow := key == s.cfg.DemoSiteKey
		if !allow {
			if uid := s.uid(r); uid != 0 {
				if _, err := sites.GetBySiteKeyOwned(r.Context(), s.pool, key, uid); err == nil {
					allow = true
				}
			}
		}
		if allow {
			sbVariant = q.Get("variant")
			sbDifficulty, _ = strconv.Atoi(q.Get("difficulty"))
		}
	}
	ch, err := s.cap.Challenge(r.Context(), key, originHost(r), sbVariant, sbDifficulty)
	switch {
	case errors.Is(err, captcha.ErrOriginNotAllowed):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin-not-allowed"})
		return
	case err != nil:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown-sitekey"})
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

// originHost extracts the host from the request's Origin (or Referer) header.
func originHost(r *http.Request) string {
	o := r.Header.Get("Origin")
	if o == "" {
		o = r.Header.Get("Referer")
	}
	if o == "" {
		return ""
	}
	u, err := url.Parse(o)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func (s *Server) postToken(w http.ResponseWriter, r *http.Request) {
	allowCORS(w)
	var req struct {
		SiteKey  string          `json:"sitekey"`
		Nonce    string          `json:"nonce"`
		Solution string          `json:"solution"`
		Trace    json.RawMessage `json:"trace"` // optional raw behavioral trace
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad-request"})
		return
	}
	tok, err := s.cap.IssueToken(r.Context(), req.SiteKey, req.Nonce, req.Solution, req.Trace)
	switch {
	case errors.Is(err, captcha.ErrInvalidNonce):
		writeJSON(w, http.StatusOK, map[string]string{"token": "", "error": "invalid-nonce"})
	case errors.Is(err, captcha.ErrInvalidSolution):
		writeJSON(w, http.StatusOK, map[string]string{"token": "", "error": "invalid-solution"})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"token": tok})
	}
}

// postBehavior forwards a captured interactive-challenge trace to the injected analytics
// sink (commercial deployments only; the route is not mounted otherwise). Fire-and-forget
// — it never blocks the visitor's flow.
func (s *Server) postBehavior(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SiteKey   string          `json:"sitekey"`
		Challenge string          `json:"challenge"`
		Trace     json.RawMessage `json:"trace"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
		s.cfg.Sink.Store(r.Context(), req.SiteKey, req.Challenge, req.Trace)
	}
	allowCORS(w)
	w.WriteHeader(http.StatusNoContent)
}

// parseSiteVerify pulls secret+token out of either wire shape: JSON
// {"secret","token"|"response"} or a classic application/x-www-form-urlencoded post
// (secret=&response=) — the reCAPTCHA drop-in requirement.
func parseSiteVerify(r *http.Request) (secret, token string, ok bool) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			return "", "", false
		}
		token = r.PostForm.Get("response")
		if token == "" {
			token = r.PostForm.Get("token")
		}
		return r.PostForm.Get("secret"), token, true
	}
	var req struct{ Secret, Token, Response string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return "", "", false
	}
	token = req.Token
	if token == "" {
		token = req.Response
	}
	return req.Secret, token, true
}

func (s *Server) postSiteVerify(w http.ResponseWriter, r *http.Request) {
	secret, token, ok := parseSiteVerify(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "error-codes": []string{"bad-request"}})
		return
	}
	var codes []string
	if secret == "" {
		codes = append(codes, "missing-input-secret")
	}
	if token == "" {
		codes = append(codes, "missing-input-response")
	}
	if codes != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "error-codes": codes})
		return
	}
	v := s.cap.SiteVerify(r.Context(), secret, token)
	resp := map[string]any{"success": v.Success}
	if v.Score >= 0 {
		resp["score"] = v.Score
	}
	if !v.ChallengeTS.IsZero() {
		resp["challenge_ts"] = v.ChallengeTS.UTC().Format(time.RFC3339)
		resp["hostname"] = v.Hostname
	}
	if len(v.ErrorCodes) > 0 {
		resp["error-codes"] = v.ErrorCodes
	}
	writeJSON(w, http.StatusOK, resp)
}
