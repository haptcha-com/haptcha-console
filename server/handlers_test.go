package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/haptcha-com/haptcha-console/auth"
	"github.com/haptcha-com/haptcha-console/captcha"
	"github.com/haptcha-com/haptcha-console/db"
)

func newTestServer(t *testing.T) http.Handler {
	t.Helper()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	db.Migrate(ctx, pool)
	t.Cleanup(func() { pool.Close() })
	return New(pool, auth.New([]byte("test-secret")), captcha.New(pool), Config{APIBase: "http://test"}).Handler()
}

func randEmail() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "t-" + hex.EncodeToString(b) + "@t.local"
}

func signup(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	form := url.Values{"email": {randEmail()}, "password": {"password123"}}
	req := httptest.NewRequest("POST", "/signup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("signup: want 302, got %d (%s)", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName && c.Value != "" {
			return c
		}
	}
	t.Fatal("signup set no session cookie")
	return nil
}

func TestLandingToggle(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	pool, err := db.Open(context.Background(), dbURL)
	if err != nil {
		t.Fatal(err)
	}
	db.Migrate(context.Background(), pool)
	t.Cleanup(func() { pool.Close() })
	a := auth.New([]byte("s"))

	// Landing off (self-host default): / -> login
	off := New(pool, a, captcha.New(pool), Config{}).Handler()
	rec := httptest.NewRecorder()
	off.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("landing off: want 302 /login, got %d %s", rec.Code, rec.Header().Get("Location"))
	}

	// Landing on: an external file is served at / with the study URL substituted
	lp := filepath.Join(t.TempDir(), "landing.html")
	os.WriteFile(lp, []byte(`<h1>hello</h1><a href="__STUDY_URL__">study</a>`), 0o600)
	on := New(pool, a, captcha.New(pool), Config{LandingPath: lp, StudyURL: "https://study.example"}).Handler()
	rec = httptest.NewRecorder()
	on.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "hello") {
		t.Fatalf("landing on: want 200 serving the external file, got %d", rec.Code)
	}
	if !strings.Contains(body, "https://study.example") || strings.Contains(body, "__STUDY_URL__") {
		t.Fatal("study URL placeholder not substituted")
	}
}

func TestAuthGate(t *testing.T) {
	h := newTestServer(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/dashboard", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("unauth /dashboard should 302 to /login, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestSignupCreateSiteAndVerify(t *testing.T) {
	h := newTestServer(t)
	cookie := signup(t, h)

	form := url.Values{"name": {"mysite"}, "variant": {"pow"}, "difficulty": {"8"}}
	req := httptest.NewRequest("POST", "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("create site: want 302, got %d (%s)", rec.Code, rec.Body.String())
	}

	det := get(t, h, rec.Header().Get("Location"), cookie)
	siteKey := grabKey(det, "Site key")
	secret := grabKey(det, "Secret")
	if siteKey == "" || secret == "" {
		t.Fatalf("could not read site key/secret from detail page")
	}

	var ch struct {
		Nonce      string `json:"nonce"`
		Difficulty int    `json:"difficulty"`
	}
	api(t, h, "GET", "/challenge?sitekey="+url.QueryEscape(siteKey), "", &ch)
	if ch.Difficulty != 8 {
		t.Fatalf("difficulty from site not applied: %d", ch.Difficulty)
	}
	var tok struct{ Token string }
	api(t, h, "POST", "/token",
		`{"SiteKey":"`+siteKey+`","Nonce":"`+ch.Nonce+`","Solution":"`+solvePow(ch.Nonce, ch.Difficulty)+`"}`, &tok)
	if tok.Token == "" {
		t.Fatal("token endpoint returned empty token for a valid solve")
	}
	var verify struct{ Success bool }
	api(t, h, "POST", "/siteverify", `{"Secret":"`+secret+`","Token":"`+tok.Token+`"}`, &verify)
	if !verify.Success {
		t.Fatal("siteverify should pass with valid secret+token")
	}

	// round 2, form-encoded siteverify (the reCAPTCHA drop-in shape)
	api(t, h, "GET", "/challenge?sitekey="+url.QueryEscape(siteKey), "", &ch)
	api(t, h, "POST", "/token",
		`{"sitekey":"`+siteKey+`","nonce":"`+ch.Nonce+`","solution":"`+solvePow(ch.Nonce, ch.Difficulty)+`"}`, &tok)
	vform := url.Values{"secret": {secret}, "response": {tok.Token}}
	freq := httptest.NewRequest("POST", "/siteverify", strings.NewReader(vform.Encode()))
	freq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	frec := httptest.NewRecorder()
	h.ServeHTTP(frec, freq)
	var fv struct {
		Success     bool   `json:"success"`
		ChallengeTS string `json:"challenge_ts"`
		Hostname    string `json:"hostname"`
	}
	json.Unmarshal(frec.Body.Bytes(), &fv)
	if frec.Code != 200 || !fv.Success || fv.ChallengeTS == "" {
		t.Fatalf("form siteverify: %d %s", frec.Code, frec.Body.String())
	}
	if frec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("/siteverify must never send CORS headers")
	}
}

func TestAllowedDomainsEnforced(t *testing.T) {
	h := newTestServer(t)
	cookie := signup(t, h)

	form := url.Values{"name": {"s"}, "variant": {"pow"}, "difficulty": {"8"}, "domains": {"ok.com"}}
	req := httptest.NewRequest("POST", "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	det := get(t, h, rec.Header().Get("Location"), cookie)
	siteKey := grabKey(det, "Site key")

	challenge := func(origin string) int {
		r := httptest.NewRequest("GET", "/challenge?sitekey="+url.QueryEscape(siteKey), nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := challenge("https://ok.com"); code != 200 {
		t.Fatalf("allowed origin should get 200, got %d", code)
	}
	if code := challenge("https://evil.com"); code != http.StatusForbidden {
		t.Fatalf("disallowed origin should get 403, got %d", code)
	}
}

// A crafted POST with only invalid variants must not error — it falls back to pow and the
// site is created (checkboxes can't send bad values; a hand-rolled request just fails closed).
func TestBadVariantFallsBack(t *testing.T) {
	h := newTestServer(t)
	cookie := signup(t, h)
	form := url.Values{"name": {"beta"}, "variant": {"spinning-cube"}, "difficulty": {"12"}}
	req := httptest.NewRequest("POST", "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound { // redirect to the new site = created
		t.Fatalf("invalid variant should fall back and create, got %d (%s)", rec.Code, rec.Body.String())
	}
}

// TestTamperedCookie needs no DB: the signature check rejects the cookie before any query.
func TestTamperedCookie(t *testing.T) {
	h := New(nil, auth.New([]byte("real-secret")), captcha.New(nil), Config{}).Handler()
	forged := auth.New([]byte("attacker-secret")).Sign(1, time.Hour, time.Now())
	req := httptest.NewRequest("GET", "/dashboard", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: forged})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("tampered cookie must redirect to login, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

// TestParseSiteVerify covers both wire shapes without a DB.
func TestParseSiteVerify(t *testing.T) {
	// form-encoded (the reCAPTCHA drop-in shape)
	req := httptest.NewRequest("POST", "/siteverify", strings.NewReader("secret=sec&response=tok"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if sec, tok, ok := parseSiteVerify(req); !ok || sec != "sec" || tok != "tok" {
		t.Fatalf("form: %q %q %v", sec, tok, ok)
	}
	// JSON with "response"
	req = httptest.NewRequest("POST", "/siteverify", strings.NewReader(`{"secret":"s2","response":"t2"}`))
	req.Header.Set("Content-Type", "application/json")
	if sec, tok, ok := parseSiteVerify(req); !ok || sec != "s2" || tok != "t2" {
		t.Fatalf("json response: %q %q %v", sec, tok, ok)
	}
	// legacy JSON with "token", no content type
	req = httptest.NewRequest("POST", "/siteverify", strings.NewReader(`{"secret":"s3","token":"t3"}`))
	if sec, tok, ok := parseSiteVerify(req); !ok || sec != "s3" || tok != "t3" {
		t.Fatalf("legacy json: %q %q %v", sec, tok, ok)
	}
	// garbage
	req = httptest.NewRequest("POST", "/siteverify", strings.NewReader(`{{{`))
	if _, _, ok := parseSiteVerify(req); ok {
		t.Fatal("garbage body must not parse")
	}
}

// --- helpers ---

func get(t *testing.T, h http.Handler, path string, cookie *http.Cookie) string {
	req := httptest.NewRequest("GET", path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.String()
}

func api(t *testing.T, h http.Handler, method, path, body string, out any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s %s: got %d (%s)", method, path, rec.Code, rec.Body.String())
	}
	if out != nil {
		json.Unmarshal(rec.Body.Bytes(), out)
	}
}

func grabKey(html, label string) string {
	i := strings.Index(html, label)
	if i < 0 {
		return ""
	}
	rest := html[i:]
	j := strings.Index(rest, `class="key"`)
	if j < 0 {
		return ""
	}
	rest = rest[j:]
	g := strings.Index(rest, ">") // skip any attributes after the class (e.g. id="…")
	if g < 0 {
		return ""
	}
	rest = rest[g+1:]
	k := strings.Index(rest, "<")
	if k < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:k])
}

func solvePow(nonce string, difficulty int) string {
	for i := 0; ; i++ {
		s := strconv.Itoa(i)
		h := sha256.Sum256([]byte(nonce + s))
		n := 0
		for _, x := range h {
			if x == 0 {
				n += 8
				continue
			}
			n += bits.LeadingZeros8(x)
			break
		}
		if n >= difficulty {
			return s
		}
	}
}
