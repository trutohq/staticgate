package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

// upstream is a fake target: /redirect answers 302 to /final, /final answers
// 200. It records the headers of the last request and counts hits on /final.
type upstream struct {
	srv        *httptest.Server
	mu         sync.Mutex
	finalHits  int
	lastHeader http.Header
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.lastHeader = r.Header.Clone()
		u.mu.Unlock()
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "/final")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "moved")
		case "/final":
			u.mu.Lock()
			u.finalHits++
			u.mu.Unlock()
			_, _ = io.WriteString(w, "final")
		default:
			_, _ = io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) hits() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.finalHits
}

func (u *upstream) header() http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastHeader
}

// newGate starts the gate with the keys read from the environment, the same
// way main does.
func newGate(t *testing.T) *httptest.Server {
	t.Helper()
	keys := loadAPIKeys(os.Getenv)
	gate := httptest.NewServer(forwardHandler(keys, &http.Client{Timeout: 10 * time.Second}))
	t.Cleanup(gate.Close)
	return gate
}

func setKeys(t *testing.T, single, list string) {
	t.Helper()
	t.Setenv("STATICGATE_API_KEY", single)
	t.Setenv("STATICGATE_API_KEYS", list)
}

// call sends one request to the gate. The test's own client never follows
// redirects, so a 3xx from the gate is seen as it is.
func call(t *testing.T, gate *httptest.Server, token, target string, extra map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, gate.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Truto-StaticGate-Token", token)
	}
	if target != "" {
		req.Header.Set("Truto-Target-URL", target)
	}
	for k, v := range extra {
		// Raw map write: the name goes on the wire exactly as written.
		req.Header[k] = []string{v}
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestTokenFromSingleKeyVar(t *testing.T) {
	setKeys(t, "single-key-0001", "")
	up := newUpstream(t)
	gate := newGate(t)

	resp, body := call(t, gate, "single-key-0001", up.srv.URL+"/final", nil)
	if resp.StatusCode != http.StatusOK || body != "final" {
		t.Fatalf("got %d %q, want 200 \"final\"", resp.StatusCode, body)
	}
}

func TestTokenFromKeysList(t *testing.T) {
	setKeys(t, "", " list-key-aaaa , ,list-key-bbbb,")
	up := newUpstream(t)
	gate := newGate(t)

	for _, token := range []string{"list-key-aaaa", "list-key-bbbb"} {
		resp, body := call(t, gate, token, up.srv.URL+"/final", nil)
		if resp.StatusCode != http.StatusOK || body != "final" {
			t.Fatalf("token %s: got %d %q, want 200 \"final\"", token, resp.StatusCode, body)
		}
	}
}

func TestBothVarsTogether(t *testing.T) {
	setKeys(t, "single-key-0001", "list-key-aaaa,list-key-bbbb")
	up := newUpstream(t)
	gate := newGate(t)

	for _, token := range []string{"single-key-0001", "list-key-aaaa", "list-key-bbbb"} {
		resp, _ := call(t, gate, token, up.srv.URL+"/final", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token %s: got %d, want 200", token, resp.StatusCode)
		}
	}
}

func TestWrongTokenIs401(t *testing.T) {
	setKeys(t, "single-key-0001", "list-key-aaaa")
	up := newUpstream(t)
	gate := newGate(t)

	for _, token := range []string{"wrong-key-9999", "list-key-aaa", "", " , "} {
		resp, _ := call(t, gate, token, up.srv.URL+"/final", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: got %d, want 401", token, resp.StatusCode)
		}
	}
	if up.hits() != 0 {
		t.Fatalf("upstream was called %d times after a bad token", up.hits())
	}
}

func TestNoKeysConfiguredRejectsEverything(t *testing.T) {
	setKeys(t, "", " , ,")
	up := newUpstream(t)
	gate := newGate(t)

	resp, _ := call(t, gate, "anything-at-all", up.srv.URL+"/final", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401 with no keys configured", resp.StatusCode)
	}
}

func assertManualRedirect(t *testing.T, up *upstream, resp *http.Response, body string) {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("got status %d, want 302 unfollowed", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/final" {
		t.Fatalf("got Location %q, want \"/final\"", loc)
	}
	if body != "moved" {
		t.Fatalf("got body %q, want the upstream 302 body \"moved\"", body)
	}
	if got := resp.Header.Values("Truto-Redirect"); len(got) != 1 || got[0] != "manual" {
		t.Fatalf("got Truto-Redirect %q, want exactly [\"manual\"]", got)
	}
	if up.hits() != 0 {
		t.Fatalf("the gate followed the redirect (%d hits on /final)", up.hits())
	}
}

func TestManualModeTrutoRedirect(t *testing.T) {
	setKeys(t, "single-key-0001", "")
	up := newUpstream(t)
	gate := newGate(t)

	resp, body := call(t, gate, "single-key-0001", up.srv.URL+"/redirect",
		map[string]string{"Truto-Redirect": "manual"})
	assertManualRedirect(t, up, resp, body)
}

func TestManualModeFollowRedirectsFalse(t *testing.T) {
	setKeys(t, "", "list-key-aaaa")
	up := newUpstream(t)
	gate := newGate(t)

	// Lower-case name and upper-case value: both are case-insensitive.
	resp, body := call(t, gate, "list-key-aaaa", up.srv.URL+"/redirect",
		map[string]string{"truto-follow-redirects": "FALSE"})
	assertManualRedirect(t, up, resp, body)
}

func TestDefaultModeFollowsRedirect(t *testing.T) {
	setKeys(t, "single-key-0001", "")
	up := newUpstream(t)
	gate := newGate(t)

	for _, extra := range []map[string]string{
		nil,
		{"Truto-Follow-Redirects": "true"},
		{"Truto-Redirect": "follow"},
	} {
		resp, body := call(t, gate, "single-key-0001", up.srv.URL+"/redirect", extra)
		if resp.StatusCode != http.StatusOK || body != "final" {
			t.Fatalf("headers %v: got %d %q, want the final 200", extra, resp.StatusCode, body)
		}
		if v := resp.Header.Get("Truto-Redirect"); v != "" {
			t.Fatalf("headers %v: got Truto-Redirect %q in default mode", extra, v)
		}
	}
}

func TestManualMode401HasNoTrutoRedirectHeader(t *testing.T) {
	setKeys(t, "single-key-0001", "")
	up := newUpstream(t)
	gate := newGate(t)

	resp, _ := call(t, gate, "wrong-key-9999", up.srv.URL+"/redirect",
		map[string]string{"Truto-Redirect": "manual"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", resp.StatusCode)
	}
	if v, ok := resp.Header["Truto-Redirect"]; ok {
		t.Fatalf("401 carries Truto-Redirect %q", v)
	}
}

func TestManualModeGateErrorsCarryHeader(t *testing.T) {
	setKeys(t, "single-key-0001", "")
	gate := newGate(t)

	resp, _ := call(t, gate, "single-key-0001", "",
		map[string]string{"Truto-Redirect": "manual"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d, want 400 for a missing target", resp.StatusCode)
	}
	if v := resp.Header.Get("Truto-Redirect"); v != "manual" {
		t.Fatalf("got Truto-Redirect %q on the gate's 400, want \"manual\"", v)
	}
}

func TestControlHeadersNotForwarded(t *testing.T) {
	setKeys(t, "single-key-0001", "")
	up := newUpstream(t)
	gate := newGate(t)

	call(t, gate, "single-key-0001", up.srv.URL+"/final", map[string]string{
		"Truto-Redirect":         "manual",
		"Truto-Follow-Redirects": "false",
		"X-Keep-Me":              "yes",
	})
	h := up.header()
	for _, name := range []string{"Truto-Redirect", "Truto-Follow-Redirects", "Truto-Staticgate-Token", "Truto-Target-Url"} {
		if v := h.Get(name); v != "" {
			t.Fatalf("upstream received %s: %q", name, v)
		}
	}
	if h.Get("X-Keep-Me") != "yes" {
		t.Fatalf("an ordinary header was not forwarded")
	}
}

func TestTokenMatchesAny(t *testing.T) {
	keys := []string{"aaaa-1111", "bbbb-2222"}
	cases := map[string]bool{
		"aaaa-1111":  true,
		"bbbb-2222":  true,
		"aaaa-111":   false,
		"aaaa-11111": false,
		"":           false,
	}
	for token, want := range cases {
		if got := tokenMatchesAny(token, keys); got != want {
			t.Fatalf("tokenMatchesAny(%q) = %v, want %v", token, got, want)
		}
	}
	if tokenMatchesAny("", nil) {
		t.Fatal("an empty key list matched an empty token")
	}
}
