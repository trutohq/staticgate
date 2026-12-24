package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type jsonLog struct {
	Timestamp  string `json:"timestamp"`
	Method     string `json:"method,omitempty"`
	TargetURL  string `json:"target_url,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	Error      string `json:"error,omitempty"`
	Message    string `json:"message,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// remove hop-by-hop headers that must not be forwarded
func sanitizeHeaders(h http.Header) {
	hopHeaders := []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// maskSecret shows only the first and last 4 characters of a long value.
func maskSecret(s string) string {
	if len(s) > 8 {
		return s[:4] + "..." + s[len(s)-4:]
	}
	return "***"
}

// loadAPIKeys returns every key the gate accepts: STATICGATE_API_KEY (used
// as is, like before) followed by each entry of STATICGATE_API_KEYS
// (comma-separated, spaces trimmed, empty entries ignored). Duplicates are
// dropped. An empty result means every request is refused.
func loadAPIKeys(getenv func(string) string) []string {
	var keys []string
	seen := make(map[string]struct{})
	add := func(k string) {
		if k == "" {
			return
		}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	add(getenv("STATICGATE_API_KEY"))
	for _, k := range strings.Split(getenv("STATICGATE_API_KEYS"), ",") {
		add(strings.TrimSpace(k))
	}
	return keys
}

// tokenMatchesAny compares the token with every key in constant time and
// does not stop at the first match.
func tokenMatchesAny(token string, keys []string) bool {
	matched := 0
	for _, k := range keys {
		matched |= subtle.ConstantTimeCompare([]byte(token), []byte(k))
	}
	return matched == 1
}

// manualRedirects reports whether the caller asked the gate not to follow
// redirects: `Truto-Redirect: manual` or `Truto-Follow-Redirects: false`.
func manualRedirects(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Truto-Redirect")), "manual") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Truto-Follow-Redirects")), "false")
}

func validateTokenHeader(r *http.Request, keys []string) bool {
	token := strings.TrimSpace(r.Header.Get("Truto-StaticGate-Token"))
	if token == "" {
		logJSON(jsonLog{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Message:   "token validation failed: empty token",
		})
		return false
	}
	isValid := tokenMatchesAny(token, keys)
	if !isValid {
		// Log token info for debugging (masked for security)
		maskedToken := maskSecret(token)
		logJSON(jsonLog{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Message:   "token validation failed: token mismatch",
			Error:     "received token: " + maskedToken,
		})
	}
	return isValid
}

// doRequestWithRedirects is a generic redirect handler:
// - Works for all methods.
// - Replays bodies safely using bodyBytes.
// - Implements browser-like semantics for 301/302/303 vs 307/308.
// - Detects simple URL loops and caps total redirects.
func doRequestWithRedirects(
	ctx context.Context,
	client *http.Client,
	method string,
	startURL *url.URL,
	headers http.Header,
	bodyBytes []byte,
	maxRedirects int,
) (*http.Response, *url.URL, error) {

	currentMethod := method
	currentURL := startURL
	visited := make(map[string]struct{})

	for i := 0; i <= maxRedirects; i++ {
		// Build body for this attempt
		var body io.ReadCloser
		if len(bodyBytes) > 0 && currentMethod != http.MethodGet && currentMethod != http.MethodHead {
			body = io.NopCloser(bytes.NewReader(bodyBytes))
		} else {
			body = nil
		}

		req, err := http.NewRequestWithContext(ctx, currentMethod, currentURL.String(), body)
		if err != nil {
			return nil, currentURL, err
		}
		// Clone headers
		req.Header = headers.Clone()
		sanitizeHeaders(req.Header)

		resp, err := client.Do(req)
		if err != nil {
			return nil, currentURL, err
		}

		// If not a redirect or no Location header, we are done.
		if resp.StatusCode < 300 || resp.StatusCode > 399 {
			return resp, currentURL, nil
		}
		loc := resp.Header.Get("Location")
		if loc == "" {
			// No Location, nothing to follow.
			return resp, currentURL, nil
		}

		// Resolve next URL
		locURL, err := url.Parse(loc)
		if err != nil {
			return resp, currentURL, nil
		}
		nextURL := currentURL.ResolveReference(locURL)

		// Log redirect hop
		logJSON(jsonLog{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Method:     currentMethod,
			TargetURL:  currentURL.String() + " -> " + nextURL.String(),
			StatusCode: resp.StatusCode,
			Message:    "upstream redirect",
		})

		// Detect loop by URL
		if _, seen := visited[nextURL.String()]; seen {
			// We already visited this URL. Return the redirect response as-is.
			return resp, nextURL, nil
		}
		visited[nextURL.String()] = struct{}{}

		// Close intermediate response body before next hop
		_ = resp.Body.Close()

		// Decide next method/body semantics per status code.

		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
			// 301, 302, 303: browsers switch non-GET/HEAD to GET and drop body.
			if currentMethod != http.MethodGet && currentMethod != http.MethodHead {
				currentMethod = http.MethodGet
				bodyBytes = nil
			}
		case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			// 307, 308: must preserve method and body per RFC.
			// We already handle body replay via bodyBytes, so nothing to change.
		default:
			// Other 3xx: do nothing special.
		}

		currentURL = nextURL
	}

	// Too many redirects
	return nil, currentURL, &url.Error{
		Op:  currentMethod,
		URL: currentURL.String(),
		Err: io.EOF,
	}
}

// doRequestNoRedirects sends one request and returns the response as it
// came, a 3xx included. The client must not follow redirects itself.
func doRequestNoRedirects(
	ctx context.Context,
	client *http.Client,
	method string,
	targetURL *url.URL,
	headers http.Header,
	bodyBytes []byte,
) (*http.Response, error) {
	var body io.Reader
	if len(bodyBytes) > 0 && method != http.MethodGet && method != http.MethodHead {
		body = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header = headers.Clone()
	sanitizeHeaders(req.Header)
	return client.Do(req)
}

func forwardHandler(apiKeys []string, httpClient *http.Client) http.HandlerFunc {
	// A copy of the client that never follows redirects, for manual mode.
	manualClient := *httpClient
	manualClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		if r.URL.Path == "/up" && r.Method == http.MethodGet {
			duration := time.Since(start)
			writeJSON(w, http.StatusOK, map[string]string{"status": "up"})
			logJSON(jsonLog{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				Method:     r.Method,
				TargetURL:  "/up",
				StatusCode: http.StatusOK,
				DurationMs: duration.Milliseconds(),
				Message:    "health check",
			})
			return
		}

		if len(apiKeys) == 0 || !validateTokenHeader(r, apiKeys) {
			duration := time.Since(start)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			logJSON(jsonLog{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				Method:     r.Method,
				StatusCode: http.StatusUnauthorized,
				DurationMs: duration.Milliseconds(),
				Error:      "unauthorized",
			})
			return
		}

		// From here on, every response to a manual-mode request says so.
		manual := manualRedirects(r)
		if manual {
			w.Header().Set("Truto-Redirect", "manual")
		}

		rawTarget := r.Header.Get("Truto-Target-URL")
		if rawTarget == "" {
			duration := time.Since(start)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing Truto-Target-URL header"})
			logJSON(jsonLog{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				Method:     r.Method,
				StatusCode: http.StatusBadRequest,
				DurationMs: duration.Milliseconds(),
				Error:      "missing Truto-Target-URL header",
			})
			return
		}

		targetURL, err := url.Parse(rawTarget)
		if err != nil || !(targetURL.Scheme == "http" || targetURL.Scheme == "https") || targetURL.Host == "" {
			duration := time.Since(start)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Truto-Target-URL"})
			logJSON(jsonLog{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				Method:     r.Method,
				StatusCode: http.StatusBadRequest,
				DurationMs: duration.Milliseconds(),
				Error:      "invalid Truto-Target-URL",
			})
			return
		}

		// Read request body for reuse across potential redirects
		var payload []byte
		if r.Body != nil {
			payload, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
		}

		// Prepare headers for upstream (exclude Truto-* headers)
		upstreamHeaders := make(http.Header)
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, "truto-") {
				continue
			}
			for _, v := range vals {
				upstreamHeaders.Add(k, v)
			}
		}
		sanitizeHeaders(upstreamHeaders)

		var resp *http.Response
		finalURL := targetURL
		if manual {
			resp, err = doRequestNoRedirects(
				r.Context(),
				&manualClient,
				r.Method,
				targetURL,
				upstreamHeaders,
				payload,
			)
		} else {
			resp, finalURL, err = doRequestWithRedirects(
				r.Context(),
				httpClient,
				r.Method,
				targetURL,
				upstreamHeaders,
				payload,
				10, // maxRedirects
			)
		}
		duration := time.Since(start)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream request error"})
			logJSON(jsonLog{
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				Method:     r.Method,
				TargetURL:  finalURL.String(),
				StatusCode: http.StatusBadGateway,
				DurationMs: duration.Milliseconds(),
				Error:      err.Error(),
			})
			return
		}
		defer resp.Body.Close()

		// Write back response
		for k, vals := range resp.Header {
			// Avoid hop-by-hop headers
			if strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Connection") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		if manual {
			// The gate's own marker wins over any upstream header of that name.
			w.Header().Set("Truto-Redirect", "manual")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)

		logJSON(jsonLog{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Method:     r.Method,
			TargetURL:  finalURL.String(),
			StatusCode: resp.StatusCode,
			DurationMs: duration.Milliseconds(),
		})
	}
}

// All calls to one HTTP/2 host share a few connections. When such a connection
// goes silent (the other side is gone and says nothing), Go keeps giving new
// calls to it, and each one waits for the client's 60 s timeout, until Linux
// drops the connection about 15 minutes later. On 23 and 24 December 2026 that
// made hundreds of calls to graph.microsoft.com end in 502. So: a connection
// that is quiet for http2QuietBeforePing gets a ping, and without an answer in
// http2PingAnswer it is closed. Calls on it fail after 20 s at most, and the
// next call opens a new connection. A slow answer is not cut off: a server that
// is still working on it answers the ping.
const (
	http2QuietBeforePing = 15 * time.Second
	http2PingAnswer      = 5 * time.Second
)

// newHTTPClient is the client for every upstream call: Go's default transport
// plus the ping above.
func newHTTPClient(quietBeforePing, pingAnswer time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: quietBeforePing,
		PingTimeout:     pingAnswer,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   60 * time.Second,
	}
}

func logJSON(entry jsonLog) {
	b, err := json.Marshal(entry)
	if err != nil {
		log.Printf("{\"timestamp\":%q,\"message\":%q}", time.Now().UTC().Format(time.RFC3339Nano), "failed to marshal log")
		return
	}
	log.Println(string(b))
}

func main() {
	apiKeys := loadAPIKeys(os.Getenv)
	port := getEnv("PORT", "80")

	// Log API key info for debugging (masked for security)
	maskedApiKey := "(empty)"
	if len(apiKeys) > 0 {
		masked := make([]string, len(apiKeys))
		for i, k := range apiKeys {
			masked[i] = maskSecret(k)
		}
		maskedApiKey = strings.Join(masked, " | ")
	}
	logJSON(jsonLog{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Message:   "staticgate configuration",
		Error:     "API key: " + maskedApiKey + ", port: " + port,
	})

	httpClient := newHTTPClient(http2QuietBeforePing, http2PingAnswer)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           http.HandlerFunc(forwardHandler(apiKeys, httpClient)),
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Graceful shutdown
	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		logJSON(jsonLog{Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Message: "staticgate starting"})
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logJSON(jsonLog{Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Error: err.Error(), Message: "server error"})
		}
	}()

	<-done
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	logJSON(jsonLog{Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Message: "staticgate stopped"})
}
