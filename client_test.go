package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// silentProxy passes TCP connections on to a server. silence() makes the ones
// that are open now go quiet without closing them, as a dead peer does; new
// connections work.
type silentProxy struct {
	addr  string
	mu    sync.Mutex
	open  []chan struct{}
	count int
}

func newSilentProxy(t *testing.T, target string) *silentProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &silentProxy{addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				in.Close()
				continue
			}
			t.Cleanup(func() { in.Close(); out.Close() })
			quiet := make(chan struct{})
			p.mu.Lock()
			p.open = append(p.open, quiet)
			p.count++
			p.mu.Unlock()
			pass := func(dst, src net.Conn) {
				buf := make([]byte, 32*1024)
				for {
					n, err := src.Read(buf)
					select {
					case <-quiet:
						continue // swallow: nothing arrives, nothing is closed
					default:
					}
					if err != nil {
						dst.Close()
						return
					}
					if _, err := dst.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			go pass(out, in)
			go pass(in, out)
		}
	}()
	return p
}

func (p *silentProxy) silence() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, q := range p.open {
		close(q)
	}
	p.open = nil
}

func (p *silentProxy) connections() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.count
}

func http2Client(t *testing.T, srv *httptest.Server, quiet, answer time.Duration) *http.Client {
	t.Helper()
	c := newHTTPClient(quiet, answer)
	c.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return c
}

func newHTTP2Server(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func get(c *http.Client, url string, limit time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	res, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.Proto, nil
}

func TestSilentHTTP2ConnectionIsDropped(t *testing.T) {
	srv := newHTTP2Server(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	p := newSilentProxy(t, srv.Listener.Addr().String())
	c := http2Client(t, srv, 200*time.Millisecond, 200*time.Millisecond)
	url := "https://" + p.addr + "/"

	proto, err := get(c, url, 5*time.Second)
	if err != nil || proto != "HTTP/2.0" {
		t.Fatalf("first call: %q %v, want HTTP/2.0", proto, err)
	}
	if _, err := get(c, url, 5*time.Second); err != nil || p.connections() != 1 {
		t.Fatalf("second call: %v on %d connections, want the shared one", err, p.connections())
	}

	p.silence()
	start := time.Now()
	_, err = get(c, url, 5*time.Second)
	if err == nil {
		t.Fatal("a call on the silent connection got an answer: the proxy is not silent")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the call on the silent connection failed only after %v: the connection was not dropped", took)
	}
	if _, err := get(c, url, 5*time.Second); err != nil || p.connections() != 2 {
		t.Fatalf("the next call: %v on %d connections, want a new one that works", err, p.connections())
	}
}

func TestSlowAnswerIsNotCutOff(t *testing.T) {
	srv := newHTTP2Server(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond) // well past quiet + answer
		_, _ = io.WriteString(w, "ok")
	})
	c := http2Client(t, srv, 200*time.Millisecond, 200*time.Millisecond)
	if _, err := get(c, srv.URL, 10*time.Second); err != nil {
		t.Fatalf("a slow answer was cut off: %v", err)
	}
}

func TestClientKeepsGosDefaults(t *testing.T) {
	c := newHTTPClient(http2QuietBeforePing, http2PingAnswer)
	got, want := c.Transport.(*http.Transport), http.DefaultTransport.(*http.Transport)
	if c.Timeout != 60*time.Second || !got.ForceAttemptHTTP2 || got.Proxy == nil ||
		got.MaxIdleConns != want.MaxIdleConns || got.IdleConnTimeout != want.IdleConnTimeout ||
		got.TLSHandshakeTimeout != want.TLSHandshakeTimeout {
		t.Fatalf("the client differs from Go's default beyond the ping: %+v", got)
	}
}
