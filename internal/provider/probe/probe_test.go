package probe

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/ceozero/cdt-management-go/internal/store"
)

func TestProbeSSRFGuardRejectsNonPublicTargets(t *testing.T) {
	p := NewProber(2, false) // AllowLoopback defaults to false

	blockedIPs := []string{
		"",
		"127.0.0.1",
		"10.0.0.8",
		"172.16.5.4",
		"192.168.1.1",
		"100.64.0.1",
		"169.254.169.254", // Cloud metadata SSRF target!
		"::1",
		"fe80::1",
		"fd00::1234",
	}
	for _, bad := range blockedIPs {
		res := p.Check(store.Server{
			ID:                1,
			PublicIP:          bad,
			HealthCheckMode:   "tcp",
			HealthCheckTarget: "80",
		})
		if res.OK {
			t.Fatalf("SSRF guard failed to block non-public IP %q: %+v", bad, res)
		}
	}
}

func TestProbeTCPAndHTTPAndNoRedirectFollow(t *testing.T) {
	p := NewProber(2, false)
	p.AllowLoopback = true

	// 1. TCP listener pass & closed listener fail
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	resOK := p.Check(store.Server{
		ID:                10,
		PublicIP:          "127.0.0.1",
		HealthCheckMode:   "tcp",
		HealthCheckTarget: portStr,
	})
	if !resOK.OK || !strings.Contains(resOK.Detail, "TCP") {
		t.Fatalf("expected TCP probe OK, got %+v", resOK)
	}

	_ = ln.Close()
	resFail := p.Check(store.Server{
		ID:                10,
		PublicIP:          "127.0.0.1",
		HealthCheckMode:   "tcp",
		HealthCheckTarget: portStr,
	})
	if resFail.OK {
		t.Fatalf("expected closed TCP port probe to fail, got %+v", resFail)
	}

	// 2. HTTP probe: /health -> 200 OK, /down -> 503 fail, /redir -> 302 (not following to SSRF target!)
	redirectFollowed := false
	ssrfTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectFollowed = true
		w.WriteHeader(http.StatusOK)
	}))
	defer ssrfTrap.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/redir":
			http.Redirect(w, r, ssrfTrap.URL+"/secret", http.StatusFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	_, hPortStr, _ := net.SplitHostPort(u.Host)
	if _, err := strconv.Atoi(hPortStr); err != nil {
		t.Fatalf("invalid test server port: %v", err)
	}

	httpOK := p.Check(store.Server{
		ID:                11,
		PublicIP:          "127.0.0.1",
		HealthCheckMode:   "http",
		HealthCheckTarget: hPortStr + "/health",
	})
	if !httpOK.OK || !strings.Contains(httpOK.Detail, "HTTP 200") {
		t.Fatalf("expected HTTP 200 OK, got %+v", httpOK)
	}

	http503 := p.Check(store.Server{
		ID:                11,
		PublicIP:          "127.0.0.1",
		HealthCheckMode:   "http",
		HealthCheckTarget: hPortStr + "/down",
	})
	if http503.OK {
		t.Fatalf("expected HTTP 503 to fail probe, got %+v", http503)
	}

	httpRedir := p.Check(store.Server{
		ID:                11,
		PublicIP:          "127.0.0.1",
		HealthCheckMode:   "http",
		HealthCheckTarget: hPortStr + "/redir",
	})
	if redirectFollowed {
		t.Fatal("HTTP probe MUST NOT follow redirects (SSRF guard)!")
	}
	if !httpRedir.OK || !strings.Contains(httpRedir.Detail, "HTTP 302") {
		t.Fatalf("expected raw 302 status without redirect follow, got %+v", httpRedir)
	}
}
