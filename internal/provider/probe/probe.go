package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/store"
)

type Result struct {
	OK     bool
	Detail string
}

type Prober interface {
	Check(srv store.Server) Result
}

type NetProber struct {
	Timeout       time.Duration
	DryRun        bool
	AllowLoopback bool // true ONLY in unit tests

	mu        sync.Mutex
	mockFails map[int64]string
}

func NewProber(timeoutSec float64, dryRun bool) *NetProber {
	if timeoutSec <= 0 || timeoutSec > 10 {
		timeoutSec = 4
	}
	return &NetProber{
		Timeout:   time.Duration(timeoutSec * float64(time.Second)),
		DryRun:    dryRun,
		mockFails: make(map[int64]string),
	}
}

func (p *NetProber) SetMockFailure(serverID int64, errMsg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if errMsg == "" {
		delete(p.mockFails, serverID)
	} else {
		p.mockFails[serverID] = errMsg
	}
}

func (p *NetProber) pickSafeTargetIP(srv store.Server) (string, error) {
	ip := strings.TrimSpace(srv.PublicIP)
	if ip == "" {
		ip = strings.TrimSpace(srv.IPv6Addr)
	}
	if ip == "" {
		return "", fmt.Errorf("实例当前无公网 IP")
	}
	if p.AllowLoopback && (ip == "127.0.0.1" || ip == "::1") {
		return ip, nil
	}
	// Strict SSRF protection: only allow verified globally routable public IPv4 or IPv6
	if !cloudflare.IsPublicIPv4(ip) && !cloudflare.IsPublicIPv6(ip) {
		return "", fmt.Errorf("拒绝探测非公网地址 %s", ip)
	}
	return ip, nil
}

func (p *NetProber) Check(srv store.Server) Result {
	mode := store.NormalizeHealthMode(srv.HealthCheckMode)
	target := strings.TrimSpace(srv.HealthCheckTarget)
	if mode == "" || target == "" {
		return Result{OK: true}
	}

	if p.DryRun {
		p.mu.Lock()
		failMsg := p.mockFails[srv.ID]
		p.mu.Unlock()
		if failMsg != "" {
			return Result{OK: false, Detail: failMsg}
		}
		return Result{OK: true, Detail: fmt.Sprintf("DRY RUN %s %s 正常", strings.ToUpper(mode), target)}
	}

	ip, err := p.pickSafeTargetIP(srv)
	if err != nil {
		return Result{OK: false, Detail: err.Error()}
	}

	start := time.Now()
	switch mode {
	case "tcp":
		port, err := strconv.Atoi(target)
		if err != nil || port < 1 || port > 65535 {
			return Result{OK: false, Detail: "端口配置无效"}
		}
		addr := net.JoinHostPort(ip, strconv.Itoa(port))
		conn, dErr := net.DialTimeout("tcp", addr, p.Timeout)
		if dErr != nil {
			return Result{OK: false, Detail: fmt.Sprintf("TCP :%d 连接失败", port)}
		}
		_ = conn.Close()
		ms := max(1, int(time.Since(start).Milliseconds()))
		return Result{OK: true, Detail: fmt.Sprintf("TCP :%d 正常 (%dms)", port, ms)}

	case "http":
		scheme := "http"
		rest := target
		if strings.HasPrefix(rest, "https://") {
			scheme = "https"
			rest = strings.TrimPrefix(rest, "https://")
		} else if strings.HasPrefix(rest, "http://") {
			rest = strings.TrimPrefix(rest, "http://")
		}
		rest = strings.TrimPrefix(rest, ":")
		port := "80"
		if scheme == "https" {
			port = "443"
		}
		pathPart := "/"
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			if slash > 0 {
				port = rest[:slash]
			}
			pathPart = rest[slash:]
		} else if rest != "" {
			port = rest
		}
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return Result{OK: false, Detail: "HTTP 探针端口无效"}
		}

		dialAddr := net.JoinHostPort(ip, strconv.Itoa(pNum))
		dialer := &net.Dialer{Timeout: p.Timeout}
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // probing raw instance IP directly
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", dialAddr)
			},
		}
		cli := &http.Client{
			Timeout:   p.Timeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // never follow redirects (SSRF guard)
			},
		}
		reqURL := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(ip, strconv.Itoa(pNum)), pathPart)
		req, rErr := http.NewRequest(http.MethodGet, reqURL, nil)
		if rErr != nil {
			return Result{OK: false, Detail: "构造 HTTP 探针失败"}
		}
		req.Header.Set("User-Agent", "CDT-Management-HealthProbe/1.0")
		resp, hErr := cli.Do(req)
		if hErr != nil {
			return Result{OK: false, Detail: fmt.Sprintf("HTTP :%d%s 无响应", pNum, pathPart)}
		}
		_ = resp.Body.Close()
		ms := max(1, int(time.Since(start).Milliseconds()))
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return Result{OK: true, Detail: fmt.Sprintf("HTTP %d (%dms)", resp.StatusCode, ms)}
		}
		return Result{OK: false, Detail: fmt.Sprintf("HTTP 状态码 %d", resp.StatusCode)}
	default:
		return Result{OK: true}
	}
}
