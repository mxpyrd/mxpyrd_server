// Package web is the browser controller ("WEB 主控") of mxpyrd-server.
//
// It serves a static page over HTTPS and one WebSocket endpoint. The page
// asks for a device by ID (or, when allowed, a LAN address); the gateway
// reaches the host the same way a desktop viewer does (through this
// server's ID service and relay) and then only copies bytes between the
// WebSocket and the host. The password handshake and the AES-256-GCM
// session run inside the browser, so the gateway never sees the password
// or the picture: the session stays end-to-end encrypted.
//
// Browsers only offer WebCodecs and WebCrypto on secure pages, so the page
// is always served over HTTPS. Without a configured certificate a
// self-signed one is generated and kept next to the ID database.
package web

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"

	"mxpyrd/internal/transport"
)

//go:embed static
var staticFS embed.FS

// Options configures the gateway.
type Options struct {
	Listen   string // e.g. ":9529"
	CertFile string // PEM; empty = self-signed in CertDir
	KeyFile  string
	CertDir  string
	// Server is where the gateway reaches the ID service: this process
	// ("127.0.0.1:9528" or "tls://127.0.0.1:9528").
	Server      string
	InsecureTLS bool
	AccessKey   string
	// Token is the default 配对凭据 for devices on this server; the page may
	// send its own.
	Token string
	// AllowLAN lets the page connect to "ip:port" directly from this
	// machine (private addresses only).
	AllowLAN bool
	// P2P (test3): reach hosts directly over UDP hole punching first, the
	// relay only when that fails. STUN lists extra STUN servers so the
	// gateway learns its public address behind a cloud NAT.
	P2P        bool
	STUN       []string
	P2PTimeout time.Duration
	// AllowOrigins lists other sites ("https://example.com") whose pages may
	// use this gateway; the gateway's own page is always allowed.
	AllowOrigins []string
	// NoPage: serve only /ws, /config.json and /cert.pem (page hosted elsewhere).
	NoPage      bool
	MaxSessions int
	Version     string
	Logf        func(format string, args ...interface{})
}

// Gateway is a running web controller.
type Gateway struct {
	opts   Options
	active atomic.Int32
	mu     sync.Mutex
}

// New checks the options.
func New(o Options) *Gateway {
	if o.MaxSessions <= 0 {
		o.MaxSessions = 20
	}
	if o.Logf == nil {
		o.Logf = func(string, ...interface{}) {}
	}
	return &Gateway{opts: o}
}

// ListenAndServe blocks serving HTTPS.
func (g *Gateway) ListenAndServe() error {
	cert, self, err := loadOrCreateCert(g.opts.CertFile, g.opts.KeyFile, g.opts.CertDir)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", g.opts.Listen)
	if err != nil {
		return err
	}
	if self != "" {
		g.opts.Logf("web: self-signed certificate %s (browsers warn once; import it to trust it)", self)
	}
	g.opts.Logf("web: browser controller on https://%s", ln.Addr())
	srv := &http.Server{
		Handler:           g.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	return srv.ServeTLS(ln, "", "")
}

// Handler serves the page, /config.json and /ws.
func (g *Gateway) Handler() http.Handler {
	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServer(http.FS(sub))
	mux := http.NewServeMux()
	mux.HandleFunc("/config.json", func(w http.ResponseWriter, r *http.Request) {
		g.cors(w, r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"version":  g.opts.Version,
			"hasToken": g.opts.Token != "",
			"allowLAN": g.opts.AllowLAN,
		})
	})
	mux.Handle("/ws", websocket.Server{Handler: g.serveWS, Handshake: g.checkOrigin})
	mux.HandleFunc("/cert.pem", func(w http.ResponseWriter, r *http.Request) {
		g.cors(w, r)
		if b := certPEM(g.opts.CertFile, g.opts.CertDir); b != nil {
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Content-Disposition", `attachment; filename="mxpyrd-web.crt"`)
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	})
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.opts.NoPage {
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte("mxpyrd web gateway: the page is hosted elsewhere ([web] page = false).\n"))
				return
			}
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		files.ServeHTTP(w, r)
	}))
	return mux
}

// originAllowed: the gateway's own page, or a site listed in allow_origins.
// Any other site must not be able to drive a visitor's browser through it.
func (g *Gateway) originAllowed(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, host) {
		return true
	}
	o := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, a := range g.opts.AllowOrigins {
		a = strings.ToLower(strings.TrimRight(strings.TrimSpace(a), "/"))
		if a == "*" || a == o {
			return true
		}
	}
	return false
}

func (g *Gateway) cors(w http.ResponseWriter, r *http.Request) {
	o := r.Header.Get("Origin")
	if o == "" || !g.originAllowed(o, r.Host) {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", o)
	w.Header().Add("Vary", "Origin")
}

func (g *Gateway) checkOrigin(cfg *websocket.Config, r *http.Request) error {
	o := r.Header.Get("Origin")
	if o == "" {
		return nil // not a browser
	}
	if !g.originAllowed(o, r.Host) {
		return fmt.Errorf("origin %s not allowed (add it to [web] allow_origins)", o)
	}
	cfg.Origin, _ = url.Parse(o)
	return nil
}

type request struct {
	ID    string `json:"id"`
	Token string `json:"token"`
	Addr  string `json:"addr"`
}

type reply struct {
	OK    bool   `json:"ok"`
	Err   string `json:"err,omitempty"`
	Via   string `json:"via,omitempty"`
	Stage string `json:"stage,omitempty"`
}

var idRe = regexp.MustCompile(`^[0-9]{6,12}$`)

func (g *Gateway) serveWS(ws *websocket.Conn) {
	defer ws.Close()
	ws.PayloadType = websocket.BinaryFrame
	peer := ws.Request().RemoteAddr
	if n := g.active.Add(1); int(n) > g.opts.MaxSessions {
		g.active.Add(-1)
		sendJSON(ws, reply{Err: "网页连接数已满，请稍后再试"})
		return
	}
	defer g.active.Add(-1)

	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	var text string
	if err := websocket.Message.Receive(ws, &text); err != nil {
		return
	}
	var req request
	if err := json.Unmarshal([]byte(text), &req); err != nil {
		sendJSON(ws, reply{Err: "请求格式错误"})
		return
	}
	_ = ws.SetReadDeadline(time.Time{})

	// One reader for the whole session: while dialing it only notices the
	// page going away; afterwards its messages go to the host.
	in := make(chan []byte, 64)
	go func() {
		defer close(in)
		for {
			var b []byte
			if err := websocket.Message.Receive(ws, &b); err != nil {
				return
			}
			in <- b
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	gone := make(chan struct{})
	var early [][]byte
	pageGone := false
	go func() {
		defer close(gone)
		for {
			select {
			case b, ok := <-in:
				if !ok {
					pageGone = true
					cancel()
					return
				}
				early = append(early, b)
			case <-ctx.Done():
				return
			}
		}
	}()
	conn, via, err := g.dial(ctx, req, func(s string) { sendJSON(ws, reply{Stage: s}) })
	cancel()
	<-gone
	if err == nil && pageGone {
		_ = conn.Close()
		return
	}
	if err != nil {
		if !pageGone {
			g.opts.Logf("web: %s -> %s%s failed: %v", peer, req.ID, req.Addr, err)
			sendJSON(ws, reply{Err: err.Error()})
		}
		return
	}
	defer conn.Close()
	g.opts.Logf("web: %s -> %s%s via %s", peer, req.ID, req.Addr, via)
	if !sendJSON(ws, reply{OK: true, Via: via}) {
		return
	}
	for _, b := range early {
		if _, err := conn.Write(b); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if werr := websocket.Message.Send(ws, buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		for b := range in {
			if _, err := conn.Write(b); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
	_ = conn.Close()
	_ = ws.Close()
	g.opts.Logf("web: %s closed", peer)
}

func sendJSON(ws *websocket.Conn, r reply) bool {
	b, _ := json.Marshal(r)
	return websocket.Message.Send(ws, string(b)) == nil
}

func (g *Gateway) dial(ctx context.Context, req request, stage func(string)) (io.ReadWriteCloser, string, error) {
	if req.Addr != "" {
		if !g.opts.AllowLAN {
			return nil, "", errors.New("这台服务器没有开放局域网 IP 直连，请用 ID 连接")
		}
		addr, err := lanAddr(req.Addr)
		if err != nil {
			return nil, "", err
		}
		d := net.Dialer{Timeout: 8 * time.Second}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, "", fmt.Errorf("无法连接 %s：%v", addr, err)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		return c, "局域网直连 " + addr, nil
	}
	id := strings.Join(strings.Fields(req.ID), "")
	if !idRe.MatchString(id) {
		return nil, "", errors.New("请填写正确的 ID（纯数字）")
	}
	token := req.Token
	if token == "" {
		token = g.opts.Token
	}
	if token == "" {
		return nil, "", errors.New("请填写配对凭据（与被控端设置一致）")
	}
	mode := transport.ModeRelay
	if g.opts.P2P {
		mode = transport.ModeAuto
	}
	cfg := transport.Config{
		Mode:        mode,
		STUN:        g.opts.STUN,
		P2PTimeout:  g.opts.P2PTimeout,
		Server:      g.opts.Server,
		Room:        id,
		Token:       token,
		AccessKey:   g.opts.AccessKey,
		InsecureTLS: g.opts.InsecureTLS,
		OnStage:     stage,
	}
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}
	c, err := transport.Dial(ctx, cfg, nil)
	if err != nil {
		return nil, "", err
	}
	if c.Path() == "p2p" {
		return c, "P2P 直连", nil
	}
	return c, "服务器中转", nil
}

// lanAddr accepts "ip" or "ip:port" with a private, loopback or link-local
// address, so the gateway cannot be used to probe the internet.
func lanAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	host, port := s, "9528"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("局域网直连只能填 IP 地址：%q", s)
	}
	if !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return "", fmt.Errorf("%s 不是局域网地址", ip)
	}
	if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		return "", fmt.Errorf("端口不对：%q", port)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// Export writes the page's files into dir, for hosting the page somewhere
// else (set window.MXPYRD_GATEWAY in gateway.js there).
func Export(dir string) ([]string, error) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var out []string
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return err
		}
		out = append(out, dst)
		return nil
	})
	return out, err
}
