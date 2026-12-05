// Drop: a private "file transfer assistant" shared by your own devices.
//
// Everything users send is end-to-end encrypted by the clients (browser or
// CLI) before upload; this server only stores and relays ciphertext. It never
// sees file names, contents, the password or any encryption key (see account.go).
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed web
var webRoot embed.FS

const (
	version = "2.0.0"

	envelopeMin = 1 + 12 + 16 // version byte + nonce + GCM tag
	maxTextB64  = 2 << 20     // ~1.4 MB of plaintext
	maxMetaB64  = 16 << 10
	maxThumb    = 768 << 10
	maxTTLDays  = 36500   // 100 years; prevents time.Duration overflow
	maxSizeMB   = 1 << 30 // 1 PB; prevents int64 shift overflow
)

type Config struct {
	Addr         string
	DataDir      string
	CLIDir       string
	FileTTL      time.Duration
	TextTTL      time.Duration
	MaxFile      int64
	MinFree      int64
	ChunkSize    int64
	ProxyHeader  string
	TrustProxy   []netip.Prefix
	TrustPrivate bool
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def, maxVal int64) (int64, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > maxVal {
		return 0, fmt.Errorf("%s must be an integer between 0 and %d", name, maxVal)
	}
	return n, nil
}

func parseTrustProxy(spec string) (prefixes []netip.Prefix, trustPrivate bool, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "loopback,private"
	}
	for _, part := range strings.Split(spec, ",") {
		p := strings.TrimSpace(part)
		switch strings.ToLower(p) {
		case "", "none", "off", "false":
			continue
		case "loopback":
			prefixes = append(prefixes, netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"))
		case "private":
			trustPrivate = true
		default:
			if strings.Contains(p, "/") {
				pfx, perr := netip.ParsePrefix(p)
				if perr != nil {
					return nil, false, fmt.Errorf("invalid DROP_TRUST_PROXY entry %q: %w", p, perr)
				}
				prefixes = append(prefixes, pfx)
			} else {
				addr, aerr := netip.ParseAddr(p)
				if aerr != nil {
					return nil, false, fmt.Errorf("invalid DROP_TRUST_PROXY entry %q: %w", p, aerr)
				}
				prefixes = append(prefixes, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			}
		}
	}
	return prefixes, trustPrivate, nil
}

func loadConfig() (*Config, error) {
	c := &Config{
		Addr:        env("DROP_ADDR", ":8080"),
		DataDir:     env("DROP_DATA", "./data"),
		CLIDir:      env("DROP_CLI_DIR", "/cli"),
		ProxyHeader: strings.TrimSpace(env("DROP_PROXY_HEADER", "X-Real-IP")),
	}
	var err error
	var fileDays, textDays, maxMB, freeMB, chunkMB int64
	for _, p := range []struct {
		name string
		def  int64
		max  int64
		dst  *int64
	}{
		{"DROP_FILE_TTL_DAYS", 30, maxTTLDays, &fileDays},
		{"DROP_TEXT_TTL_DAYS", 0, maxTTLDays, &textDays},
		{"DROP_MAX_FILE_MB", 20480, maxSizeMB, &maxMB},
		{"DROP_MIN_FREE_MB", 10240, maxSizeMB, &freeMB},
		{"DROP_CHUNK_MB", 8, 90, &chunkMB},
	} {
		if *p.dst, err = envInt(p.name, p.def, p.max); err != nil {
			return nil, err
		}
	}
	if chunkMB < 1 || chunkMB > 90 {
		return nil, errors.New("DROP_CHUNK_MB must be between 1 and 90 (Cloudflare caps bodies at 100 MB)")
	}
	if c.TrustProxy, c.TrustPrivate, err = parseTrustProxy(os.Getenv("DROP_TRUST_PROXY")); err != nil {
		return nil, err
	}
	c.FileTTL = time.Duration(fileDays) * 24 * time.Hour
	c.TextTTL = time.Duration(textDays) * 24 * time.Hour
	c.MaxFile = maxMB << 20
	c.MinFree = freeMB << 20
	c.ChunkSize = chunkMB << 20
	return c, nil
}

type staticFile struct {
	data  []byte
	hash  string
	etag  string
	ctype string
}

type App struct {
	cfg         *Config
	store       *Store
	auth        *Auth
	sess        *Sessions
	hub         *Hub
	ups         *Uploads
	filesDir    string
	tmpDir      string
	accountPath string
	vmu         sync.Mutex
	accMu       sync.RWMutex
	account     *Account
	icons       map[string][]byte
	static      map[string]staticFile
	buildHash   string
}

func main() {
	health := flag.Bool("healthcheck", false, "probe the local server and exit")
	initAcc := flag.Bool("init", false, "create the account and print a random password on stdout")
	resetAcc := flag.Bool("reset", false, "DELETE all data and create a new account (stop the server first)")
	flag.Parse()
	if *health {
		os.Exit(healthcheck())
	}
	if *initAcc || *resetAcc {
		cfg, err := loadConfig()
		if err == nil {
			err = initAccount(cfg, *resetAcc)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func healthcheck() int {
	_, port, err := net.SplitHostPort(env("DROP_ADDR", ":8080"))
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: 4 * time.Second}
	r, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		return 1
	}
	return 0
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	a := &App{cfg: cfg, hub: NewHub(),
		filesDir:    filepath.Join(cfg.DataDir, "files"),
		tmpDir:      filepath.Join(cfg.DataDir, "tmp"),
		accountPath: filepath.Join(cfg.DataDir, "account.json")}
	if err := os.RemoveAll(a.tmpDir); err != nil {
		return err
	}
	for _, d := range []string{a.filesDir, a.tmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if a.store, err = OpenStore(filepath.Join(cfg.DataDir, "messages.json")); err != nil {
		return err
	}
	if a.sess, err = OpenSessions(filepath.Join(cfg.DataDir, "sessions.json")); err != nil {
		return err
	}
	if a.auth, err = NewAuth(filepath.Join(cfg.DataDir, "secret.key")); err != nil {
		return err
	}
	a.ups = NewUploads(a.tmpDir)
	a.icons = buildIcons()
	if err := a.loadStatic(); err != nil {
		return err
	}
	a.removeOrphans()
	if acc, err := a.readAccount(); err != nil {
		return err
	} else if acc == nil {
		slog.Warn("no account yet: run `drop -init` (e.g. docker exec drop /drop -init) to create one")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go a.janitor(ctx)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           a.routes(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	slog.Info("listening", "addr", cfg.Addr, "data", cfg.DataDir, "version", version)
	err = srv.ListenAndServe()
	a.ups.AbortAll()
	a.sess.Flush()
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("GET /api/prelogin", a.prelogin)
	mux.HandleFunc("POST /api/login", a.login)
	authed := func(p string, h http.HandlerFunc) { mux.Handle(p, a.requireAuth(h)) }
	authed("POST /api/logout", a.logout)
	authed("GET /api/me", a.me)
	authed("GET /api/sessions", a.listSessions)
	authed("PATCH /api/sessions/{id}", a.renameSession)
	authed("DELETE /api/sessions/{id}", a.deleteSession)
	authed("POST /api/sessions/revoke-others", a.revokeOthers)
	authed("GET /api/account", a.getAccount)
	authed("POST /api/password", a.changePassword)
	authed("GET /api/messages", a.listMessages)
	authed("GET /api/messages/{id}", a.getMessage)
	authed("POST /api/text", a.postText)
	authed("DELETE /api/messages/{id}", a.deleteMessage)
	authed("PATCH /api/messages/{id}", a.patchMessage)
	authed("GET /api/latest/text", a.latestText)
	authed("GET /api/events", a.events)
	authed("POST /api/uploads", a.uploadInit)
	authed("GET /api/uploads/{id}", a.uploadStatus)
	authed("PUT /api/uploads/{id}/{index}", a.uploadChunk)
	authed("POST /api/uploads/{id}/finish", a.uploadFinish)
	authed("DELETE /api/uploads/{id}", a.uploadAbort)
	authed("GET /api/stats", a.stats)
	authed("GET /f/{key}/{name}", a.serveFile)
	authed("GET /t/{key}", a.serveThumb)
	mux.HandleFunc("POST /share", a.shareFallback)
	mux.HandleFunc("GET /dl/{name}", a.serveCLI)
	mux.HandleFunc("GET /icons/{name}", a.serveIcon)
	mux.HandleFunc("GET /", a.serveStatic)
	return securityHeaders(mux)
}

// ---------- helpers ----------

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func nowMs() int64 { return time.Now().UnixMilli() }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func serverErr(w http.ResponseWriter, op string, err error) {
	slog.Error(op, "err", err)
	httpErr(w, http.StatusInternalServerError, "internal server error")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		httpErr(w, 400, "bad json")
		return false
	}
	return true
}

func (a *App) isTrustedProxy(addr netip.Addr) bool {
	addr = addr.Unmap()
	if a.cfg.TrustPrivate && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()) {
		return true
	}
	for _, p := range a.cfg.TrustProxy {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (a *App) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, parseErr := netip.ParseAddr(host)
	if parseErr == nil && a.cfg.ProxyHeader != "" && a.isTrustedProxy(remote) {
		if raw := strings.TrimSpace(r.Header.Get(a.cfg.ProxyHeader)); raw != "" {
			if first, _, _ := strings.Cut(raw, ","); first != "" {
				if ip, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil {
					return ip.Unmap().String()
				}
			}
		}
	}
	if parseErr == nil {
		return remote.Unmap().String()
	}
	return cleanLabel(host, 64)
}

// stripInvisible drops control characters and Unicode bidi overrides.
func stripInvisible(r rune) rune {
	if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == 0x200B || r == 0xFEFF {
		return -1
	}
	return r
}

func cleanLabel(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.Map(stripInvisible, s))
	if utf8.RuneCountInString(s) > maxRunes {
		s = string([]rune(s)[:maxRunes])
	}
	return s
}

// validEnvelope checks the shape of a client-encrypted blob (base64 of
// version 1 | nonce | ciphertext+tag). The server cannot check more, but
// this refuses plaintext so everything stored stays encrypted.
func validEnvelope(s string, maxLen int) ([]byte, bool) {
	if len(s) > maxLen {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) < envelopeMin || b[0] != 1 {
		return nil, false
	}
	return b, true
}

var keyRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func diskFree(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(uint64(st.Bavail) * uint64(st.Bsize))
}

func (a *App) expiresAt(m Message) int64 {
	if m.Pinned {
		return 0
	}
	ttl := a.cfg.TextTTL
	if m.Kind == "file" {
		ttl = a.cfg.FileTTL
	}
	if ttl <= 0 {
		return 0
	}
	return m.Created + ttl.Milliseconds()
}

func (a *App) view(m Message) Message {
	m.Expires = a.expiresAt(m)
	return m
}

func (a *App) views(ms []Message) []Message {
	for i := range ms {
		ms[i] = a.view(ms[i])
	}
	return ms
}

func (a *App) removeBlob(m Message) {
	if m.File == nil || !keyRe.MatchString(m.File.Key) {
		return
	}
	p := filepath.Join(a.filesDir, m.File.Key)
	os.Remove(p)
	os.Remove(p + ".thumb")
}

// ---------- sessions & auth ----------

type ctxKey struct{}

func sessOf(r *http.Request) Session { return r.Context().Value(ctxKey{}).(Session) }

func (a *App) setCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: a.auth.CookieValue(sid), Path: "/",
		MaxAge: int(cookieTTL.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// authenticate resolves the request to a live session via the CLI token or
// the browser cookie.
func (a *App) authenticate(r *http.Request) (s Session, viaCookie, ok bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		sid, ok := a.auth.ParseToken(strings.TrimSpace(h[7:]))
		if !ok {
			return Session{}, false, false
		}
		s, ok = a.sess.Get(sid)
		return s, false, ok && s.Kind == "cli"
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return Session{}, false, false
	}
	sid, ok := a.auth.ParseCookie(c.Value)
	if !ok {
		return Session{}, true, false
	}
	s, ok = a.sess.Get(sid)
	return s, true, ok && s.Kind == "web"
}

func (a *App) requireAuth(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, viaCookie, ok := a.authenticate(r)
		if !ok {
			if viaCookie {
				clearCookie(w) // signed out elsewhere: drop the dead cookie
			}
			httpErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		// Cookie-authenticated writes need a custom header, which a
		// cross-site form or simple request cannot send (CSRF).
		if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Drop") != "1" {
			httpErr(w, http.StatusForbidden, "missing X-Drop header")
			return
		}
		a.sess.Touch(s.ID, a.clientIP(r))
		if viaCookie && nowMs()-s.Renewed > cookieRenew.Milliseconds() {
			a.setCookie(w, s.ID)
			a.sess.MarkRenewed(s.ID)
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	})
}

func (a *App) prelogin(w http.ResponseWriter, r *http.Request) {
	acc, err := a.readAccount()
	if err != nil {
		serverErr(w, "read account", err)
		return
	}
	if acc == nil {
		httpErr(w, 503, "not initialised")
		return
	}
	writeJSON(w, 200, map[string]any{"salt": acc.Salt, "iter": acc.Iter})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	if !a.auth.LoginAllowed(ip) {
		httpErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	var req struct {
		Auth   string `json:"auth"`
		Client string `json:"client"`
		Device string `json:"device"`
	}
	if !decodeJSON(w, r, 4096, &req) {
		return
	}
	acc, err := a.readAccount()
	if err != nil {
		serverErr(w, "read account", err)
		return
	}
	if acc == nil {
		httpErr(w, 503, "not initialised")
		return
	}
	if !acc.authOK(req.Auth) {
		a.auth.LoginFailed(ip)
		slog.Warn("login failed", "ip", ip)
		httpErr(w, http.StatusUnauthorized, "wrong password")
		return
	}
	a.auth.LoginOK(ip)
	kind := "web"
	if req.Client == "cli" {
		kind = "cli"
	}
	name := cleanLabel(req.Device, 32)
	if name == "" {
		name = "未命名设备"
	}
	s, err := a.sess.Create(kind, name, cleanLabel(r.UserAgent(), 200), ip)
	if err != nil {
		serverErr(w, "create session", err)
		return
	}
	slog.Info("login", "ip", ip, "kind", kind, "device", name)
	resp := map[string]string{"sid": s.ID, "wrapped": acc.Wrapped}
	if kind == "cli" {
		resp["token"] = a.auth.TokenValue(s.ID)
	} else {
		a.setCookie(w, s.ID)
	}
	writeJSON(w, 200, resp)
}

func (a *App) signOut(ids ...string) error {
	gone, err := a.sess.Delete(ids...)
	if err != nil {
		return err
	}
	a.hub.CloseSessions(gone...)
	a.ups.AbortSession(gone...)
	return nil
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if err := a.signOut(sessOf(r).ID); err != nil {
		serverErr(w, "logout", err)
		return
	}
	clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) me(w http.ResponseWriter, r *http.Request) {
	s := sessOf(r)
	writeJSON(w, 200, map[string]any{
		"sid": s.ID, "device": s.Name, "kind": s.Kind, "version": version, "build": a.buildHash,
		"chunkSize": a.cfg.ChunkSize, "maxFile": a.cfg.MaxFile,
		"fileTTLDays": int(a.cfg.FileTTL.Hours() / 24), "textTTLDays": int(a.cfg.TextTTL.Hours() / 24),
	})
}

func (a *App) listSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"sessions": a.sess.List(), "current": sessOf(r).ID})
}

func (a *App) renameSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, 4096, &req) {
		return
	}
	name := cleanLabel(req.Name, 32)
	if name == "" {
		httpErr(w, 400, "empty name")
		return
	}
	s, ok, err := a.sess.Rename(r.PathValue("id"), name)
	if err != nil {
		serverErr(w, "rename session", err)
		return
	}
	if !ok {
		httpErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, s)
}

func (a *App) deleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.sess.Get(id); !ok {
		httpErr(w, 404, "not found")
		return
	}
	if err := a.signOut(id); err != nil {
		serverErr(w, "delete session", err)
		return
	}
	if id == sessOf(r).ID {
		clearCookie(w)
	}
	short := id
	if len(short) > 8 {
		short = short[:8]
	}
	slog.Info("session signed out", "id", short, "by", sessOf(r).Name)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) revokeOthers(w http.ResponseWriter, r *http.Request) {
	cur := sessOf(r).ID
	var ids []string
	for _, s := range a.sess.List() {
		if s.ID != cur {
			ids = append(ids, s.ID)
		}
	}
	if err := a.signOut(ids...); err != nil {
		serverErr(w, "revoke others", err)
		return
	}
	writeJSON(w, 200, map[string]int{"signedOut": len(ids)})
}

// ---------- account ----------

func (a *App) getAccount(w http.ResponseWriter, r *http.Request) {
	acc, err := a.readAccount()
	if err != nil || acc == nil {
		httpErr(w, 500, "account unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"salt": acc.Salt, "iter": acc.Iter, "wrapped": acc.Wrapped})
}

// changePassword stores a new salt, auth hash and re-wrapped data key, all
// computed on the device. Every other device is signed out.
func (a *App) changePassword(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	if !a.auth.LoginAllowed(ip) {
		httpErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	var req struct {
		Auth    string `json:"auth"`
		NewAuth string `json:"newAuth"`
		Salt    string `json:"salt"`
		Iter    int    `json:"iter"`
		Wrapped string `json:"wrapped"`
	}
	if !decodeJSON(w, r, 8192, &req) {
		return
	}
	salt, err := base64.StdEncoding.DecodeString(req.Salt)
	newHash, okAuth := hashAuth(req.NewAuth)
	if err != nil || len(salt) != 16 || req.Iter < minIter || req.Iter > maxIter || !okAuth {
		httpErr(w, 400, "bad parameters")
		return
	}
	if _, ok := validEnvelope(req.Wrapped, maxWrapped); !ok {
		httpErr(w, 400, "bad wrapped key")
		return
	}
	a.vmu.Lock()
	defer a.vmu.Unlock()
	acc, err := a.readAccount()
	if err != nil || acc == nil {
		httpErr(w, 500, "account unavailable")
		return
	}
	if !acc.authOK(req.Auth) {
		a.auth.LoginFailed(ip)
		httpErr(w, http.StatusUnauthorized, "wrong password")
		return
	}
	a.auth.LoginOK(ip)
	acc.Salt, acc.Iter, acc.AuthHash, acc.Wrapped, acc.Changed = req.Salt, req.Iter, newHash, req.Wrapped, nowMs()
	if err := a.writeAccount(acc); err != nil {
		serverErr(w, "write account", err)
		return
	}
	cur := sessOf(r).ID
	var others []string
	for _, s := range a.sess.List() {
		if s.ID != cur {
			others = append(others, s.ID)
		}
	}
	if err := a.signOut(others...); err != nil {
		serverErr(w, "sign out others", err)
		return
	}
	slog.Warn("password changed", "by", sessOf(r).Name, "signedOut", len(others))
	writeJSON(w, 200, map[string]int{"signedOut": len(others)})
}

// ---------- messages ----------

func (a *App) listMessages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 60
	}
	ms, more := a.store.List(before, after, limit)
	writeJSON(w, 200, map[string]any{"messages": a.views(ms), "more": more})
}

func (a *App) getMessage(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	m, ok := a.store.Get(id)
	if !ok {
		httpErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, a.view(m))
}

func (a *App) postText(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if !decodeJSON(w, r, maxTextB64+1024, &req) {
		return
	}
	if _, ok := validEnvelope(req.Text, maxTextB64); !ok {
		httpErr(w, 400, "text must be an encrypted envelope")
		return
	}
	s := sessOf(r)
	m, err := a.store.Add(Message{Kind: "text", Text: req.Text, Device: s.Name, From: s.ID, Created: nowMs()})
	if err != nil {
		serverErr(w, "add text", err)
		return
	}
	m = a.view(m)
	a.hub.Publish("msg", m)
	writeJSON(w, 201, m)
}

func (a *App) deleteMessage(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	m, ok, err := a.store.Delete(id)
	if err != nil {
		serverErr(w, "delete message", err)
		return
	}
	if !ok {
		httpErr(w, 404, "not found")
		return
	}
	a.removeBlob(m)
	a.hub.Publish("del", map[string]int64{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) patchMessage(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Pinned *bool `json:"pinned"`
	}
	if !decodeJSON(w, r, 4096, &req) {
		return
	}
	if req.Pinned == nil {
		httpErr(w, 400, "bad request")
		return
	}
	m, ok, err := a.store.SetPinned(id, *req.Pinned)
	if err != nil {
		serverErr(w, "pin message", err)
		return
	}
	if !ok {
		httpErr(w, 404, "not found")
		return
	}
	m = a.view(m)
	a.hub.Publish("upd", m)
	writeJSON(w, 200, m)
}

func (a *App) latestText(w http.ResponseWriter, r *http.Request) {
	m, ok := a.store.LatestText()
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, 200, a.view(m))
}

func (a *App) stats(w http.ResponseWriter, r *http.Request) {
	var files, texts int
	var bytes int64
	for _, m := range a.store.Snapshot() {
		if m.File != nil {
			files++
			bytes += m.File.Size
		} else {
			texts++
		}
	}
	writeJSON(w, 200, map[string]any{"files": files, "texts": texts, "bytes": bytes,
		"diskFree": diskFree(a.cfg.DataDir), "minFree": a.cfg.MinFree, "maxFile": a.cfg.MaxFile,
		"fileTTLDays": int(a.cfg.FileTTL.Hours() / 24), "textTTLDays": int(a.cfg.TextTTL.Hours() / 24)})
}

func (a *App) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		httpErr(w, 500, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	fmt.Fprintf(w, "retry: 3000\n: hello\nevent: ver\ndata: {\"build\":%q,\"version\":%q}\n\n", a.buildHash, version)
	fl.Flush()
	ch := a.hub.Subscribe(sessOf(r).ID)
	defer a.hub.Unsubscribe(ch)
	t := time.NewTicker(20 * time.Second) // under Cloudflare's 100 s idle cut-off
	defer t.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b, ok := <-ch:
			if !ok {
				return
			}
			if _, err := w.Write(b); err != nil {
				return
			}
			fl.Flush()
		case <-t.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

// ---------- uploads ----------

func (a *App) maxEncryptedSize() int64 {
	plainChunk := a.cfg.ChunkSize - 16
	maxChunks := max(int64(1), (a.cfg.MaxFile+plainChunk-1)/plainChunk)
	return a.cfg.MaxFile + maxChunks*16
}

func (a *App) uploadInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Size int64 `json:"size"`
	}
	if !decodeJSON(w, r, 4096, &req) {
		return
	}
	if req.Size < 16 {
		httpErr(w, 400, "bad size")
		return
	}
	if req.Size > a.maxEncryptedSize() {
		httpErr(w, 413, fmt.Sprintf("file larger than the %d MB limit", a.cfg.MaxFile>>20))
		return
	}
	s := sessOf(r)
	u, err := a.ups.Create(s.ID, s.Name, req.Size, a.cfg.ChunkSize, a.cfg.MinFree, func() int64 { return diskFree(a.cfg.DataDir) })
	if errors.Is(err, errTooManyUploads) {
		httpErr(w, 429, err.Error())
		return
	}
	if errors.Is(err, errNoDiskSpace) {
		httpErr(w, 507, err.Error())
		return
	}
	if err != nil {
		serverErr(w, "create upload", err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": u.ID, "chunkSize": u.Chunk, "chunks": u.Chunks})
}

func (a *App) uploadStatus(w http.ResponseWriter, r *http.Request) {
	u := a.ups.GetForSession(r.PathValue("id"), sessOf(r).ID)
	if u == nil {
		httpErr(w, 404, "upload not found")
		return
	}
	writeJSON(w, 200, map[string]any{"id": u.ID, "chunkSize": u.Chunk, "chunks": u.Chunks, "received": u.Received()})
}

func (a *App) uploadChunk(w http.ResponseWriter, r *http.Request) {
	u := a.ups.GetForSession(r.PathValue("id"), sessOf(r).ID)
	if u == nil {
		httpErr(w, 404, "upload not found")
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 || idx >= u.Chunks {
		httpErr(w, 400, "bad chunk index")
		return
	}
	want := u.chunkLen(idx)
	if r.ContentLength >= 0 && r.ContentLength != want {
		httpErr(w, 400, fmt.Sprintf("chunk %d must be %d bytes", idx, want))
		return
	}
	// Server has no ReadTimeout (big bodies); bound a stalled chunk instead,
	// allowing ~16 KB/s plus a minute.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Minute + time.Duration(want/16384)*time.Second))
	n, err := u.WriteChunk(idx, http.MaxBytesReader(w, r.Body, want), want)
	if errors.Is(err, errUploadClosed) {
		httpErr(w, 404, "upload not found")
		return
	}
	if err != nil {
		slog.Warn("chunk write failed", "id", u.ID, "idx", idx, "err", err)
		httpErr(w, 400, "chunk write failed")
		return
	}
	if n != want {
		httpErr(w, 400, fmt.Sprintf("chunk %d short: %d of %d bytes", idx, n, want))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) uploadFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Meta  string `json:"meta"`
		Thumb string `json:"thumb"`
	}
	if !decodeJSON(w, r, maxMetaB64+maxThumb*2, &req) {
		return
	}
	if _, ok := validEnvelope(req.Meta, maxMetaB64); !ok {
		httpErr(w, 400, "meta must be an encrypted envelope")
		return
	}
	var thumb []byte
	if req.Thumb != "" {
		var ok bool
		if thumb, ok = validEnvelope(req.Thumb, maxThumb*2); !ok || len(thumb) > maxThumb {
			httpErr(w, 400, "bad thumbnail")
			return
		}
	}
	u, missing, found := a.ups.Take(r.PathValue("id"), sessOf(r).ID)
	if !found {
		httpErr(w, 404, "upload not found")
		return
	}
	if u == nil {
		httpErr(w, 409, fmt.Sprintf("%d chunks still missing", missing))
		return
	}
	err := u.f.Sync()
	u.f.Close()
	if err != nil {
		os.Remove(u.path)
		serverErr(w, "sync upload", err)
		return
	}
	key := randHex(16)
	dst := filepath.Join(a.filesDir, key)
	if err := os.Rename(u.path, dst); err != nil {
		os.Remove(u.path)
		serverErr(w, "rename upload", err)
		return
	}
	if thumb != nil {
		if err := os.WriteFile(dst+".thumb", thumb, 0o600); err != nil {
			thumb = nil
		}
	}
	m, err := a.store.Add(Message{Kind: "file", File: &FileInfo{Key: key, Size: u.Size, Meta: req.Meta, Thumb: thumb != nil},
		Device: u.Device, From: u.SID, Created: nowMs()})
	if err != nil {
		os.Remove(dst)
		os.Remove(dst + ".thumb")
		serverErr(w, "store file message", err)
		return
	}
	slog.Info("file stored", "bytes", u.Size, "device", u.Device)
	m = a.view(m)
	a.hub.Publish("msg", m)
	writeJSON(w, 201, m)
}

func (a *App) uploadAbort(w http.ResponseWriter, r *http.Request) {
	if !a.ups.Abort(r.PathValue("id"), sessOf(r).ID) {
		httpErr(w, 404, "upload not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// shareFallback is reached only when the service worker did not intercept an
// Android share. Shared content must be encrypted on the device, so the
// server stores nothing and the page tells the user to share again.
func (a *App) shareFallback(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/?share_failed=1", http.StatusSeeOther)
}

// ---------- serving ciphertext ----------

func (a *App) serveFile(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !keyRe.MatchString(key) {
		httpErr(w, 404, "not found")
		return
	}
	m, ok := a.store.FindKey(key)
	if !ok {
		httpErr(w, 404, "not found")
		return
	}
	f, err := os.Open(filepath.Join(a.filesDir, key))
	if err != nil {
		httpErr(w, 404, "not found")
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="encrypted.bin"`)
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	// private: Cloudflare must never cache an authenticated file at the edge.
	h.Set("Cache-Control", "private, max-age=86400")
	http.ServeContent(w, r, "", time.UnixMilli(m.Created), f)
}

func (a *App) serveThumb(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !keyRe.MatchString(key) {
		httpErr(w, 404, "not found")
		return
	}
	f, err := os.Open(filepath.Join(a.filesDir, key+".thumb"))
	if err != nil {
		httpErr(w, 404, "not found")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "private, max-age=2592000, immutable")
	http.ServeContent(w, r, "", time.Time{}, f)
}

// ---------- static, icons, CLI downloads ----------

var staticTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
	".webmanifest": "application/manifest+json",
}

const pageCSP = "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; " +
	"style-src 'self'; script-src 'self'; connect-src 'self'; manifest-src 'self'; " +
	"worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

func shortHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func (a *App) loadStatic() error {
	raw := map[string][]byte{}
	sub, err := fs.Sub(webRoot, "web")
	if err != nil {
		return err
	}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		raw[p] = b
		return nil
	})
	if err != nil {
		return err
	}

	// Compute content hashes for referenced assets and rewrite entry points so
	// browsers and Cloudflare always load matching versions without stale cache.
	assetHash := map[string]string{}
	for _, name := range []string{"app.css", "shared.js", "app.js"} {
		if b, ok := raw[name]; ok {
			assetHash[name] = shortHash(b)
		}
	}
	if b, ok := raw["sw.js"]; ok && assetHash["shared.js"] != "" {
		raw["sw.js"] = []byte(strings.ReplaceAll(string(b), "importScripts('/shared.js')", "importScripts('/shared.js?v="+assetHash["shared.js"]+"')"))
	}
	if b, ok := raw["index.html"]; ok {
		html := string(b)
		if h := assetHash["app.css"]; h != "" {
			html = strings.ReplaceAll(html, `href="/app.css"`, `href="/app.css?v=`+h+`"`)
		}
		if h := assetHash["shared.js"]; h != "" {
			html = strings.ReplaceAll(html, `src="/shared.js"`, `src="/shared.js?v=`+h+`"`)
		}
		if h := assetHash["app.js"]; h != "" {
			html = strings.ReplaceAll(html, `src="/app.js"`, `src="/app.js?v=`+h+`"`)
		}
		raw["index.html"] = []byte(html)
	}

	// Build a deterministic aggregate hash across version + all web assets.
	paths := make([]string, 0, len(raw))
	for p := range raw {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	bh := sha256.New()
	bh.Write([]byte(version))
	for _, p := range paths {
		bh.Write([]byte{0})
		bh.Write([]byte(p))
		bh.Write([]byte{0})
		bh.Write(raw[p])
	}
	a.buildHash = hex.EncodeToString(bh.Sum(nil)[:6])

	if b, ok := raw["index.html"]; ok {
		raw["index.html"] = []byte(strings.Replace(string(b), `<meta name="drop-build" content="">`, `<meta name="drop-build" content="`+a.buildHash+`">`, 1))
	}

	a.static = map[string]staticFile{}
	for p, b := range raw {
		sum := sha256.Sum256(b)
		ct := staticTypes[path.Ext(p)]
		if ct == "" {
			ct = "application/octet-stream"
		}
		a.static[p] = staticFile{
			data:  b,
			hash:  hex.EncodeToString(sum[:6]),
			etag:  `"` + hex.EncodeToString(sum[:8]) + `"`,
			ctype: ct,
		}
	}
	return nil
}

func (a *App) serveStatic(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/")
	if p == "" {
		p = "index.html"
	}
	f, ok := a.static[p]
	if !ok {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", f.ctype)
	if p != "index.html" && p != "sw.js" && r.URL.Query().Get("v") == f.hash {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	h.Set("ETag", f.etag)
	if strings.HasSuffix(p, ".html") {
		h.Set("Content-Security-Policy", pageCSP)
	}
	if r.Header.Get("If-None-Match") == f.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(f.data)
}

func (a *App) serveIcon(w http.ResponseWriter, r *http.Request) {
	b, ok := a.icons[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=604800")
	w.Write(b)
}

var cliRe = regexp.MustCompile(`^drop-(darwin|linux|windows)-(amd64|arm64)(\.exe)?$`)

// serveCLI hands out the command-line client built into the image. It holds
// no secrets, so it needs no login.
func (a *App) serveCLI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !cliRe.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(a.cfg.CLIDir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// ---------- housekeeping ----------

func (a *App) janitor(ctx context.Context) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		a.sweep()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) sweep() {
	now := nowMs()
	var expired []int64
	for _, m := range a.store.Snapshot() {
		if exp := a.expiresAt(m); exp > 0 && exp <= now {
			expired = append(expired, m.ID)
		}
	}
	if len(expired) > 0 {
		removed, err := a.store.DeleteMany(expired)
		if err != nil {
			slog.Warn("sweep delete failed", "err", err)
		} else {
			for _, old := range removed {
				a.removeBlob(old)
				a.hub.Publish("del", map[string]int64{"id": old.ID})
				slog.Info("expired", "id", old.ID, "kind", old.Kind)
			}
		}
	}
	a.ups.Sweep(24 * time.Hour)
	if idle := a.sess.Idle(cookieTTL); len(idle) > 0 {
		a.signOut(idle...)
	}
	if err := a.sess.Flush(); err != nil {
		slog.Warn("saving sessions", "err", err)
	}
}

// removeOrphans deletes blobs left behind by a crash between saving the file
// and recording its message.
func (a *App) removeOrphans() {
	keys := a.store.Keys()
	entries, err := os.ReadDir(a.filesDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		k := strings.TrimSuffix(e.Name(), ".thumb")
		if !keys[k] {
			os.Remove(filepath.Join(a.filesDir, e.Name()))
			slog.Info("removed orphan blob", "name", e.Name())
		}
	}
}
