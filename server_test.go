package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestApp(t *testing.T) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = dir
	cfg.MinFree = 0
	cfg.ChunkSize = 1 << 20 // 1 MB for fast tests

	// Initialize account directly (avoid printing password to test stdout).
	pw := "test-password-123456"
	salt := make([]byte, 16)
	dataKey := make([]byte, 32)
	auth, kek, err := deriveKeys(pw, salt, minIter)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := sealEnvelope(kek, "wrap", dataKey)
	if err != nil {
		t.Fatal(err)
	}
	authB64 := base64.StdEncoding.EncodeToString(auth)
	authHash, ok := hashAuth(authB64)
	if !ok {
		t.Fatal("hashAuth failed")
	}

	a := &App{
		cfg:         cfg,
		hub:         NewHub(),
		filesDir:    filepath.Join(dir, "files"),
		tmpDir:      filepath.Join(dir, "tmp"),
		accountPath: filepath.Join(dir, "account.json"),
	}
	for _, d := range []string{a.filesDir, a.tmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.writeAccount(&Account{
		V: 2, Salt: base64.StdEncoding.EncodeToString(salt), Iter: minIter,
		AuthHash: authHash, Wrapped: base64.StdEncoding.EncodeToString(wrapped), Created: nowMs(),
	}); err != nil {
		t.Fatal(err)
	}
	if a.store, err = OpenStore(filepath.Join(dir, "messages.json")); err != nil {
		t.Fatal(err)
	}
	if a.sess, err = OpenSessions(filepath.Join(dir, "sessions.json")); err != nil {
		t.Fatal(err)
	}
	if a.auth, err = NewAuth(filepath.Join(dir, "secret.key")); err != nil {
		t.Fatal(err)
	}
	a.ups = NewUploads(a.tmpDir)
	a.icons = buildIcons()
	if err := a.loadStatic(); err != nil {
		t.Fatal(err)
	}
	return a, authB64
}

func TestClientIPTrust(t *testing.T) {
	a, _ := newTestApp(t)

	// Public client trying to spoof X-Real-IP must be ignored.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:54321"
	r.Header.Set("X-Real-IP", "1.2.3.4")
	if got := a.clientIP(r); got != "203.0.113.5" {
		t.Fatalf("expected public remote addr 203.0.113.5, got %q", got)
	}

	// Trusted loopback proxy with valid X-Real-IP must be honoured.
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-Real-IP", "198.51.100.7")
	if got := a.clientIP(r); got != "198.51.100.7" {
		t.Fatalf("expected forwarded 198.51.100.7, got %q", got)
	}

	// Trusted proxy sending malformed header falls back to remote IP.
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-Real-IP", "not-an-ip\r\ninjected")
	if got := a.clientIP(r); got != "127.0.0.1" {
		t.Fatalf("expected fallback 127.0.0.1, got %q", got)
	}

	// DROP_TRUST_PROXY=none disables proxy header completely.
	p, priv, err := parseTrustProxy("none")
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.TrustProxy, a.cfg.TrustPrivate = p, priv
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-Real-IP", "198.51.100.7")
	if got := a.clientIP(r); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when proxy disabled, got %q", got)
	}
}

func TestPerIPRateLimit(t *testing.T) {
	a, _ := newTestApp(t)

	// Per-IP limit kicks in after loginMaxFails.
	for i := 0; i < loginMaxFails; i++ {
		if !a.auth.LoginAllowed("198.51.100.1") {
			t.Fatalf("should allow attempt %d", i)
		}
		a.auth.LoginFailed("198.51.100.1")
	}
	if a.auth.LoginAllowed("198.51.100.1") {
		t.Fatal("expected per-IP lockout")
	}
	// Failures spread over many IPs must not lock out anyone else (the owner).
	for i := 0; i < 200; i++ {
		a.auth.LoginFailed(fmt.Sprintf("203.0.113.%d", i))
	}
	if !a.auth.LoginAllowed("198.51.100.2") {
		t.Fatal("failures from other IPs locked out a fresh IP")
	}
	a.auth.LoginOK("198.51.100.1")
	if !a.auth.LoginAllowed("198.51.100.1") {
		t.Fatal("expected LoginOK to clear the IP's counter")
	}
}

// Abort (janitor, sign-out) must not wait for a slow client's in-flight chunk.
func TestAbortDoesNotWaitForSlowChunk(t *testing.T) {
	us := NewUploads(t.TempDir())
	u, err := us.Create("sid1", "dev1", 128, 64, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	res := make(chan error, 1)
	go func() {
		_, err := u.WriteChunk(0, pr, 64)
		res <- err
	}()
	pw.Write(make([]byte, 10)) // writer is now mid-chunk, holding the read lock

	done := make(chan bool, 1)
	go func() { done <- us.Abort(u.ID, "sid1") }()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("abort failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Abort blocked on an in-flight chunk")
	}

	pw.Write(make([]byte, 54))
	pw.Close()
	if err := <-res; err != errUploadClosed {
		t.Fatalf("writer after abort: got %v, want errUploadClosed", err)
	}
	for i := 0; i < 100; i++ { // file is removed once the writer leaves
		if _, err := os.Stat(u.path); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("upload file not removed after the writer finished")
}

func TestStoreIndexAndDeleteMany(t *testing.T) {
	p := filepath.Join(t.TempDir(), "messages.json")
	st, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := st.Add(Message{Kind: "file", File: &FileInfo{Key: "0123456789abcdef0123456789abcdef", Size: 100}, Created: 1})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := st.Add(Message{Kind: "file", File: &FileInfo{Key: "fedcba9876543210fedcba9876543210", Size: 200}, Created: 2})
	if err != nil {
		t.Fatal(err)
	}
	m3, err := st.Add(Message{Kind: "text", Text: "abc", Created: 3})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := st.FindKey(m1.File.Key); !ok || got.ID != m1.ID {
		t.Fatalf("FindKey failed: ok=%v got=%+v", ok, got)
	}
	removed, err := st.DeleteMany([]int64{m1.ID, m3.ID})
	if err != nil || len(removed) != 2 {
		t.Fatalf("DeleteMany failed: removed=%d err=%v", len(removed), err)
	}
	if _, ok := st.FindKey(m1.File.Key); ok {
		t.Fatal("expected deleted key to be removed from index")
	}
	if _, ok := st.FindKey(m2.File.Key); !ok {
		t.Fatal("expected remaining key to stay indexed")
	}
	// Re-open from disk and confirm persistence.
	st2, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := st2.FindKey(m2.File.Key); !ok || got.ID != m2.ID {
		t.Fatalf("reopened FindKey failed: ok=%v got=%+v", ok, got)
	}
}

func TestUploadsConcurrencyAndOwnership(t *testing.T) {
	us := NewUploads(t.TempDir())
	chunkSize := int64(64)
	totalSize := int64(64 * 4)

	// Atomic disk reservation should reject when free space is insufficient.
	if _, err := us.Create("sid1", "dev1", totalSize, chunkSize, 1000, func() int64 { return 500 }); err != errNoDiskSpace {
		t.Fatalf("expected errNoDiskSpace, got %v", err)
	}

	u, err := us.Create("sid1", "dev1", totalSize, chunkSize, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatal(err)
	}
	// Another session must not see or abort sid1's upload.
	if us.GetForSession(u.ID, "sid2") != nil {
		t.Fatal("sid2 should not access sid1's upload")
	}
	if us.Abort(u.ID, "sid2") {
		t.Fatal("sid2 should not abort sid1's upload")
	}

	// Parallel chunk writes + concurrent Abort race test.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			data := bytes.Repeat([]byte{byte(idx + 1)}, int(chunkSize))
			n, err := u.WriteChunk(idx, bytes.NewReader(data), chunkSize)
			if err != nil || n != chunkSize {
				t.Errorf("chunk %d write failed: n=%d err=%v", idx, n, err)
			}
		}(i)
	}
	wg.Wait()

	taken, missing, found := us.Take(u.ID, "sid1")
	if !found || missing != 0 || taken == nil {
		t.Fatalf("Take failed: found=%v missing=%d taken=%v", found, missing, taken)
	}
	taken.f.Close()
	os.Remove(taken.path)

	// AbortSession cleans up active uploads for revoked sessions.
	u2, err := us.Create("sid_revoked", "dev", 32, 64, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatal(err)
	}
	us.AbortSession("sid_revoked")
	if us.GetForSession(u2.ID, "sid_revoked") != nil {
		t.Fatal("expected upload to be aborted on session revocation")
	}
}

func TestHTTPFlowAndSecurityHeaders(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	// Verify static page headers & strict CSP.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for k, want := range map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "no-referrer",
		"X-Frame-Options":            "DENY",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Content-Security-Policy":    pageCSP,
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}

	// Login as CLI session #1.
	loginBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "cli", "device": "cli-box"})
	resp, err = http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("cli login failed: status=%v err=%v", resp.StatusCode, err)
	}
	var lr struct {
		SID   string `json:"sid"`
		Token string `json:"token"`
	}
	json.NewDecoder(resp.Body).Decode(&lr)
	resp.Body.Close()

	// Login as web session #2.
	loginWeb, _ := json.Marshal(map[string]string{"auth": authB64, "client": "web", "device": "browser"})
	resp, err = http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginWeb))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("web login failed: status=%v err=%v", resp.StatusCode, err)
	}
	cookies := resp.Cookies()
	resp.Body.Close()

	// Web cookie write WITHOUT X-Drop must be rejected with 403 (CSRF guard).
	req, _ := http.NewRequest("POST", srv.URL+"/api/text", bytes.NewReader([]byte(`{"text":"x"}`)))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Drop, got %d", resp.StatusCode)
	}

	// Web session renames CLI session (matching CLI's promise).
	req, _ = http.NewRequest("PATCH", srv.URL+"/api/sessions/"+lr.SID, bytes.NewReader([]byte(`{"name":"MacBook-CLI"}`)))
	req.Header.Set("X-Drop", "1")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("rename session failed: status=%d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	if s, ok := a.sess.Get(lr.SID); !ok || s.Name != "MacBook-CLI" {
		t.Fatalf("expected renamed session, got ok=%v name=%q", ok, s.Name)
	}

	// CLI initiates upload, uploads 1 chunk, finishes, and retrieves ciphertext.
	doCLI := func(method, path string, body io.Reader) *http.Response {
		r, _ := http.NewRequest(method, srv.URL+path, body)
		r.Header.Set("Authorization", "Bearer "+lr.Token)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	resp = doCLI("POST", "/api/uploads", bytes.NewReader([]byte(`{"size":32}`)))
	if resp.StatusCode != 201 {
		t.Fatalf("upload init status %d", resp.StatusCode)
	}
	var up struct {
		ID string `json:"id"`
	}
	json.NewDecoder(resp.Body).Decode(&up)
	resp.Body.Close()

	resp = doCLI("PUT", "/api/uploads/"+up.ID+"/0", bytes.NewReader(bytes.Repeat([]byte("A"), 32)))
	if resp.StatusCode != 204 {
		t.Fatalf("upload chunk status %d", resp.StatusCode)
	}
	resp.Body.Close()

	env := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 32)...))
	finBody, _ := json.Marshal(map[string]string{"meta": env})
	resp = doCLI("POST", "/api/uploads/"+up.ID+"/finish", bytes.NewReader(finBody))
	if resp.StatusCode != 201 {
		t.Fatalf("upload finish status %d", resp.StatusCode)
	}
	var msg Message
	json.NewDecoder(resp.Body).Decode(&msg)
	resp.Body.Close()

	resp = doCLI("GET", "/f/"+msg.File.Key+"/x", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("serveFile status %d", resp.StatusCode)
	}
	gotBlob, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(gotBlob) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(gotBlob))
	}

	// Sweep expired message cleanly in batch.
	a.cfg.FileTTL = time.Millisecond
	time.Sleep(5 * time.Millisecond)
	a.sweep()
	if _, ok := a.store.Get(msg.ID); ok {
		t.Fatal("expected expired message to be swept")
	}
}

func TestStaticHashingAndVersionEvent(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	if a.buildHash == "" {
		t.Fatal("expected non-empty buildHash")
	}

	// index.html must carry ?v=<hash> for css/js assets, drop-build meta, and no-cache.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	indexBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("index Cache-Control = %q, want no-cache", cc)
	}
	indexHTML := string(indexBytes)
	for _, want := range []string{
		`href="/app.css?v=` + a.static["app.css"].hash + `"`,
		`src="/shared.js?v=` + a.static["shared.js"].hash + `"`,
		`src="/app.js?v=` + a.static["app.js"].hash + `"`,
		`<meta name="drop-build" content="` + a.buildHash + `">`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Errorf("index.html missing %s", want)
		}
	}

	// sw.js must rewrite importScripts('/shared.js') with ?v=<hash> and stay no-cache.
	resp, err = http.Get(srv.URL + "/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	swBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("sw.js Cache-Control = %q, want no-cache", cc)
	}
	wantImport := "importScripts('/shared.js?v=" + a.static["shared.js"].hash + "')"
	if !strings.Contains(string(swBytes), wantImport) {
		t.Errorf("sw.js missing %s", wantImport)
	}

	// Versioned asset with matching ?v= gets immutable caching; unversioned or wrong ?v= stays no-cache.
	resp, err = http.Get(srv.URL + "/app.js?v=" + a.static["app.js"].hash)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("versioned app.js Cache-Control = %q, want immutable", cc)
	}
	resp, err = http.Get(srv.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("unversioned app.js Cache-Control = %q, want no-cache", cc)
	}
	resp, err = http.Get(srv.URL + "/sw.js?v=" + a.static["sw.js"].hash)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("sw.js with ?v= Cache-Control = %q, want no-cache", cc)
	}

	// Login and verify /api/me and /api/events expose buildHash.
	loginBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "web", "device": "browser"})
	resp, err = http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login failed: %v", err)
	}
	cookies := resp.Cookies()
	resp.Body.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/api/me failed: %v", err)
	}
	var me map[string]any
	json.NewDecoder(resp.Body).Decode(&me)
	resp.Body.Close()
	if me["build"] != a.buildHash {
		t.Fatalf("/api/me build = %v, want %q", me["build"], a.buildHash)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ = http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/events", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/api/events failed: %v", err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	var gotVerEvent, gotBuildData bool
	for i := 0; i < 6 && sc.Scan(); i++ {
		line := sc.Text()
		if line == "event: ver" {
			gotVerEvent = true
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, a.buildHash) {
			gotBuildData = true
			break
		}
	}
	if !gotVerEvent || !gotBuildData {
		t.Fatalf("expected initial SSE ver event with buildHash %q, gotVerEvent=%v gotBuildData=%v", a.buildHash, gotVerEvent, gotBuildData)
	}
}
