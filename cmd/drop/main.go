// Command drop is the end-to-end encrypted command-line client for Drop.
package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const version = "2.0.0"

const usage = `drop —— 端到端加密地在自己的设备间传文字和文件

  drop login [网址]      登录（只需一次）
  drop 文件 [文件…]      发送文件
  drop -t 文字…          发送一段文字
  命令 | drop            发送管道里的文字
  drop -c                发送剪贴板里的文字
  drop -p                取最新一条文字：打印并复制到剪贴板
  drop -g [N]            下载最新的 N 个文件到当前目录（默认 1）
  drop logout            退出登录并删除本机保存的密钥
  drop -v                版本
`

type Config struct {
	URL    string `json:"url"`
	Token  string `json:"token"`
	SID    string `json:"sid"`
	Device string `json:"device"`
	// Key is the data key that encrypts everything. Anyone with this file can
	// read your messages, so it is written with mode 0600.
	Key string `json:"key"`
}

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "drop", "config.json"), nil
}

func loadConfig() (*Config, error) {
	p, err := configPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("还没有登录，先运行: drop login 你的网址")
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("配置文件损坏 (%s): %w", p, err)
	}
	if c.URL == "" || c.Token == "" || c.Key == "" {
		return nil, errors.New("还没有登录，先运行: drop login 你的网址")
	}
	return &c, nil
}

func saveConfig(c *Config) error {
	p, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

// ---------- HTTP ----------

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string {
	switch {
	case e.Msg == "wrong password":
		return "密码不对"
	case e.Status == 401:
		return "登录已失效（可能在别的设备上被退出了，或改过密码），请重新运行 drop login"
	case e.Msg == "not initialised":
		return "服务器还没有初始化账号"
	case e.Msg == "too many attempts":
		return "尝试次数过多，请 15 分钟后再试"
	}
	return fmt.Sprintf("服务器返回 %d: %s", e.Status, e.Msg)
}

type Client struct {
	base  string
	token string
	key   []byte
	hc    *http.Client
}

func newClient(base, token string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 2 * time.Minute
	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("重定向次数过多")
			}
			prev := via[len(via)-1].URL
			if prev.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("拒绝从 https 重定向到非安全连接")
			}
			if !strings.EqualFold(prev.Host, req.URL.Host) {
				return errors.New("拒绝跨域名重定向")
			}
			return nil
		},
	}
	return &Client{base: base, token: token, hc: hc}
}

var userAgent = fmt.Sprintf("drop-cli/%s (%s/%s)", version, runtime.GOOS, runtime.GOARCH)

func (c *Client) do(method, path string, body io.Reader, ctype string) (*http.Response, error) {
	return c.doCtx(context.Background(), method, path, body, ctype)
}

func (c *Client) doCtx(ctx context.Context, method, path string, body io.Reader, ctype string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败: %w", c.base, err)
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var e struct {
			Error string `json:"error"`
		}
		msg := strings.TrimSpace(string(b))
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return nil, &apiError{resp.StatusCode, msg}
	}
	return resp, nil
}

// call sends in as JSON (when non-nil) and decodes the reply into out.
// It reports false for a 204 reply.
func (c *Client) call(method, path string, in, out any) (bool, error) {
	var body io.Reader
	ctype := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return false, err
		}
		body, ctype = bytes.NewReader(b), "application/json"
	}
	resp, err := c.do(method, path, body, ctype)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return false, nil
	}
	if out == nil {
		io.Copy(io.Discard, resp.Body)
		return true, nil
	}
	return true, json.NewDecoder(resp.Body).Decode(out)
}

type Me struct {
	SID       string `json:"sid"`
	Device    string `json:"device"`
	ChunkSize int64  `json:"chunkSize"`
	MaxFile   int64  `json:"maxFile"`
}

type FileInfo struct {
	Key  string `json:"key"`
	Size int64  `json:"size"`
	Meta string `json:"meta"`
}

type Message struct {
	ID      int64     `json:"id"`
	Kind    string    `json:"kind"`
	Text    string    `json:"text"`
	File    *FileInfo `json:"file"`
	Device  string    `json:"device"`
	Created int64     `json:"created"`
}

type FileMeta struct {
	Name  string `json:"name"`
	Mime  string `json:"mime"`
	Size  int64  `json:"size"`
	Chunk int64  `json:"chunk"`
	N     int    `json:"n"`
	Nonce string `json:"nonce"`
	W     int    `json:"w,omitempty"`
	H     int    `json:"h,omitempty"`
}

// connect loads the saved login.
func connect() (*Client, *Config, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, err
	}
	c := newClient(cfg.URL, cfg.Token)
	if c.key, err = base64.StdEncoding.DecodeString(cfg.Key); err != nil || len(c.key) != 32 {
		return nil, nil, errors.New("配置里的密钥损坏，请重新运行 drop login")
	}
	return c, cfg, nil
}

// ---------- main ----------

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "drop:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		if !isTerminal(os.Stdin) {
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20))
			if err != nil {
				return err
			}
			return sendText(string(b))
		}
		fmt.Fprint(os.Stderr, usage)
		return nil
	}
	switch args[0] {
	case "login":
		return login(args[1:])
	case "logout":
		return logout()
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	case "-v", "--version", "version":
		fmt.Println("drop", version, runtime.GOOS+"/"+runtime.GOARCH)
		return nil
	case "-t":
		if len(args) < 2 {
			return errors.New("用法: drop -t 文字")
		}
		return sendText(strings.Join(args[1:], " "))
	case "-c":
		s, err := clipPaste()
		if err != nil {
			return err
		}
		return sendText(s)
	case "-p":
		return pullText()
	case "-g":
		n := 1
		if len(args) > 1 {
			v, err := strconv.Atoi(args[1])
			if err != nil || v < 1 || v > 100 {
				return errors.New("用法: drop -g [1-100]")
			}
			n = v
		}
		return getFiles(n)
	case "--":
		args = args[1:]
	default:
		if strings.HasPrefix(args[0], "-") {
			return fmt.Errorf("不认识的选项 %s，运行 drop -h 查看用法", args[0])
		}
	}
	if len(args) == 0 {
		return errors.New("没有要发送的文件")
	}
	return sendFiles(args)
}

// ---------- login ----------

func normalizeURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("网址不对: %q", s)
	}
	host := u.Hostname()
	local := host == "localhost" || net.ParseIP(host).IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("只支持 https 网址")
	}
	return u.Scheme + "://" + u.Host, nil
}

func deviceName() string {
	h, _ := os.Hostname()
	h = strings.TrimSuffix(h, ".local")
	if h == "" {
		h = runtime.GOOS
	}
	return h
}

func login(args []string) error {
	oldCfg, oldErr := loadConfig()
	raw := ""
	if len(args) > 0 {
		raw = args[0]
	} else if oldErr == nil {
		raw = oldCfg.URL
	}
	if raw == "" {
		var err error
		if raw, err = prompt("服务器网址: "); err != nil {
			return err
		}
	}
	base, err := normalizeURL(raw)
	if err != nil {
		return err
	}

	pw, err := readSecret("密码: ")
	if err != nil {
		return err
	}
	c := newClient(base, "")
	var pre struct {
		Salt string `json:"salt"`
		Iter int    `json:"iter"`
	}
	if _, err := c.call("GET", "/api/prelogin", nil, &pre); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "正在计算密钥…")
	auth, kek, err := deriveKeys(pw, pre.Salt, pre.Iter)
	if err != nil {
		return err
	}
	defer clear(kek)
	defer clear(auth)
	var lr struct {
		Token   string `json:"token"`
		SID     string `json:"sid"`
		Wrapped string `json:"wrapped"`
	}
	if _, err := c.call("POST", "/api/login", map[string]string{"auth": base64.StdEncoding.EncodeToString(auth), "client": "cli", "device": deviceName()}, &lr); err != nil {
		return err
	}
	c.token = lr.Token
	wrapped, err := base64.StdEncoding.DecodeString(lr.Wrapped)
	var key []byte
	if err == nil {
		key, err = open(kek, "wrap", wrapped)
	}
	if err != nil || len(key) != 32 {
		c.call("POST", "/api/logout", nil, nil)
		return errors.New("无法解开加密钥匙")
	}
	defer clear(key)
	cfg := &Config{URL: base, Token: lr.Token, SID: lr.SID, Device: deviceName(), Key: base64.StdEncoding.EncodeToString(key)}
	if err := saveConfig(cfg); err != nil {
		c.call("POST", "/api/logout", nil, nil)
		return err
	}
	// Revoke the previous session only after the replacement login is persisted.
	if oldErr == nil && oldCfg.Token != "" && oldCfg.Token != cfg.Token {
		newClient(oldCfg.URL, oldCfg.Token).call("POST", "/api/logout", nil, nil)
	}
	p, _ := configPath()
	fmt.Fprintf(os.Stderr, "已登录，设备名“%s”（可在网页设置里改名或让它退出）。\n密钥保存在 %s\n", cfg.Device, p)
	return nil
}

func logout() error {
	cfg, err := loadConfig()
	if err == nil {
		if _, err := newClient(cfg.URL, cfg.Token).call("POST", "/api/logout", nil, nil); err != nil {
			fmt.Fprintln(os.Stderr, "提示: 服务器上的退出没有成功:", err)
		}
	}
	p, _ := configPath()
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintln(os.Stderr, "已退出，本机密钥已删除。")
	return nil
}

// ---------- text ----------

const maxText = 1400 << 10

func sendText(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("没有内容可发送")
	}
	if len(s) > maxText {
		return errors.New("文字太长了，请保存成文件再发送")
	}
	c, _, err := connect()
	if err != nil {
		return err
	}
	env, err := sealText(c.key, "text", s)
	if err != nil {
		return err
	}
	if _, err := c.call("POST", "/api/text", map[string]string{"text": env}, nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "已发送文字（%d 个字符）\n", len([]rune(s)))
	return nil
}

func pullText() error {
	c, _, err := connect()
	if err != nil {
		return err
	}
	var m Message
	got, err := c.call("GET", "/api/latest/text", nil, &m)
	if err != nil {
		return err
	}
	if !got {
		return errors.New("还没有文字消息")
	}
	s, err := openText(c.key, "text", m.Text)
	if err != nil {
		return err
	}
	if isTerminal(os.Stdout) {
		fmt.Print(termSafe(s)) // no escape sequences into the terminal
	} else {
		fmt.Print(s)
	}
	if isTerminal(os.Stdout) && !strings.HasSuffix(s, "\n") {
		fmt.Println()
	}
	if err := clipCopy(s); err != nil {
		fmt.Fprintln(os.Stderr, "（复制到剪贴板失败:", err, "）")
	} else {
		fmt.Fprintf(os.Stderr, "已复制到剪贴板（来自 %s，%s）\n", m.Device, time.UnixMilli(m.Created).Format("01-02 15:04"))
	}
	return nil
}

// ---------- files out ----------

var mimes = map[string]string{
	"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif", "webp": "image/webp",
	"heic": "image/heic", "avif": "image/avif", "bmp": "image/bmp",
	"mp4": "video/mp4", "m4v": "video/mp4", "mov": "video/quicktime", "webm": "video/webm", "mkv": "video/x-matroska",
	"mp3": "audio/mpeg", "m4a": "audio/mp4", "aac": "audio/aac", "flac": "audio/flac", "wav": "audio/wav", "ogg": "audio/ogg",
	"pdf": "application/pdf", "txt": "text/plain", "log": "text/plain", "md": "text/markdown", "zip": "application/zip",
	"apk": "application/vnd.android.package-archive",
}

func guessMime(name string) string {
	if m, ok := mimes[strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))]; ok {
		return m
	}
	return "application/octet-stream"
}

func fmtSize(n int64) string {
	f := float64(n)
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	i := -1
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if f < 10 {
		return fmt.Sprintf("%.1f %s", f, units[i])
	}
	return fmt.Sprintf("%.0f %s", f, units[i])
}

type progress struct {
	label string
	total int64
	done  atomic.Int64
	start time.Time
	stop  chan struct{}
	wg    sync.WaitGroup
}

func startProgress(label string, total int64) *progress {
	p := &progress{label: label, total: total, start: time.Now(), stop: make(chan struct{})}
	if !isTerminal(os.Stderr) {
		return p
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				fmt.Fprint(os.Stderr, "\r\033[K")
				return
			case <-t.C:
				d := p.done.Load()
				secs := max(time.Since(p.start).Seconds(), 0.001)
				speed := float64(d) / secs
				pct := 100.0
				if p.total > 0 {
					pct = float64(d) * 100 / float64(p.total)
				}
				fmt.Fprintf(os.Stderr, "\r\033[K%s  %3.0f%%  %s / %s  %s/s", p.label, pct, fmtSize(d), fmtSize(p.total), fmtSize(int64(speed)))
			}
		}
	}()
	return p
}

func (p *progress) finish() {
	close(p.stop)
	p.wg.Wait()
}

func sendFiles(paths []string) error {
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if st.IsDir() {
			return fmt.Errorf("%s 是文件夹，请先打包成 zip", p)
		}
	}
	c, _, err := connect()
	if err != nil {
		return err
	}
	var me Me
	if _, err := c.call("GET", "/api/me", nil, &me); err != nil {
		return err
	}
	for _, p := range paths {
		if err := uploadFile(c, me, p); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	return nil
}

func retryCtx(ctx context.Context, fn func() error) error {
	var err error
	for k := 0; k < 6; k++ {
		if err = fn(); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ae *apiError
		if errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != 408 && ae.Status != 429 {
			return err
		}
		timer := time.NewTimer(time.Duration(1<<k) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func uploadFile(c *Client, me Me, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	name := filepath.Base(path)
	if size > me.MaxFile {
		return fmt.Errorf("超过单个文件上限 %s", fmtSize(me.MaxFile))
	}
	P := me.ChunkSize - 16
	n := int(max(1, (size+P-1)/P))
	base := make([]byte, 12)
	rand.Read(base)
	g, err := newGCM(c.key)
	if err != nil {
		return err
	}

	var up struct {
		ID        string `json:"id"`
		ChunkSize int64  `json:"chunkSize"`
		Chunks    int    `json:"chunks"`
	}
	if _, err := c.call("POST", "/api/uploads", map[string]int64{"size": size + 16*int64(n)}, &up); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			c.call("DELETE", "/api/uploads/"+up.ID, nil, nil)
		}
	}()
	if up.Chunks != n || up.ChunkSize != me.ChunkSize {
		return errors.New("服务器分块设置已变化，请重试")
	}

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stopSig()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()

	prog := startProgress(name, size)
	jobs := make(chan int)
	errc := make(chan error, 3)
	var wg sync.WaitGroup
	for w := 0; w < min(3, n); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, P)
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				pl := min(P, size-int64(i)*P)
				if _, err := f.ReadAt(buf[:pl], int64(i)*P); err != nil && !(errors.Is(err, io.EOF) && pl == 0) {
					errc <- err
					cancel()
					return
				}
				ct := encChunk(g, base, i, n, buf[:pl])
				err := retryCtx(ctx, func() error {
					resp, err := c.doCtx(ctx, "PUT", fmt.Sprintf("/api/uploads/%s/%d", up.ID, i), bytes.NewReader(ct), "application/octet-stream")
					if err != nil {
						return err
					}
					io.Copy(io.Discard, resp.Body)
					return resp.Body.Close()
				})
				if err != nil {
					errc <- err
					cancel()
					return
				}
				prog.done.Add(pl)
			}
		}()
	}
	var sendErr error
feed:
	for i := 0; i < n; i++ {
		select {
		case jobs <- i:
		case sendErr = <-errc:
			cancel()
			break feed
		case <-ctx.Done():
			sendErr = ctx.Err()
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	prog.finish()
	if sendErr == nil {
		select {
		case sendErr = <-errc:
		default:
		}
	}
	if sendErr != nil {
		return sendErr
	}

	meta := FileMeta{Name: name, Mime: guessMime(name), Size: size, Chunk: P, N: n, Nonce: base64.StdEncoding.EncodeToString(base)}
	body := map[string]string{}
	if data, w, h, ok := makeThumb(path, meta.Mime, size); ok {
		if env, err := seal(c.key, "thumb", data); err == nil {
			body["thumb"] = base64.StdEncoding.EncodeToString(env)
			meta.W, meta.H = w, h
		}
	}
	mj, _ := json.Marshal(meta)
	if body["meta"], err = sealText(c.key, "meta", string(mj)); err != nil {
		return err
	}
	if err := retryCtx(ctx, func() error { _, err := c.call("POST", "/api/uploads/"+up.ID+"/finish", body, nil); return err }); err != nil {
		return err
	}
	ok = true
	secs := time.Since(prog.start).Seconds()
	fmt.Fprintf(os.Stderr, "已发送 %s（%s，%.1f 秒）\n", name, fmtSize(size), secs)
	return nil
}

// ---------- files in ----------

// termSafe drops control characters (ESC etc.) except newline and tab.
func termSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, s)
}

var winReserved = regexp.MustCompile(`(?i)^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$`)

// safeName makes a received name safe to create in the current directory on
// any OS.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
		case r == 0x200b || r == 0x200e || r == 0x200f || r == 0xfeff || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
		case strings.ContainsRune(`/\:*?"<>|`, r):
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(strings.TrimSpace(b.String()), ".")
	if r := []rune(out); len(r) > 180 {
		out = string(r[:180])
	}
	if stem, _, _ := strings.Cut(out, "."); stem == "" || winReserved.MatchString(strings.TrimSpace(stem)) {
		out = "file-" + out
	}
	return out
}

func uniquePath(name string) string {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	p := name
	for i := 1; ; i++ {
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			if _, err := os.Lstat(p + ".part"); errors.Is(err, os.ErrNotExist) {
				return p
			}
		}
		p = fmt.Sprintf("%s (%d)%s", stem, i, ext)
	}
}

func getFiles(want int) error {
	c, _, err := connect()
	if err != nil {
		return err
	}
	var files []Message
	before := int64(0)
	for len(files) < want {
		var res struct {
			Messages []Message `json:"messages"`
			More     bool      `json:"more"`
		}
		q := "/api/messages?limit=200"
		if before > 0 {
			q += fmt.Sprintf("&before=%d", before)
		}
		if _, err := c.call("GET", q, nil, &res); err != nil {
			return err
		}
		for i := len(res.Messages) - 1; i >= 0 && len(files) < want; i-- {
			if m := res.Messages[i]; m.Kind == "file" && m.File != nil {
				files = append(files, m)
			}
		}
		if !res.More || len(res.Messages) == 0 {
			break
		}
		before = res.Messages[0].ID
	}
	if len(files) == 0 {
		return errors.New("还没有文件")
	}
	failed := 0
	for _, m := range files {
		if err := download(c, m); err != nil {
			fmt.Fprintln(os.Stderr, "下载失败:", err)
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d 个文件下载失败", failed)
	}
	return nil
}

func download(c *Client, m Message) error {
	js, err := openText(c.key, "meta", m.File.Meta)
	if err != nil {
		return fmt.Errorf("消息 %d: %w", m.ID, err)
	}
	var meta FileMeta
	if err := json.Unmarshal([]byte(js), &meta); err != nil {
		return err
	}
	if meta.Chunk <= 0 || meta.Chunk > 256<<20 || meta.N < 1 || meta.Size < 0 ||
		int64(meta.N) != max(1, (meta.Size+meta.Chunk-1)/meta.Chunk) || m.File.Size != meta.Size+16*int64(meta.N) {
		return fmt.Errorf("消息 %d: 文件信息不一致", m.ID)
	}
	base, err := base64.StdEncoding.DecodeString(meta.Nonce)
	if err != nil || len(base) != 12 {
		return fmt.Errorf("消息 %d: 文件信息不一致", m.ID)
	}
	g, err := newGCM(c.key)
	if err != nil {
		return err
	}
	name := safeName(meta.Name)
	dst := uniquePath(name)
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			out.Close()
			os.Remove(tmp)
		}
	}()
	resp, err := c.do("GET", "/f/"+m.File.Key+"/x", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	prog := startProgress(name, meta.Size)
	err = decryptStream(g, base, meta, resp.Body, out, prog)
	prog.finish()
	if err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil { // taken while we were downloading
		dst = uniquePath(name)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	ok = true
	t := time.UnixMilli(m.Created)
	os.Chtimes(dst, t, t)
	fmt.Fprintf(os.Stderr, "已下载 %s（%s，来自 %s）\n", dst, fmtSize(meta.Size), m.Device)
	return nil
}

func decryptStream(g cipher.AEAD, base []byte, meta FileMeta, r io.Reader, w io.Writer, prog *progress) error {
	ct := make([]byte, meta.Chunk+16)
	pt := make([]byte, meta.Chunk)
	for i := 0; i < meta.N; i++ {
		pl := min(meta.Chunk, meta.Size-int64(i)*meta.Chunk)
		if _, err := io.ReadFull(r, ct[:pl+16]); err != nil {
			return fmt.Errorf("读取第 %d 块失败: %w", i, err)
		}
		p, err := decChunk(g, base, i, meta.N, ct[:pl+16], pt)
		if err != nil {
			return fmt.Errorf("第 %d 块解密失败（文件被改动过？）", i)
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
		prog.done.Add(pl)
	}
	return nil
}
