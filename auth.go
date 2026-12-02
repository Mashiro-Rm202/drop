package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	cookieName = "drop_session"
	// Browsers cap cookie lifetime at 400 days; the cookie is reissued monthly
	// and a session unused for 400 days is dropped.
	cookieTTL   = 400 * 24 * time.Hour
	cookieRenew = 30 * 24 * time.Hour

	loginWindow    = 15 * time.Minute
	loginMaxFails  = 10
	globalMaxFails = 30
	maxTrackedIPs  = 4096
)

// Auth signs session IDs so a cookie or token can't be forged; whether the
// session still exists (i.e. was not signed out) is checked in Sessions.
type Auth struct {
	secret []byte

	fmu        sync.Mutex
	fails      map[string]*failRec
	globalFail failRec
}

type failRec struct {
	n     int
	start time.Time
}

func NewAuth(keyPath string) (*Auth, error) {
	a := &Auth{fails: map[string]*failRec{}}
	b, err := os.ReadFile(keyPath)
	switch {
	case err == nil && len(b) >= 32:
		a.secret = b
	case err == nil || errors.Is(err, os.ErrNotExist):
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, k, 0o600); err != nil {
			return nil, err
		}
		a.secret = k
	default:
		return nil, err
	}
	return a, nil
}

func (a *Auth) mac(kind, sid string) string {
	m := hmac.New(sha256.New, a.secret)
	m.Write([]byte(kind + "|" + sid))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *Auth) CookieValue(sid string) string { return sid + "." + a.mac("web", sid) }
func (a *Auth) TokenValue(sid string) string  { return "drp_" + sid + "." + a.mac("cli", sid) }

func (a *Auth) parse(kind, v string) (string, bool) {
	sid, sig, ok := strings.Cut(v, ".")
	if !ok || !sidRe.MatchString(sid) {
		return "", false
	}
	return sid, hmac.Equal([]byte(sig), []byte(a.mac(kind, sid)))
}

func (a *Auth) ParseCookie(v string) (string, bool) { return a.parse("web", v) }

func (a *Auth) ParseToken(v string) (string, bool) {
	v, ok := strings.CutPrefix(v, "drp_")
	if !ok {
		return "", false
	}
	return a.parse("cli", v)
}

func (a *Auth) LoginAllowed(ip string) bool {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	now := time.Now()
	if a.globalFail.n >= globalMaxFails && now.Sub(a.globalFail.start) <= loginWindow {
		return false
	}
	r := a.fails[ip]
	if r == nil || now.Sub(r.start) > loginWindow {
		return true
	}
	return r.n < loginMaxFails
}

func (a *Auth) LoginFailed(ip string) {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	now := time.Now()
	if a.globalFail.n == 0 || now.Sub(a.globalFail.start) > loginWindow {
		a.globalFail = failRec{n: 1, start: now}
	} else {
		a.globalFail.n++
	}
	for k, r := range a.fails { // keep the map small
		if now.Sub(r.start) > loginWindow {
			delete(a.fails, k)
		}
	}
	r := a.fails[ip]
	if r == nil {
		if len(a.fails) >= maxTrackedIPs {
			return
		}
		r = &failRec{start: now}
		a.fails[ip] = r
	}
	r.n++
}

func (a *Auth) LoginOK(ip string) {
	a.fmu.Lock()
	delete(a.fails, ip)
	a.globalFail = failRec{}
	a.fmu.Unlock()
}
