package main

// One password, two keys (same idea as Bitwarden):
//
//	master = PBKDF2-HMAC-SHA256(password, salt, iter, 32 bytes)   on the device
//	auth   = HKDF-SHA256(master, info "drop-auth")  -> sent to the server to log in
//	kek    = HKDF-SHA256(master, info "drop-enc")   -> never leaves the device
//
// All data is encrypted with a random 32-byte data key. The server stores that
// key only wrapped (AES-GCM) under kek, plus SHA-256(auth) to check logins.
// Knowing auth or its hash does not reveal kek, and changing the password just
// re-wraps the data key, so nothing has to be re-encrypted.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	defaultIter = 600000
	minIter     = 100_000
	maxIter     = 10_000_000
	maxWrapped  = 1 << 10
)

type Account struct {
	V        int    `json:"v"`
	Salt     string `json:"salt"`     // base64, 16 bytes
	Iter     int    `json:"iter"`     // PBKDF2 iterations
	AuthHash string `json:"authHash"` // base64 SHA-256 of the auth key
	Wrapped  string `json:"wrapped"`  // data key sealed under kek (envelope, purpose "wrap")
	Created  int64  `json:"created"`
	Changed  int64  `json:"changed,omitempty"`
}

func (a *App) readAccount() (*Account, error) {
	a.accMu.RLock()
	cached := a.account
	a.accMu.RUnlock()
	if cached != nil {
		cp := *cached
		return &cp, nil
	}
	return a.reloadAccount()
}

func (a *App) reloadAccount() (*Account, error) {
	b, err := os.ReadFile(a.accountPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var acc Account
	if err := json.Unmarshal(b, &acc); err != nil {
		return nil, fmt.Errorf("parse account: %w", err)
	}
	a.accMu.Lock()
	cp := acc
	a.account = &cp
	a.accMu.Unlock()
	return &acc, nil
}

func (a *App) writeAccount(acc *Account) error {
	b, err := json.Marshal(acc)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(a.accountPath, b); err != nil {
		return err
	}
	a.accMu.Lock()
	cp := *acc
	a.account = &cp
	a.accMu.Unlock()
	return nil
}

// authOK checks a base64 auth key against the stored hash in constant time.
func (acc *Account) authOK(authB64 string) bool {
	k, err := base64.StdEncoding.DecodeString(authB64)
	if err != nil || len(k) != 32 {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(acc.AuthHash)
	if err != nil {
		return false
	}
	h := sha256.Sum256(k)
	return subtle.ConstantTimeCompare(h[:], want) == 1
}

func hashAuth(authB64 string) (string, bool) {
	k, err := base64.StdEncoding.DecodeString(authB64)
	if err != nil || len(k) != 32 {
		return "", false
	}
	h := sha256.Sum256(k)
	return base64.StdEncoding.EncodeToString(h[:]), true
}

// deriveKeys is the device-side derivation, used here only by -init.
func deriveKeys(password string, salt []byte, iter int) (auth, kek []byte, err error) {
	master, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(master)
	if auth, err = hkdf.Key(sha256.New, master, nil, "drop-auth", 32); err != nil {
		return nil, nil, err
	}
	kek, err = hkdf.Key(sha256.New, master, nil, "drop-enc", 32)
	return auth, kek, err
}

func sealEnvelope(key []byte, purpose string, plain []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 13, 13+len(plain)+16)
	out[0] = 1
	if _, err := io.ReadFull(rand.Reader, out[1:13]); err != nil {
		return nil, err
	}
	return g.Seal(out, out[1:13], plain, []byte(purpose)), nil
}

// initAccount implements `drop -init` and `drop -reset`. It prints the new
// random password on stdout (and nothing else there), so it can be piped
// straight into a clipboard without ever being shown.
func initAccount(cfg *Config, reset bool) error {
	accPath := filepath.Join(cfg.DataDir, "account.json")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(accPath); err == nil && !reset {
		return errors.New("account already exists; use -reset (deletes ALL messages and files) with the server stopped")
	}
	if reset {
		for _, p := range []string{"messages.json", "sessions.json", "account.json", "secret.key"} {
			if err := os.Remove(filepath.Join(cfg.DataDir, p)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		for _, d := range []string{"files", "tmp"} {
			if err := os.RemoveAll(filepath.Join(cfg.DataDir, d)); err != nil {
				return err
			}
		}
		fmt.Fprintln(os.Stderr, "reset: all messages, files, sessions and signing keys deleted")
	}

	pwBytes := make([]byte, 18)
	salt := make([]byte, 16)
	dataKey := make([]byte, 32)
	for _, b := range [][]byte{pwBytes, salt, dataKey} {
		if _, err := io.ReadFull(rand.Reader, b); err != nil {
			return err
		}
	}
	password := base64.RawURLEncoding.EncodeToString(pwBytes) // 24 chars
	auth, kek, err := deriveKeys(password, salt, defaultIter)
	if err != nil {
		return err
	}
	wrapped, err := sealEnvelope(kek, "wrap", dataKey)
	if err != nil {
		return err
	}
	h := sha256.Sum256(auth)
	acc := &Account{V: 2, Salt: base64.StdEncoding.EncodeToString(salt), Iter: defaultIter,
		AuthHash: base64.StdEncoding.EncodeToString(h[:]), Wrapped: base64.StdEncoding.EncodeToString(wrapped), Created: nowMs()}
	b, _ := json.Marshal(acc)
	if err := writeFileAtomic(accPath, b); err != nil {
		return err
	}
	fmt.Print(password)
	fmt.Fprintln(os.Stderr, "account created; the password was written to stdout")
	return nil
}
