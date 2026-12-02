package main

// Same format as web/shared.js:
//   master   = PBKDF2-HMAC-SHA256(password, salt, iter) -> 32 bytes
//   auth     = HKDF-SHA256(master, "drop-auth")  sent to the server to log in
//   kek      = HKDF-SHA256(master, "drop-enc")   unwraps the random data key
//   data key = AES-256-GCM key for all content
//   envelope = 0x01 | 12-byte nonce | ciphertext+tag, AAD = purpose
//   chunk i  = AES-GCM(base nonce with last 4 bytes XOR i, AAD "chunk:<i>:<n>")

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	minIter = 100_000
	maxIter = 10_000_000
)

func deriveKeys(password, saltB64 string, iter int) (auth, kek []byte, err error) {
	if iter < minIter || iter > maxIter {
		return nil, nil, fmt.Errorf("服务器返回的加密参数异常 (iter=%d)", iter)
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) != 16 {
		return nil, nil, errors.New("服务器返回的 salt 异常")
	}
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

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func seal(key []byte, purpose string, plain []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 13, 13+len(plain)+16)
	out[0] = 1
	if _, err := rand.Read(out[1:13]); err != nil {
		return nil, err
	}
	return g.Seal(out, out[1:13], plain, []byte(purpose)), nil
}

func open(key []byte, purpose string, env []byte) ([]byte, error) {
	if len(env) < 29 || env[0] != 1 {
		return nil, errors.New("bad envelope")
	}
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, env[1:13], env[13:], []byte(purpose))
}

func sealText(key []byte, purpose, s string) (string, error) {
	b, err := seal(key, purpose, []byte(s))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func openText(key []byte, purpose, b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	p, err := open(key, purpose, b)
	if err != nil {
		return "", errors.New("无法解密（不是这个账号加密的？）")
	}
	return string(p), nil
}

func chunkNonce(base []byte, i int) []byte {
	iv := append([]byte(nil), base...)
	binary.BigEndian.PutUint32(iv[8:], binary.BigEndian.Uint32(iv[8:])^uint32(i))
	return iv
}

func chunkAAD(i, n int) []byte { return fmt.Appendf(nil, "chunk:%d:%d", i, n) }

func encChunk(g cipher.AEAD, base []byte, i, n int, plain []byte) []byte {
	return g.Seal(nil, chunkNonce(base, i), plain, chunkAAD(i, n))
}

func decChunk(g cipher.AEAD, base []byte, i, n int, ct, dst []byte) ([]byte, error) {
	return g.Open(dst[:0], chunkNonce(base, i), ct, chunkAAD(i, n))
}
