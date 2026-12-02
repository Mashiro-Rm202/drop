package main

import (
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"
)

var sidRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Session is one signed-in device: a browser (cookie) or a CLI (token).
// Deleting it signs that device out immediately.
type Session struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // "web" | "cli"
	Name     string `json:"name"`
	UA       string `json:"ua,omitempty"`
	IP       string `json:"ip,omitempty"`
	Created  int64  `json:"created"`
	LastSeen int64  `json:"lastSeen"`
	Renewed  int64  `json:"renewed"` // when the cookie was last issued
}

type Sessions struct {
	mu    sync.Mutex
	path  string
	m     map[string]*Session
	dirty bool // LastSeen/IP changes are flushed periodically, not per request
}

func OpenSessions(path string) (*Sessions, error) {
	s := &Sessions{path: path, m: map[string]*Session{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Session
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, x := range list {
		s.m[x.ID] = x
	}
	return s, nil
}

func (s *Sessions) saveLocked() error {
	list := make([]*Session, 0, len(s.m))
	for _, x := range s.m {
		list = append(list, x)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.path, b); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

func (s *Sessions) Create(kind, name, ua, ip string) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	x := &Session{ID: randHex(16), Kind: kind, Name: name, UA: ua, IP: ip, Created: now, LastSeen: now, Renewed: now}
	s.m[x.ID] = x
	if err := s.saveLocked(); err != nil {
		delete(s.m, x.ID)
		return Session{}, err
	}
	return *x, nil
}

func (s *Sessions) Get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[id]
	if !ok {
		return Session{}, false
	}
	return *x, true
}

func (s *Sessions) Touch(id, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := s.m[id]; ok {
		now := nowMs()
		if now-x.LastSeen > 60_000 || x.IP != ip {
			x.LastSeen, x.IP = now, ip
			s.dirty = true
		}
	}
}

func (s *Sessions) MarkRenewed(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := s.m[id]; ok {
		x.Renewed = nowMs()
		s.dirty = true
	}
}

func (s *Sessions) Rename(id, name string) (Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[id]
	if !ok {
		return Session{}, false, nil
	}
	old := x.Name
	x.Name = name
	if err := s.saveLocked(); err != nil {
		x.Name = old
		return Session{}, false, err
	}
	return *x, true, nil
}

func (s *Sessions) Delete(ids ...string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []string
	for _, id := range ids {
		if _, ok := s.m[id]; ok {
			delete(s.m, id)
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, s.saveLocked()
}

func (s *Sessions) List() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.m))
	for _, x := range s.m {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	return out
}

// Idle returns sessions unused for longer than d.
func (s *Sessions) Idle(d time.Duration) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := nowMs() - d.Milliseconds()
	var ids []string
	for id, x := range s.m {
		if x.LastSeen < cut {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Sessions) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.saveLocked()
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
