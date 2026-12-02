package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
)

// FileInfo describes a stored blob. Everything about the file except its
// encrypted size lives inside Meta, which only clients can decrypt.
type FileInfo struct {
	Key   string `json:"key"`
	Size  int64  `json:"size"`  // ciphertext bytes
	Meta  string `json:"meta"`  // encrypted JSON: name, mime, size, chunking
	Thumb bool   `json:"thumb,omitempty"`
}

type Message struct {
	ID      int64     `json:"id"`
	Kind    string    `json:"kind"`           // "text" | "file"
	Text    string    `json:"text,omitempty"` // encrypted envelope (base64)
	File    *FileInfo `json:"file,omitempty"`
	Device  string    `json:"device,omitempty"`
	From    string    `json:"from,omitempty"` // session ID of the sender
	Created int64     `json:"created"`        // unix ms
	Pinned  bool      `json:"pinned,omitempty"`
	// Expires is computed for responses from the current retention settings.
	Expires int64 `json:"expires,omitempty"`
}

// Store keeps every message in memory and persists the whole list as one JSON
// file, rewritten atomically on each change.
type Store struct {
	mu     sync.Mutex
	path   string
	nextID int64
	msgs   []*Message // ascending by ID
}

type storeFile struct {
	NextID   int64      `json:"next_id"`
	Messages []*Message `json:"messages"`
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, nextID: 1}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var sf storeFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	s.msgs = sf.Messages
	sort.Slice(s.msgs, func(i, j int) bool { return s.msgs[i].ID < s.msgs[j].ID })
	s.nextID = max(sf.NextID, 1)
	if n := len(s.msgs); n > 0 && s.msgs[n-1].ID >= s.nextID {
		s.nextID = s.msgs[n-1].ID + 1
	}
	for _, m := range s.msgs {
		m.Expires = 0
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	b, err := json.Marshal(storeFile{NextID: s.nextID, Messages: s.msgs})
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, b)
}

func (s *Store) Add(m Message) (Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.ID = s.nextID
	m.Expires = 0
	s.nextID++
	s.msgs = append(s.msgs, &m)
	if err := s.saveLocked(); err != nil {
		s.msgs = s.msgs[:len(s.msgs)-1]
		s.nextID--
		return Message{}, err
	}
	return m, nil
}

func copyOut(ms []*Message) []Message {
	out := make([]Message, len(ms))
	for i, m := range ms {
		out[i] = *m
	}
	return out
}

// List returns messages in ascending order. With after > 0 it returns the
// oldest `limit` messages newer than `after` (for catching up); otherwise the
// newest `limit` messages older than `before` (0 = no bound). `more` reports
// whether further messages exist in that direction.
func (s *Store) List(before, after int64, limit int) ([]Message, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.msgs)
	if after > 0 {
		i := sort.Search(n, func(i int) bool { return s.msgs[i].ID > after })
		end := min(n, i+limit)
		return copyOut(s.msgs[i:end]), end < n
	}
	end := n
	if before > 0 {
		end = sort.Search(n, func(i int) bool { return s.msgs[i].ID >= before })
	}
	start := max(0, end-limit)
	return copyOut(s.msgs[start:end]), start > 0
}

func (s *Store) Snapshot() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return copyOut(s.msgs)
}

func (s *Store) indexLocked(id int64) int {
	i := sort.Search(len(s.msgs), func(i int) bool { return s.msgs[i].ID >= id })
	if i < len(s.msgs) && s.msgs[i].ID == id {
		return i
	}
	return -1
}

func (s *Store) Get(id int64) (Message, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.indexLocked(id); i >= 0 {
		return *s.msgs[i], true
	}
	return Message{}, false
}

func (s *Store) FindKey(key string) (Message, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.msgs) - 1; i >= 0; i-- {
		if f := s.msgs[i].File; f != nil && f.Key == key {
			return *s.msgs[i], true
		}
	}
	return Message{}, false
}

func (s *Store) LatestText() (Message, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.msgs) - 1; i >= 0; i-- {
		if s.msgs[i].Kind == "text" {
			return *s.msgs[i], true
		}
	}
	return Message{}, false
}

func (s *Store) Delete(id int64) (Message, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexLocked(id)
	if i < 0 {
		return Message{}, false, nil
	}
	m := s.msgs[i]
	s.msgs = append(s.msgs[:i], s.msgs[i+1:]...)
	if err := s.saveLocked(); err != nil {
		s.msgs = append(s.msgs[:i], append([]*Message{m}, s.msgs[i:]...)...)
		return Message{}, false, err
	}
	return *m, true, nil
}

// Wipe removes every message (used when the encryption passphrase is reset).
func (s *Store) Wipe() ([]Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.msgs
	s.msgs = nil
	if err := s.saveLocked(); err != nil {
		s.msgs = old
		return nil, err
	}
	return copyOut(old), nil
}

func (s *Store) SetPinned(id int64, pinned bool) (Message, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexLocked(id)
	if i < 0 {
		return Message{}, false, nil
	}
	old := s.msgs[i].Pinned
	s.msgs[i].Pinned = pinned
	if err := s.saveLocked(); err != nil {
		s.msgs[i].Pinned = old
		return Message{}, false, err
	}
	return *s.msgs[i], true, nil
}

func (s *Store) Keys() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make(map[string]bool)
	for _, m := range s.msgs {
		if m.File != nil {
			keys[m.File.Key] = true
		}
	}
	return keys
}
