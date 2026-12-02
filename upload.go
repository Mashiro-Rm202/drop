package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Chunked uploads keep every request under Cloudflare's 100 MB body limit and
// let a dropped connection resume. Each chunk is written straight to its offset
// in a preallocated temp file.

const maxPendingUploads = 32

type Upload struct {
	ID     string
	SID    string // uploader's session
	Device string
	Size   int64
	Chunk  int64
	Chunks int

	mu        sync.Mutex
	received  []bool
	count     int
	f         *os.File
	path      string
	touched   time.Time
	finishing bool
}

func (u *Upload) chunkLen(i int) int64 {
	start := int64(i) * u.Chunk
	return min(u.Chunk, u.Size-start)
}

func (u *Upload) mark(i int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.received[i] {
		u.received[i] = true
		u.count++
	}
	u.touched = time.Now()
}

func (u *Upload) Received() []int {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]int, 0, u.count)
	for i, ok := range u.received {
		if ok {
			out = append(out, i)
		}
	}
	return out
}

type Uploads struct {
	mu  sync.Mutex
	m   map[string]*Upload
	dir string
}

func NewUploads(dir string) *Uploads { return &Uploads{m: map[string]*Upload{}, dir: dir} }

var errTooManyUploads = errors.New("too many unfinished uploads")

func (us *Uploads) Create(sid, device string, size, chunk int64) (*Upload, error) {
	us.mu.Lock()
	defer us.mu.Unlock()
	if len(us.m) >= maxPendingUploads {
		return nil, errTooManyUploads
	}
	id := randHex(12)
	chunks := int((size + chunk - 1) / chunk)
	if chunks == 0 {
		chunks = 1
	}
	path := filepath.Join(us.dir, id)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	u := &Upload{ID: id, SID: sid, Device: device, Size: size, Chunk: chunk, Chunks: chunks,
		received: make([]bool, chunks), f: f, path: path, touched: time.Now()}
	us.m[id] = u
	return u, nil
}

// Reserved is the space unfinished uploads have yet to write.
func (us *Uploads) Reserved() int64 {
	us.mu.Lock()
	defer us.mu.Unlock()
	var n int64
	for _, u := range us.m {
		u.mu.Lock()
		for i, ok := range u.received {
			if !ok {
				n += u.chunkLen(i)
			}
		}
		u.mu.Unlock()
	}
	return n
}

func (us *Uploads) Get(id string) *Upload {
	us.mu.Lock()
	defer us.mu.Unlock()
	return us.m[id]
}

// Take removes a complete upload from the table for finishing. It returns
// the number of missing chunks when incomplete.
func (us *Uploads) Take(id string) (*Upload, int, bool) {
	us.mu.Lock()
	defer us.mu.Unlock()
	u := us.m[id]
	if u == nil {
		return nil, 0, false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.count != u.Chunks {
		return nil, u.Chunks - u.count, true
	}
	u.finishing = true
	delete(us.m, id)
	return u, 0, true
}

func (us *Uploads) Abort(id string) bool {
	us.mu.Lock()
	u := us.m[id]
	delete(us.m, id)
	us.mu.Unlock()
	if u == nil {
		return false
	}
	u.f.Close()
	os.Remove(u.path)
	return true
}

func (us *Uploads) AbortAll() {
	us.mu.Lock()
	ids := make([]string, 0, len(us.m))
	for id := range us.m {
		ids = append(ids, id)
	}
	us.mu.Unlock()
	for _, id := range ids {
		us.Abort(id)
	}
}

func (us *Uploads) Sweep(maxIdle time.Duration) {
	us.mu.Lock()
	var stale []string
	for id, u := range us.m {
		u.mu.Lock()
		if time.Since(u.touched) > maxIdle {
			stale = append(stale, id)
		}
		u.mu.Unlock()
	}
	us.mu.Unlock()
	for _, id := range stale {
		us.Abort(id)
	}
}
