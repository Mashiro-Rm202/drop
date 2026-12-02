package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Chunked uploads keep every request under Cloudflare's 100 MB body limit and
// let a dropped connection resume. Each chunk is written straight to its offset
// in a preallocated temp file.

const maxPendingUploads = 32

var (
	errTooManyUploads = errors.New("too many unfinished uploads")
	errNoDiskSpace    = errors.New("not enough disk space on the server")
	errUploadClosed   = errors.New("upload closed")
)

type Upload struct {
	ID     string
	SID    string // uploader's session
	Device string
	Size   int64
	Chunk  int64
	Chunks int

	rw        sync.RWMutex // RLock for concurrent chunk writes; Lock to drain before close/rename
	mu        sync.Mutex
	received  []bool
	count     int
	f         *os.File
	path      string
	touched   time.Time
	finishing bool
	closed    bool
}

func (u *Upload) chunkLen(i int) int64 {
	start := int64(i) * u.Chunk
	return min(u.Chunk, u.Size-start)
}

func (u *Upload) WriteChunk(i int, r io.Reader, want int64) (int64, error) {
	u.rw.RLock()
	defer u.rw.RUnlock()
	u.mu.Lock()
	if u.closed || u.finishing {
		u.mu.Unlock()
		return 0, errUploadClosed
	}
	u.mu.Unlock()

	n, err := io.Copy(io.NewOffsetWriter(u.f, int64(i)*u.Chunk), r)
	if err != nil {
		return n, err
	}
	if n != want {
		return n, nil
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.finishing {
		return n, errUploadClosed
	}
	if !u.received[i] {
		u.received[i] = true
		u.count++
	}
	u.touched = time.Now()
	return n, nil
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

func (us *Uploads) reservedLocked() int64 {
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

// Create reserves disk space atomically under us.mu and opens the sparse temp file.
func (us *Uploads) Create(sid, device string, size, chunk, minFree int64, freeSpace func() int64) (*Upload, error) {
	us.mu.Lock()
	defer us.mu.Unlock()
	if len(us.m) >= maxPendingUploads {
		return nil, errTooManyUploads
	}
	if free := freeSpace(); free >= 0 && free-us.reservedLocked()-size < minFree {
		return nil, errNoDiskSpace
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

func (us *Uploads) GetForSession(id, sid string) *Upload {
	us.mu.Lock()
	defer us.mu.Unlock()
	u := us.m[id]
	if u == nil || u.SID != sid {
		return nil
	}
	return u
}

// Take removes a complete upload owned by sid for finishing and waits for any
// in-flight chunk writes to drain before returning exclusive ownership of u.f.
func (us *Uploads) Take(id, sid string) (*Upload, int, bool) {
	us.mu.Lock()
	u := us.m[id]
	if u == nil || u.SID != sid {
		us.mu.Unlock()
		return nil, 0, false
	}
	u.mu.Lock()
	if u.finishing || u.closed {
		u.mu.Unlock()
		us.mu.Unlock()
		return nil, 0, false
	}
	if u.count != u.Chunks {
		missing := u.Chunks - u.count
		u.mu.Unlock()
		us.mu.Unlock()
		return nil, missing, true
	}
	u.finishing = true
	u.mu.Unlock()
	delete(us.m, id)
	us.mu.Unlock()

	// Wait for any in-flight WriteChunk calls to exit before caller syncs/closes u.f.
	u.rw.Lock()
	u.rw.Unlock()
	return u, 0, true
}

func (us *Uploads) abortOne(id, sid string) bool {
	us.mu.Lock()
	u := us.m[id]
	if u == nil || (sid != "" && u.SID != sid) {
		us.mu.Unlock()
		return false
	}
	u.mu.Lock()
	u.closed = true
	u.mu.Unlock()
	delete(us.m, id)
	us.mu.Unlock()

	// Close the file once no chunk is being written. Don't wait for a slow
	// client's in-flight chunk here: the janitor and sign-out call this.
	release := func() {
		u.f.Close()
		u.rw.Unlock()
		os.Remove(u.path)
	}
	if u.rw.TryLock() {
		release()
	} else {
		go func() { u.rw.Lock(); release() }()
	}
	return true
}

func (us *Uploads) Abort(id, sid string) bool { return us.abortOne(id, sid) }

func (us *Uploads) AbortSession(sids ...string) {
	if len(sids) == 0 {
		return
	}
	gone := make(map[string]bool, len(sids))
	for _, s := range sids {
		gone[s] = true
	}
	us.mu.Lock()
	var ids []string
	for id, u := range us.m {
		if gone[u.SID] {
			ids = append(ids, id)
		}
	}
	us.mu.Unlock()
	for _, id := range ids {
		us.abortOne(id, "")
	}
}

func (us *Uploads) AbortAll() {
	us.mu.Lock()
	ids := make([]string, 0, len(us.m))
	for id := range us.m {
		ids = append(ids, id)
	}
	us.mu.Unlock()
	for _, id := range ids {
		us.abortOne(id, "")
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
		us.abortOne(id, "")
	}
}
