// Package audit records one tamper-evident entry per verdict.
//
// Entries are written as JSON lines, each carrying the SHA-256 of the previous
// entry. Append-only is enforced by the format rather than by file
// permissions: removing or editing a past entry breaks the chain, and Verify
// reports where.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// GenesisHash starts the chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one recorded verdict.
type Entry struct {
	Time    time.Time `json:"time"`
	PushID  string    `json:"push_id"`
	Repo    string    `json:"repo"`
	Ref     string    `json:"ref"`
	OldRev  string    `json:"old_rev"`
	NewRev  string    `json:"new_rev"`
	Actor   string    `json:"actor"`
	Verdict string    `json:"verdict"`

	FindingCount  int      `json:"finding_count"`
	ScannerErrors int      `json:"scanner_errors"`
	Reasons       []string `json:"reasons,omitempty"`
	// Attempt numbers a forward attempt, starting at 1. Zero (omitted) for
	// verdict entries.
	Attempt int `json:"attempt,omitempty"`

	// PrevHash chains this entry to the one before it. Hash is the digest of
	// this entry with Hash itself blanked.
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// Log appends entries to a file. Several Logs, in this or other processes,
// may append to the same file: Append takes an exclusive flock and chains from
// the tail on disk, not from a cached hash.
type Log struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens or creates an audit log. It reads the tail entry so a corrupt
// log is reported up front.
func Open(filename string) (*Log, error) {
	f, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if _, err := tailHash(f); err != nil {
		f.Close()
		return nil, err
	}
	return &Log{f: f}, nil
}

// Append writes one entry, filling in PrevHash and Hash, and fsyncs so a
// verdict is durable before the push is forwarded or rejected. It holds an
// exclusive advisory lock (released on return) so concurrent writers never
// chain from a stale tail.
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_EX); err != nil {
		return e, fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)

	prev, err := tailHash(l.f)
	if err != nil {
		return e, err
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.PrevHash = prev
	e.Hash = ""
	e.Hash = hashEntry(e)

	line, err := json.Marshal(e)
	if err != nil {
		return e, fmt.Errorf("marshal audit entry: %w", err)
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return e, fmt.Errorf("write audit entry: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return e, fmt.Errorf("sync audit log: %w", err)
	}
	return e, nil
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Verify walks the chain and returns the number of valid entries, or an error
// naming the first entry that does not match.
func Verify(filename string) (int, error) {
	f, err := os.Open(filename)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	prev := GenesisHash
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n, fmt.Errorf("entry %d: %w", n+1, err)
		}
		if e.PrevHash != prev {
			return n, fmt.Errorf("entry %d (%s): chain broken, prev_hash=%s want %s", n+1, e.PushID, e.PrevHash, prev)
		}
		want := e.Hash
		e.Hash = ""
		if got := hashEntry(e); got != want {
			return n, fmt.Errorf("entry %d (%s): content hash mismatch", n+1, e.PushID)
		}
		prev = want
		n++
	}
	if err := sc.Err(); err != nil {
		return n, fmt.Errorf("read audit log: %w", err)
	}
	return n, nil
}

func hashEntry(e Entry) string {
	b, err := json.Marshal(e)
	if err != nil {
		// Entry contains only marshalable types; a failure here is a bug.
		panic(fmt.Sprintf("audit: marshal entry for hashing: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// tailHash returns the hash of the last entry in f, or GenesisHash for an
// empty log. It reads backwards from the end, so cost does not grow with the
// log. A last line that is not a valid entry is an error.
func tailHash(f *os.File) (string, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return "", fmt.Errorf("read audit log: %w", err)
	}
	const chunk = 4096
	var buf []byte // the file's tail, from off to the end
	off := size
	for {
		trimmed := bytes.TrimRight(buf, "\r\n")
		if i := bytes.LastIndexByte(trimmed, '\n'); i >= 0 {
			buf = trimmed[i+1:]
			break
		}
		if off == 0 {
			buf = trimmed
			break
		}
		n := int64(chunk)
		if n > off {
			n = off
		}
		off -= n
		part := make([]byte, n)
		if _, err := f.ReadAt(part, off); err != nil {
			return "", fmt.Errorf("read audit log: %w", err)
		}
		buf = append(part, buf...)
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return GenesisHash, nil
	}
	var e Entry
	if err := json.Unmarshal(buf, &e); err != nil {
		return "", fmt.Errorf("corrupt audit log: %w", err)
	}
	return e.Hash, nil
}
