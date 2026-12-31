package export

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync/atomic"
)

// queue is a directory holding one file per undelivered event. File names are
// "<20-digit time>-<uid>.json", so sorting by name gives oldest first and the
// idempotency key survives a restart.
type queue struct {
	dir   string
	count atomic.Int64 // files waiting, so put need not list the folder
	last  int64        // newest time used in a name; put has a single caller
}

var queueName = regexp.MustCompile(`^\d{20}-([0-9a-f]{32})\.json$`)

var errQueueFull = errors.New("export: queue is full")

const deadDir = "rejected"

func openQueue(dir string) (*queue, error) {
	if err := os.MkdirAll(filepath.Join(dir, deadDir), 0o700); err != nil {
		return nil, fmt.Errorf("export: create queue directory: %w", err)
	}
	q := &queue{dir: dir}
	names, err := q.pending()
	if err != nil {
		return nil, fmt.Errorf("export: read queue directory: %w", err)
	}
	q.count.Store(int64(len(names)))
	return q, nil
}

// put writes an event atomically: a temporary file, synced, then renamed.
func (q *queue) put(unixNano int64, uid string, payload []byte, limit int) error {
	if q.count.Load() >= int64(limit) {
		return errQueueFull
	}
	// Clocks are coarse on some systems; keep names strictly increasing so
	// events stay in order.
	if unixNano <= q.last {
		unixNano = q.last + 1
	}
	q.last = unixNano
	tmp, err := os.CreateTemp(q.dir, "tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	_, werr := tmp.Write(payload)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return err
	}
	// Count first: the sender may remove the file as soon as it appears.
	q.count.Add(1)
	if err := os.Rename(tmp.Name(), filepath.Join(q.dir, fmt.Sprintf("%020d-%s.json", unixNano, uid))); err != nil {
		q.count.Add(-1)
		return err
	}
	return nil
}

// pending returns the names of queued events, oldest first.
func (q *queue) pending() ([]string, error) {
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && queueName.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func (q *queue) read(name string) (uid string, payload []byte, err error) {
	m := queueName.FindStringSubmatch(name)
	if m == nil {
		return "", nil, errors.New("export: not a queue file")
	}
	payload, err = os.ReadFile(filepath.Join(q.dir, name))
	return m[1], payload, err
}

func (q *queue) remove(name string) error {
	if err := os.Remove(filepath.Join(q.dir, name)); err != nil {
		return err
	}
	q.count.Add(-1)
	return nil
}

// reject moves an event the platform will never accept out of the way, and
// keeps it for a person to look at.
func (q *queue) reject(name string) error {
	if err := os.Rename(filepath.Join(q.dir, name), filepath.Join(q.dir, deadDir, name)); err != nil {
		return err
	}
	q.count.Add(-1)
	return nil
}
