package export

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"cloakline/internal/audit"
	"cloakline/internal/obs/log"
)

const intakeSize = 1024

// Exporter takes audit entries from the request path without blocking it,
// stores findings on disk and delivers them in the background.
//
// One Exporter must own a queue directory; two processes sharing one is not
// supported.
type Exporter struct {
	client *Client
	queue  *queue
	logger *log.Logger
	limit  int

	mu     sync.RWMutex // guards closed and sends on intake
	closed bool
	intake chan audit.Entry

	wake      chan struct{}
	cancel    context.CancelFunc
	spoolDone chan struct{}
	sendDone  chan struct{}

	dropped atomic.Uint64
}

// New opens the queue and starts delivery, including of events left over from
// an earlier run.
func New(cfg Config, logger *log.Logger) (*Exporter, error) {
	client, err := NewClient(cfg)
	if err != nil {
		return nil, err
	}
	q, err := openQueue(client.cfg.QueueDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	x := &Exporter{
		client: client, queue: q, logger: logger, limit: client.cfg.MaxQueued,
		intake:    make(chan audit.Entry, intakeSize),
		wake:      make(chan struct{}, 1),
		cancel:    cancel,
		spoolDone: make(chan struct{}),
		sendDone:  make(chan struct{}),
	}
	go x.spool()
	go x.deliver(ctx)
	return x, nil
}

// Record accepts one audit entry. It never blocks: if the intake buffer is
// full the entry is dropped and counted. It has the same signature as
// audit.Recorder.Record.
func (x *Exporter) Record(e audit.Entry) {
	if !Reportable(e) {
		return
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	e.DLPFindings = append([]string(nil), e.DLPFindings...)
	e.InjectionRules = append([]string(nil), e.InjectionRules...)
	e.Error = "" // never exported, so never held

	x.mu.RLock()
	defer x.mu.RUnlock()
	if x.closed {
		x.drop("closed")
		return
	}
	select {
	case x.intake <- e:
	default:
		x.drop("intake buffer full")
	}
}

// Dropped is the number of findings lost before reaching the disk queue.
func (x *Exporter) Dropped() uint64 { return x.dropped.Load() }

func (x *Exporter) drop(reason string) {
	n := x.dropped.Add(1)
	x.logger.Warn("export.dropped", log.Fields{"reason": reason, "total_dropped": n})
}

// spool writes intake entries to disk, so a slow or unreachable platform does
// not fill memory.
func (x *Exporter) spool() {
	defer close(x.spoolDone)
	for e := range x.intake {
		uid, err := newUID()
		if err != nil {
			x.drop("no random id")
			continue
		}
		payload, err := json.Marshal(ToEvent(e, uid))
		if err != nil {
			x.drop("encode failed")
			continue
		}
		if err := x.queue.put(e.Timestamp.UnixNano(), uid, payload, x.limit); err != nil {
			if errors.Is(err, errQueueFull) {
				x.drop("disk queue full")
			} else {
				x.logger.Error("export.queue_write_failed", log.Fields{"error": err.Error()})
				x.drop("disk write failed")
			}
			continue
		}
		select {
		case x.wake <- struct{}{}:
		default:
		}
	}
}

// deliver sends queued events oldest first. An event is deleted only after
// the platform acknowledges it.
func (x *Exporter) deliver(ctx context.Context) {
	defer close(x.sendDone)
	attempt := 0
	for ctx.Err() == nil {
		err := x.deliverAll(ctx, &attempt)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			select {
			case <-x.wake:
			case <-ctx.Done():
			}
			continue
		}
		d := x.client.delay(attempt, err)
		attempt++
		x.logger.Warn("export.retry_later", log.Fields{"error": err.Error(), "wait_ms": d.Milliseconds(), "attempt": attempt})
		_ = sleep(ctx, d)
	}
}

func (x *Exporter) deliverAll(ctx context.Context, attempt *int) error {
	names, err := x.queue.pending()
	if err != nil {
		return err
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return nil
		}
		uid, payload, err := x.queue.read(name)
		if err != nil {
			return err
		}
		err = x.client.Send(ctx, uid, payload)
		switch {
		case err == nil:
			if err := x.queue.remove(name); err != nil {
				return err
			}
		case permanent(err):
			x.logger.Error("export.rejected", log.Fields{"error": err.Error(), "finding_uid": uid})
			if err := x.queue.reject(name); err != nil {
				return err
			}
		default:
			return err
		}
		*attempt = 0
	}
	return nil
}

// Close stops accepting entries, writes the buffered ones to disk and stops
// delivery. Undelivered events stay on disk for the next start.
func (x *Exporter) Close() {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return
	}
	x.closed = true
	close(x.intake)
	x.mu.Unlock()
	<-x.spoolDone
	x.cancel()
	<-x.sendDone
}

func newUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
