package wire

import (
	"os"
	"sync"
	"time"
)

// Limit adds a read deadline to a stream that has none (the body of an HTTP response). There is no way to interrupt
// one read of such a stream, so when the time comes the whole connection is closed.
type Limit struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired bool
}

func (d *Limit) Set(t time.Time, stop func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if t.IsZero() || d.expired {
		return
	}
	d.timer = time.AfterFunc(max(0, time.Until(t)), func() {
		d.mu.Lock()
		d.expired = true
		d.mu.Unlock()
		stop()
	})
}

// Wrap replaces the error of a read that the deadline has interrupted.
func (d *Limit) Wrap(err error) error {
	if err == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expired {
		return os.ErrDeadlineExceeded
	}
	return err
}
