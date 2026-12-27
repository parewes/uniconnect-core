package wire

import (
	"os"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// Deadline is a time limit that a select can wait for. The zero value has no limit.
type Deadline struct {
	mu    sync.Mutex
	timer *time.Timer
	done  chan struct{}
}

func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done == nil {
		d.done = make(chan struct{})
	}
	if d.timer != nil && !d.timer.Stop() {
		<-d.done // the timer is just closing it
	}
	d.timer = nil
	closed := false
	select {
	case <-d.done:
		closed = true
	default:
	}
	if t.IsZero() {
		if closed {
			d.done = make(chan struct{})
		}
		return
	}
	if left := time.Until(t); left > 0 {
		if closed {
			d.done = make(chan struct{})
		}
		done := d.done
		d.timer = time.AfterFunc(left, func() { close(done) })
		return
	}
	if !closed {
		close(d.done)
	}
}

func (d *Deadline) Wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done == nil {
		d.done = make(chan struct{})
	}
	return d.done
}

type packet struct {
	buf  *[]byte
	from uni.Target
}

var buffers = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// Queue holds the packets that have come for one socket until they are read. Like a socket, it drops what does not fit.
type Queue struct {
	limit Deadline
	ch    chan packet
	done  chan struct{}
	once  sync.Once
	err   error
}

func NewQueue(size int) *Queue {
	return &Queue{ch: make(chan packet, size), done: make(chan struct{})}
}

// Push copies the packet.
func (q *Queue) Push(p []byte, from uni.Target) {
	b := buffers.Get().(*[]byte)
	*b = append((*b)[:0], p...)
	select {
	case <-q.done:
	case q.ch <- packet{b, from}:
		return
	default:
	}
	buffers.Put(b)
}

func (q *Queue) ReadFrom(p []byte) (int, uni.Target, error) {
	select {
	case <-q.done: // closed: what is left in the queue is not needed
		return 0, uni.Target{}, q.err
	default:
	}
	select {
	case x := <-q.ch:
		n := copy(p, *x.buf)
		buffers.Put(x.buf)
		return n, x.from, nil
	case <-q.done:
		return 0, uni.Target{}, q.err
	case <-q.limit.Wait():
		return 0, uni.Target{}, os.ErrDeadlineExceeded
	}
}

func (q *Queue) SetReadDeadline(t time.Time) error {
	q.limit.Set(t)
	return nil
}

// Stop makes all reads return err. It reports whether this was the first call.
func (q *Queue) Stop(err error) (first bool) {
	q.once.Do(func() {
		q.err = err
		close(q.done)
		first = true
	})
	return
}

func (q *Queue) Done() <-chan struct{} { return q.done }
