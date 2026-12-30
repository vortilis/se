// conn_deadline.go is the resettable deadline of streamConn. It is adapted from
// pipeDeadline in net/pipe.go of the Go standard library, Copyright 2010 The Go
// Authors, under the BSD license in NOTICE.
package remotecluster

import (
	"sync"
	"time"
)

// connDeadline is a resettable deadline: wait returns a channel closed once
// the deadline passes, replaced when the deadline is moved again.
type connDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func newConnDeadline() connDeadline { return connDeadline{cancel: make(chan struct{})} }

func (d *connDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired; wait for its close
	}
	d.timer = nil
	expired := isClosed(d.cancel)
	if t.IsZero() {
		if expired {
			d.cancel = make(chan struct{})
		}
		return
	}
	if remaining := time.Until(t); remaining > 0 {
		if expired {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = time.AfterFunc(remaining, func() { close(cancel) })
		return
	}
	if !expired {
		close(d.cancel)
	}
}

func (d *connDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
