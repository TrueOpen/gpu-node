package builderclient

import (
	"context"
	"io"
	"sync"
)

// inlineTailBytes is how much of a file an inline upload holds back until
// InlineMediaDelivery.Release returns: what fits one packet, so that letting it
// go costs one way and no more.
const inlineTailBytes = 1024

// uploadTail holds back the end of one upload. A body sent again waits again,
// and Release answers at once by then.
type uploadTail struct {
	ctx      context.Context
	release  func(context.Context) error
	progress *UploadProgress

	mu  sync.Mutex
	err error
}

func (t *uploadTail) body(r io.ReadCloser, size int) io.ReadCloser {
	return &tailReader{ReadCloser: r, tail: t, before: max(0, size-inlineTailBytes)}
}

func (t *uploadTail) wait() error {
	t.progress.hold(true)
	defer t.progress.hold(false)
	err := t.release(t.ctx)
	if err != nil {
		t.mu.Lock()
		t.err = err
		t.mu.Unlock()
	}
	return err
}

// refused is the error Release ended an attempt with.
func (t *uploadTail) refused() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

type tailReader struct {
	io.ReadCloser
	tail     *uploadTail
	before   int // bytes that go without waiting
	released bool
}

func (r *tailReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if r.before > 0 {
		n, err := r.ReadCloser.Read(b[:min(len(b), r.before)])
		r.before -= n
		return n, err
	}
	if !r.released {
		if err := r.tail.wait(); err != nil {
			return 0, err
		}
		r.released = true
	}
	return r.ReadCloser.Read(b)
}
