package builderclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// The Builder has all but the end of the file while Release waits, and the rest
// right after. Over HTTP/1.1 and HTTP/2.
func TestInlineUploadHoldsBackTheEnd(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		data := bytes.Repeat([]byte{7}, 300<<10)
		var got atomic.Int64
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b := make([]byte, 4096)
			for {
				n, err := r.Body.Read(b)
				got.Add(int64(n))
				if err == io.EOF {
					return
				}
				if err != nil {
					w.WriteHeader(http.StatusRequestTimeout)
					return
				}
			}
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		t.Cleanup(srv.Close)
		release := make(chan struct{})
		var tail *uploadTail
		p := NewUploadProgress()
		tail = &uploadTail{ctx: t.Context(), progress: p, release: func(context.Context) error { <-release; return nil }}
		req, err := http.NewRequest(http.MethodPost, srv.URL, tail.body(io.NopCloser(bytes.NewReader(data)), len(data)))
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = int64(len(data))
		done := make(chan error, 1)
		go func() {
			resp, err := srv.Client().Do(req)
			if err == nil {
				err = resp.Body.Close()
			}
			done <- err
		}()
		// HTTP/1.1 keeps up to one 4 KiB buffer back as well.
		least := int64(len(data) - inlineTailBytes - 4096)
		for end := time.Now().Add(5 * time.Second); got.Load() < least; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("h2=%v: the Builder has %d bytes, want %d", h2, got.Load(), least)
			}
		}
		time.Sleep(50 * time.Millisecond)
		if n := got.Load(); n > int64(len(data)-inlineTailBytes) {
			t.Fatalf("h2=%v: %d bytes went out before the release", h2, n)
		}
		if p.Idle() != 0 {
			t.Fatalf("h2=%v: an upload held here counts as stalled", h2)
		}
		close(release)
		if err := <-done; err != nil || got.Load() != int64(len(data)) {
			t.Fatalf("h2=%v: %d bytes, %v", h2, got.Load(), err)
		}
	}
}

// When Release fails, the Builder never has the whole file, and the upload is not
// to be tried again.
func TestInlineUploadEndsWhenTheEndIsNotReleased(t *testing.T) {
	for _, size := range []int{10, 300 << 10} {
		var whole atomic.Bool
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if b, err := io.ReadAll(r.Body); err == nil && len(b) == size {
				whole.Store(true)
			}
		}))
		t.Cleanup(srv.Close)
		delivery := timingDelivery()
		delivery.Data = bytes.Repeat([]byte{7}, size)
		delivery.Proof.OutputSizeBytes = uint64(size)
		refusal := errors.New("not saved")
		delivery.Release = func(context.Context) error { return refusal }
		ctx := WithTLSPubkeyHash(t.Context(), TLSPubkeyHash(srv.Certificate()))
		err := NewConnectTaskDataClientWithDefaults("secret", TaskDataTransport{}).DeliverInlineMedia(ctx, srv.URL, delivery)
		if !errors.Is(err, refusal) || IsRetryable(err) {
			t.Fatalf("%d bytes: got %v", size, err)
		}
		if whole.Load() {
			t.Fatalf("%d bytes: the Builder has the whole file", size)
		}
	}
}
