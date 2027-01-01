package builderclient

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/nodewire"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// An output stream whose path is lost after some frames is retryable, and the
// reopened stream sends every remaining frame once. A refusal by the Builder
// and a stream the caller gave up are not retryable.
func TestOutputStreamRetriesOnlyALostTransfer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		refuse    bool
		onFrame   func(path *probePath, cancel context.CancelFunc)
		retryable bool
	}{
		{name: "path lost", onFrame: func(path *probePath, _ context.CancelFunc) { path.loseAll() }, retryable: true},
		{name: "refused by the Builder", refuse: true, onFrame: func(*probePath, context.CancelFunc) {}},
		{name: "given up by the caller", onFrame: func(_ *probePath, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := outputStreamFixture(t, "first long chunk", "last")
			frames := request.ReplayChunks
			finish := outputFinFixture(t, request, nodewire.FinishReasonV1EosToken)

			var mu sync.Mutex
			var stored []uint64 // the seq of every frame the Builder took, in order
			var fins int
			got := make(chan struct{}, len(frames))
			server := outputTestServer(t, false, &taskDataTestHandler{output: func(_ context.Context, s *connect.BidiStream[nexusv1.UploadTaskOutputStreamRequest, nexusv1.UploadTaskOutputStreamResponse]) error {
				if _, err := s.Receive(); err != nil {
					return err
				}
				progress := &nexusv1.OutputStreamProgressV1{}
				mu.Lock()
				if n := len(stored); n > 0 {
					progress.LastSeq, progress.MmrRoot = &stored[n-1], frames[n-1].MMRRoot[:]
				}
				mu.Unlock()
				if err := s.Send(&nexusv1.UploadTaskOutputStreamResponse{Reply: &nexusv1.UploadTaskOutputStreamResponse_Progress{Progress: progress}}); err != nil {
					return err
				}
				for {
					frame, err := s.Receive()
					if err != nil {
						return err
					}
					if chunk := frame.GetChunk(); chunk != nil {
						mu.Lock()
						stored = append(stored, chunk.Seq)
						mu.Unlock()
						got <- struct{}{}
						if tc.refuse {
							return connect.NewError(connect.CodeInvalidArgument, errors.New("refused"))
						}
						continue
					}
					mu.Lock()
					fins++
					mu.Unlock()
					root := frames[len(frames)-1].MMRRoot
					return s.Send(&nexusv1.UploadTaskOutputStreamResponse{Reply: &nexusv1.UploadTaskOutputStreamResponse_Result{Result: &nexusv1.OutputStreamResultV1{Accepted: true, LastSeq: 1, OutputMmrRoot: root[:], LeafCount: 2}}})
				}
			}})
			t.Cleanup(server.CloseClientConnections)
			path := newProbePath(t, server.Listener.Addr().String(), 0)
			client := newTestTaskDataClient(newProbeClient(t, 200*time.Millisecond, 200*time.Millisecond), "")
			endpoint := "https://" + path.Addr().String()
			pinned, stop := context.WithTimeout(WithTLSPubkeyHash(context.Background(), TLSPubkeyHash(server.Certificate())), 30*time.Second)
			defer stop()

			ctx, cancel := context.WithCancel(pinned)
			defer cancel()
			live := request
			live.ReplayChunks = nil
			stream, err := client.OpenTaskOutputStream(ctx, endpoint, live)
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.SendChunk(frames[0]); err != nil {
				t.Fatal(err)
			}
			<-got
			tc.onFrame(path, cancel)

			start := time.Now()
			err = stream.SendChunk(frames[1]) // may still be taken by the dead connection
			if err == nil {
				_, err = stream.Finish(finish)
			}
			_ = stream.Close()
			if err == nil {
				t.Fatal("a stream that stopped halfway succeeded")
			}
			if IsRetryable(err) != tc.retryable {
				t.Errorf("retryable = %v, want %v: %v", IsRetryable(err), tc.retryable, err)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("the end was seen after %v", took)
			}
			if !tc.retryable {
				return
			}

			if _, err := client.UploadTaskOutputStream(pinned, endpoint, request, finish); err != nil {
				t.Fatalf("the reopened stream failed: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(stored, []uint64{0, 1}) || fins != 1 {
				t.Errorf("the Builder took frames %v and %d Fins, want every frame once and one Fin", stored, fins)
			}
		})
	}
}
