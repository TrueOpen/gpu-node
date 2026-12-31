package builderclient

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
)

// A download can stop because the path was lost, because the Builder refused
// it, or because the caller gave up. Only the first may be tried again.
func TestFetchTaskDataRetriesOnlyALostTransfer(t *testing.T) {
	keyPair := newTaskDataTestKeyPair(t)
	key := taskDataTestObjectKey()
	bounds := &TaskDataRange{Offset: 2, Length: 4}
	digest, err := TaskDataFetchBodyDigest(key, bounds)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		refuse    bool
		onChunk   func(path *probePath, cancel context.CancelFunc)
		retryable bool
	}{
		{name: "path lost", onChunk: func(path *probePath, _ context.CancelFunc) { path.loseAll() }, retryable: true},
		{name: "refused by the Builder", refuse: true, onChunk: func(*probePath, context.CancelFunc) {}},
		{name: "given up by the caller", onChunk: func(_ *probePath, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.Handle(nexusv1connect.NewIngressAPIHandler(&taskDataTestHandler{fetch: func(ctx context.Context, r *connect.Request[nexusv1.FetchTaskDataRequest], stream *connect.ServerStream[nexusv1.FetchTaskDataResponse]) error {
				if r.Msg.RequestAuth.BodyDigest != ToIngressHash32(hex.EncodeToString(digest[:])) {
					t.Error("fetch signed range lost")
				}
				for _, frame := range []*nexusv1.FetchTaskDataResponse{taskDataTestHeader(key, 8, 2, 4), taskDataTestChunk(2, "ab", false)} {
					if err := stream.Send(frame); err != nil {
						return err
					}
				}
				if tc.refuse {
					return connect.NewError(connect.CodeInvalidArgument, errors.New("refused"))
				}
				<-ctx.Done()
				return ctx.Err()
			}}))
			server := httptest.NewUnstartedServer(mux)
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)
			t.Cleanup(server.CloseClientConnections)
			path := newProbePath(t, server.Listener.Addr().String(), 0)
			client := newProbeClient(t, 200*time.Millisecond, 200*time.Millisecond)
			ctx, cancel := context.WithTimeout(WithTLSPubkeyHash(context.Background(), TLSPubkeyHash(server.Certificate())), 30*time.Second)
			defer cancel()

			var got []byte
			start := time.Now()
			err := newTestTaskDataClient(client, "").FetchTaskData(ctx, "https://"+path.Addr().String(),
				FetchTaskDataRequest{Key: key, Range: bounds, Auth: taskDataTestRequestAuth(t, keyPair, "FetchTaskData", key, digest)},
				func(chunk TaskDataChunk) error {
					got = append(got, chunk.Data...)
					tc.onChunk(path, cancel)
					return nil
				})
			if err == nil {
				t.Fatal("a download that stopped halfway succeeded")
			}
			if string(got) != "ab" {
				t.Errorf("got %q, want the bytes sent before the end", got)
			}
			if IsRetryable(err) != tc.retryable {
				t.Errorf("retryable = %v, want %v: %v", IsRetryable(err), tc.retryable, err)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("the end was seen after %v", took)
			}
		})
	}
}
