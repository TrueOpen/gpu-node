package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// BenchmarkHoldInput reports how long an accept waits for its input to be
// stored: the evidence files and, as before every accept, one WAL sync.
func BenchmarkHoldInput(b *testing.B) {
	for _, size := range []int{4 << 10, 256 << 10, 8 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			ctx := context.Background()
			st, err := store.Open(ctx, b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			ev, err := evidence.NewStore(b.TempDir(), st)
			if err != nil {
				b.Fatal(err)
			}
			d := &Dispatcher{cfg: DispatcherConfig{Inputs: ev, Store: st, Logger: slog.New(slog.DiscardHandler)}}
			var took []time.Duration
			for i := range b.N {
				input := make([]byte, size)
				binary.LittleEndian.PutUint64(input, uint64(i))
				rec := layout.DispatchRecord{TaskHash: sha256.Sum256(input[:8]), TaskID: sha256.Sum256(input[:9])}
				start := time.Now()
				if !d.holdInput(ctx, rec, input) {
					b.Fatal("not stored")
				}
				if err := st.SyncWAL(ctx); err != nil {
					b.Fatal(err)
				}
				took = append(took, time.Since(start))
			}
			slices.Sort(took)
			b.ReportMetric(float64(took[len(took)/2].Microseconds()), "p50-us")
			b.ReportMetric(float64(took[len(took)*99/100].Microseconds()), "p99-us")
		})
	}
}
