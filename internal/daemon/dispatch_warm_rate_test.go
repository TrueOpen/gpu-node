package daemon

import (
	"context"
	"fmt"
	"testing"
)

// What the read-ahead asks of the chain per block on a node configured with
// seven Builders of which two are in the BuilderSet and one profile.
func TestDispatchWarmReadsPerBlock(t *testing.T) {
	const blocks = 100
	var slow *slowDispatchChain
	x := newDispatchHarness(t, 4, func(cfg *DispatcherConfig) {
		slow = &slowDispatchChain{DispatchChainView: cfg.Chain}
		cfg.Chain = slow
		cfg.Profiles = cfg.Profiles[:1]
		cfg.Builders[hrBuilderB] = cfg.Builders[hrBuilderA]
		for i := range 5 {
			cfg.Builders[fmt.Sprintf("trueopen1left%d", i)] = cfg.Builders[hrBuilderA]
		}
	})
	step := func(h uint64) {
		x.chain.with(func(f *fakeDispatchChain) { f.height = h })
		x.d.warmOnce(context.Background())
	}
	step(150)
	before := slow.readCount()
	for h := uint64(151); h <= 150+blocks; h++ {
		step(h)
	}
	perBlock := float64(slow.readCount()-before) / blocks
	t.Logf("%.2f reads per block", perBlock)
	if perBlock > 11.5 {
		t.Fatalf("%.2f reads per block; want this node's own seven facts, two Builder keys and little more", perBlock)
	}
}
