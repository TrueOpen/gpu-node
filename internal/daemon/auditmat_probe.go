package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
)

// On a node that saves material before it delivers: while no order is under way, a
// small file written and removed every
// diskProbeEvery tells that the disk of the audit material still takes writes,
// before an order depends on it. After a failure it is tried every
// diskDoubtEvery, and new orders wait for one that succeeds.
var (
	diskProbeEvery = time.Minute
	diskDoubtEvery = 10 * time.Second
	diskProbeLimit = 2 * time.Second
)

func (p *AuditMaterialPlane) probeDiskLoop(ctx context.Context) {
	if !p.cfg.Diffusion.savesFirst() || !p.diskConfigured() {
		return
	}
	var last time.Time
	ticker := time.NewTicker(diskDoubtEvery)
	defer ticker.Stop()
	for {
		quiet, doubt := p.cfg.Diffusion.saves.quiet()
		if quiet && (doubt || time.Since(last) >= diskProbeEvery && p.keys.Usage().Reservations == 0) {
			last = time.Now()
			p.probeDisk()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *AuditMaterialPlane) probeDisk() {
	err := p.probeOnce()
	if !p.cfg.Diffusion.saves.probed(err == nil) {
		return
	}
	if err != nil {
		p.log.Error("ALARM: no new orders are taken: the disk of the audit material does not take a test write", "disk_dir", p.cfg.DiskDir, "error", err)
		return
	}
	p.log.Info("the disk of the audit material takes writes again: new orders are taken", "disk_dir", p.cfg.DiskDir)
}

// probeOnce never waits longer than diskProbeLimit, and never has two writes out.
func (p *AuditMaterialPlane) probeOnce() error {
	if !p.probing.CompareAndSwap(false, true) {
		return errors.New("the last test write has not ended")
	}
	done := make(chan error, 1)
	go func() {
		err := auditmat.ProbeDisk(p.cfg.DiskDir)
		p.probing.Store(false)
		done <- err
	}()
	timer := time.NewTimer(diskProbeLimit)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("a test write takes longer than %s", diskProbeLimit)
	}
}
