package auditmat

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"connectrpc.com/connect"

	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Uploads run beside Advance, so that nothing with a deadline on chain (the
// Worker's own registration above all) waits for a Task Builder. Each call to a
// Task Builder is bounded; one that lets a call run out is asked last, for
// every task, during slowFor; and it holds at most builderParallel uploads.

const (
	uploadParallel  = 16
	builderParallel = 4
	slowFor         = time.Minute

	ticketTimeout = 10 * time.Second
	transferBase  = 15 * time.Second
	// The slowest rates allowed for: of the upload, and of the Task Builder
	// reading the bundle back before it signs.
	putBytesPerSecond     = 1 << 20
	confirmBytesPerSecond = 8 << 20
)

var (
	errBuilderBusy = errors.New("this node's uploads to it are all in use")
	// errAllBusy: so for every Task Builder of the task, and none of them was asked.
	errAllBusy = errors.New("this node's uploads to every selected Task Builder are all in use")
)

func putTimeout(size int) time.Duration {
	return transferBase + time.Duration(size/putBytesPerSecond)*time.Second
}

func confirmTimeout(size int) time.Duration {
	return transferBase + time.Duration(size/confirmBytesPerSecond)*time.Second
}

// Wait returns once no upload, commitment or copy is being sent.
func (s *Service) Wait() { s.offers.Wait() }

// startUpload starts the upload of a task's phase in the background when one
// is due, none is running and there is room for it.
func (s *Service) startUpload(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState, reupload bool, phaseKey string, commit bool) {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.uploading {
		return
	}
	if st.refusedPhase != phaseKey {
		st.refusedPhase, st.refused, st.refusals = phaseKey, map[string]bool{}, 0
	}
	if !st.lastAttempt.IsZero() && now.Sub(st.lastAttempt) < s.retryWait(st.refusals) {
		return
	}
	select {
	case s.uploads <- struct{}{}:
	default:
		return // the next poll tries again
	}
	life := ctx // what the upload starts beside itself outlives it
	ctx, cancel := context.WithCancel(ctx)
	st.uploading, st.cancelUpload, st.lastAttempt = true, cancel, now
	s.offers.Add(1)
	go func() {
		defer s.offers.Done()
		defer func() { <-s.uploads }()
		defer cancel()
		err := s.upload(ctx, life, st, task, m, reupload, phaseKey, commit)
		s.uploaded(ctx, st, task, m, err)
	}()
}

// uploaded records and logs the outcome of an upload.
func (s *Service) uploaded(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState, err error) {
	s.mu.Lock()
	waited := errors.Is(st.uploadErr, errAllBusy)
	st.uploading, st.uploadErr = false, err
	ended := st.ended
	switch {
	case errors.Is(err, ErrUnsupportedProfile):
		st.unsupported = true
	case errors.Is(err, errAllRefused):
		st.refusals++
	case errors.Is(err, errAllBusy):
		// Nothing was asked of anyone: the next poll tries again.
		st.lastAttempt = time.Time{}
	}
	rounds := st.refusals
	s.mu.Unlock()
	id := fmt.Sprintf("%x", task.TaskID)
	if ended {
		// The audit concluded meanwhile: drop what this upload still stored.
		if err := s.destroy(task.TaskID); err != nil {
			s.cfg.Log.Warn("audit material not destroyed", "task", id, "error", err)
		}
		return
	}
	switch {
	case err == nil || ctx.Err() != nil:
	case errors.Is(err, ErrUnsupportedProfile):
		s.cfg.Log.Error("audit material cannot be built for this task's profile; the task is sampled and its material will not be uploaded",
			"task", id, "error", err)
	case errors.Is(err, errAllRefused):
		s.cfg.Log.Error("every selected Task Builder refused the audit material as invalid; trying them again while the chain awaits it",
			"task", id, "rounds", rounds, "due_height", m.GetDueHeight(), "error", err)
	case errors.Is(err, errAllBusy):
		if !waited { // once, not on every poll
			s.cfg.Log.Info("audit material waits for this node's other uploads", "task", id, "due_height", m.GetDueHeight())
		}
	default:
		s.cfg.Log.Warn("audit material not uploaded", "task", id, "due_height", m.GetDueHeight(), "error", err)
	}
}

// stopUpload ends the upload of a task that needs none any more.
func (s *Service) stopUpload(st *taskState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st.ended = true
	if st.uploading {
		st.cancelUpload()
	}
}

func (s *Service) unsupported(st *taskState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.unsupported
}

func (s *Service) refusals(st *taskState) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.refusals
}

// askLast is the set of Task Builders to try after the others: those that
// refused the bundle and those that lately let a call run out.
func (s *Service) askLast(st *taskState, builders []string) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	last := maps.Clone(st.refused)
	for _, b := range builders {
		if s.cfg.Now().Before(s.slow[b]) {
			last[b] = true
		}
	}
	return last
}

func (s *Service) isSlow(builder string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Now().Before(s.slow[builder])
}

// allBusy reports that no Task Builder of the list has room for another upload.
func (s *Service) allBusy(builders []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range builders {
		if s.inUse[b] < builderParallel {
			return false
		}
	}
	return len(builders) > 0
}

// withBuilder runs one upload to a Task Builder, unless it already holds its
// share of them.
func (s *Service) withBuilder(builder string, upload func() error) error {
	s.mu.Lock()
	if s.inUse[builder] >= builderParallel {
		s.mu.Unlock()
		return &errBuilder{builder: builder, err: errBuilderBusy}
	}
	s.inUse[builder]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.inUse[builder]--; s.inUse[builder] <= 0 {
			delete(s.inUse, builder)
		}
	}()
	return upload()
}

// within bounds one call to a Task Builder and notes one that let it run out.
func (s *Service) within(ctx context.Context, builder string, limit time.Duration, call func(context.Context) error) error {
	bounded, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	err := call(bounded)
	if err != nil && bounded.Err() != nil && ctx.Err() == nil {
		s.mu.Lock()
		s.slow[builder] = s.cfg.Now().Add(slowFor)
		s.mu.Unlock()
	}
	return err
}

func (s *Service) ticket(ctx context.Context, builder string, req *nexusv1.AuditUploadTicketRequestV1) (client nexusv1connect.AuditMaterialServiceClient, ticket *nexusv1.AuditUploadTicketResponseV1, err error) {
	err = s.within(ctx, builder, ticketTimeout, func(ctx context.Context) error {
		if client, err = s.builders.AuditMaterialClient(ctx, builder); err != nil {
			return fmt.Errorf("audit material service: %w", err)
		}
		resp, err := client.IssueAuditUploadTicket(ctx, connect.NewRequest(req))
		if err != nil {
			return err
		}
		ticket = resp.Msg
		return nil
	})
	return client, ticket, err
}

func (s *Service) confirm(ctx context.Context, builder string, client nexusv1connect.AuditMaterialServiceClient, req *nexusv1.AuditUploadConfirmRequestV1, size int) (out *nexusv1.AuditUploadConfirmResponseV1, err error) {
	err = s.within(ctx, builder, confirmTimeout(size), func(ctx context.Context) error {
		resp, err := client.ConfirmAuditMaterialUpload(ctx, connect.NewRequest(req))
		if err != nil {
			return err
		}
		out = resp.Msg
		return nil
	})
	return out, err
}
