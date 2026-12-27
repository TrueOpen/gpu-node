package worker

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/builderdirectory"
)

// taskBuilderSet is the three Task Builders of one task, each with its own
// operator address, endpoint and service key, in the order the chain froze them.
// The first is the assigned Builder: the one the receipt is relayed through.
type taskBuilderSet struct {
	endpoints []BuilderEndpoint
	keys      map[string]*secp256k1.PrivateKey
}

func newTaskBuilderSet(assigned BuilderEndpoint) taskBuilderSet {
	set := taskBuilderSet{endpoints: []BuilderEndpoint{assigned}, keys: map[string]*secp256k1.PrivateKey{}}
	for _, member := range []struct {
		operator, endpoint string
		seed               byte
	}{
		{"trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe", "https://builder-2.example", 0x53},
		{"trueopen1q8fazf4duvmw5as74kgyyezdxdewahzydav3vl", "https://builder-3.example", 0x64},
	} {
		key := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{member.seed}, 32))
		set.endpoints = append(set.endpoints, BuilderEndpoint{
			OperatorAddress: member.operator, Endpoint: member.endpoint,
			ServicePubkey:      hex.EncodeToString(key.PubKey().SerializeCompressed()),
			CurrentHeight:      assigned.CurrentHeight,
			AuthorizationNonce: assigned.AuthorizationNonce,
		})
		set.keys[member.endpoint] = key
	}
	return set
}

type taskBuilderSetProvider struct{ set taskBuilderSet }

func (p taskBuilderSetProvider) ResolveReceivingBuilder(context.Context, ReceivingBuilderRef) (BuilderEndpoint, error) {
	return p.set.endpoints[0], nil
}

func (p taskBuilderSetProvider) ResolveReceivingBuilders(context.Context, ReceivingBuilderRef) ([]BuilderEndpoint, error) {
	return append([]BuilderEndpoint(nil), p.set.endpoints...), nil
}

// withTaskBuilderSet points the harness at three Task Builders instead of one
// and teaches the task-data fake which key each of them signs with.
func withTaskBuilderSet(t *testing.T, h harness) taskBuilderSet {
	t.Helper()
	assigned, err := h.worker.cfg.ReceivingBuilder.ResolveReceivingBuilder(context.Background(), ReceivingBuilderRef{})
	if err != nil {
		t.Fatalf("default receiving Builder: %v", err)
	}
	set := newTaskBuilderSet(assigned)
	h.worker.cfg.ReceivingBuilder = taskBuilderSetProvider{set: set}
	h.taskData.builderKeys = set.keys
	return set
}

func countEndpoint(endpoints []string, want string) int {
	n := 0
	for _, endpoint := range endpoints {
		if endpoint == want {
			n++
		}
	}
	return n
}

func confirmationsFor(records []StorageConfirmationCheckpoint, operator string) int {
	n := 0
	for _, record := range records {
		if record.BuilderOperator == operator {
			n++
		}
	}
	return n
}

// Every Task Builder has to end up holding the evidence and a Finalize of its
// own, because data-ready is judged per Builder from its own local copy: one
// that never received the evidence never sends OPEN_VERIFY and never proposes a
// Verifier, however complete the other two are.
func TestWorkerEvidenceReachesEveryTaskBuilder(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	set := withTaskBuilderSet(t, h)
	h.seedPreparedOutput(t, event)

	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
		t.Fatalf("HandleAssignmentFinalized: %v", err)
	}

	// Six evidence objects and two finalizes on each Builder; the receipt relay
	// adds one more call to the assigned Builder alone.
	for i, builder := range set.endpoints {
		want := 8
		if i == 0 {
			want = 9
		}
		if got := countEndpoint(h.taskData.endpoints, builder.Endpoint); got != want {
			t.Fatalf("Task Builder %s saw %d task-data calls, want %d: %v",
				builder.OperatorAddress, got, want, h.taskData.endpoints)
		}
		// One output confirmation and one per bundle, verified against that
		// Builder's own service key.
		if got := confirmationsFor(h.persistence.confirmations, builder.OperatorAddress); got != 3 {
			t.Fatalf("Task Builder %s stored %d confirmations, want 3: %#v",
				builder.OperatorAddress, got, h.persistence.confirmations)
		}
	}
	if len(h.taskData.relays) != 1 {
		t.Fatalf("relays = %d, want the receipt to reach the chain once", len(h.taskData.relays))
	}
}

// One Builder being down must not take the task with it. The protocol wants the
// material on all three, but the floor is ceil(2/3) of the group (CD W11): with
// three Builders, two finalized are enough and the third is retried.
func TestWorkerFinalizesOnTheRemainingTaskBuildersWhenOneFails(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	set := withTaskBuilderSet(t, h)
	down := set.endpoints[2]
	h.taskData.finalizeEndpointErrors = map[string]error{down.Endpoint: fmt.Errorf("Task Builder is offline")}
	h.seedPreparedOutput(t, event)

	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
		t.Fatalf("one Builder down failed the whole task: %v", err)
	}
	for _, builder := range set.endpoints[:2] {
		if got := confirmationsFor(h.persistence.confirmations, builder.OperatorAddress); got != 3 {
			t.Fatalf("Task Builder %s stored %d confirmations, want 3", builder.OperatorAddress, got)
		}
	}
	if got := confirmationsFor(h.persistence.confirmations, down.OperatorAddress); got != 0 {
		t.Fatalf("the offline Builder stored %d confirmations, want none", got)
	}

	// A Builder that failed left no confirmation behind, so re-entering the
	// relay retries precisely it and leaves the two that succeeded alone.
	before := len(h.taskData.endpoints)
	h.taskData.finalizeEndpointErrors = nil
	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
		t.Fatalf("resumed HandleAssignmentFinalized: %v", err)
	}
	retried := h.taskData.endpoints[before:]
	if got := countEndpoint(retried, down.Endpoint); got != 8 {
		t.Fatalf("retry sent %d calls to the recovered Builder, want its six objects and two finalizes: %v", got, retried)
	}
	// The assigned Builder still sees the receipt relay, which is once per
	// re-entry rather than once per task and was already so before the fan-out;
	// what it must not see again is any of its evidence.
	if got := countEndpoint(retried, set.endpoints[0].Endpoint); got != 1 || len(h.taskData.relays) != 2 {
		t.Fatalf("retry sent %d calls and %d relays to the assigned Builder, want the receipt relay alone: %v",
			got, len(h.taskData.relays), retried)
	}
	if got := countEndpoint(retried, set.endpoints[1].Endpoint); got != 0 {
		t.Fatalf("retry re-uploaded %d objects to Task Builder %s, which was already confirmed",
			got, set.endpoints[1].OperatorAddress)
	}
	if got := confirmationsFor(h.persistence.confirmations, down.OperatorAddress); got != 3 {
		t.Fatalf("the recovered Builder stored %d confirmations, want 3", got)
	}
}

// M6: with two of three Task Builders down the evidence is below ceil(2/3):
// the relay is retried, never reported done.
func TestWorkerRetriesWhenTwoOfThreeTaskBuildersAreDown(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	set := withTaskBuilderSet(t, h)
	h.taskData.finalizeEndpointErrors = map[string]error{
		set.endpoints[1].Endpoint: builderclient.Retryable(fmt.Errorf("Task Builder is offline")),
		set.endpoints[2].Endpoint: builderclient.Retryable(fmt.Errorf("Task Builder is offline")),
	}
	h.seedPreparedOutput(t, event)
	_, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event)
	if !builderclient.IsRetryable(err) {
		t.Fatalf("err = %v, want retryable below the ceil(2/3) floor", err)
	}
}

// A Task Builder whose service key is revoked leaves the list. The evidence
// then has to reach the others only, and the resume gate counts the same list,
// also when the one that left had confirmed before.
func TestWorkerFinalizesOnTheTaskBuildersThatRemain(t *testing.T) {
	for name, remaining := range map[string]func(all []BuilderEndpoint) []BuilderEndpoint{
		"an unconfirmed one left": func(all []BuilderEndpoint) []BuilderEndpoint { return all[:2] },
		"a confirmed one left":    func(all []BuilderEndpoint) []BuilderEndpoint { return []BuilderEndpoint{all[0], all[2]} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			event := finalizedTask()
			set := withTaskBuilderSet(t, h)
			down := set.endpoints[2]
			h.taskData.finalizeEndpointErrors = map[string]error{down.Endpoint: builderclient.Retryable(fmt.Errorf("Task Builder is offline"))}
			h.seedPreparedOutput(t, event)
			if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
				t.Fatalf("HandleAssignmentFinalized: %v", err)
			}
			set.endpoints = remaining(set.endpoints)
			h.worker.cfg.ReceivingBuilder = taskBuilderSetProvider{set: set}
			h.taskData.finalizeEndpointErrors = nil
			before := len(h.taskData.endpoints)
			if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
				t.Fatalf("resumed HandleAssignmentFinalized: %v", err)
			}
			want := 0
			for _, builder := range set.endpoints {
				if builder.OperatorAddress == down.OperatorAddress {
					want = 8
				}
				if got := confirmationsFor(h.persistence.confirmations, builder.OperatorAddress); got != 3 {
					t.Fatalf("Task Builder %s stored %d confirmations, want 3", builder.OperatorAddress, got)
				}
			}
			if got := countEndpoint(h.taskData.endpoints[before:], down.Endpoint); got != want {
				t.Fatalf("the resumed relay sent %d calls to %s, want %d", got, down.OperatorAddress, want)
			}
		})
	}
}

// revokedDispatcherProvider is a set whose first member, the dispatching
// Builder, has no active service key.
type revokedDispatcherProvider struct {
	taskBuilderSetProvider
	err error
}

func (p revokedDispatcherProvider) ResolveReceivingBuilder(context.Context, ReceivingBuilderRef) (BuilderEndpoint, error) {
	return BuilderEndpoint{}, p.err
}

func (p revokedDispatcherProvider) ResolveReceivingBuilders(context.Context, ReceivingBuilderRef) ([]BuilderEndpoint, error) {
	return append([]BuilderEndpoint(nil), p.set.endpoints[1:]...), nil
}

// A dispatching Builder whose service key is revoked takes neither the Fin nor
// the receipt. That stops neither the node's own copy of the receipt nor the
// evidence on the other Task Builders, which need the output stream first. Any
// other failure to resolve it is still a failure.
func TestWorkerWithoutADispatchingBuilderKey(t *testing.T) {
	revoked := fmt.Errorf("Builder: %w at height 7", builderdirectory.ErrServiceKeyRevoked)
	for _, tc := range []struct {
		name            string
		err             error
		finFirst        bool // the Fin went out before the Builder went away
		signed, success bool
	}{
		{"revoked after the Fin", revoked, true, true, true},
		{"revoked before the Fin", revoked, false, true, false},
		{"unreachable after the Fin", builderclient.Retryable(fmt.Errorf("connection refused")), true, true, false},
		{"unreachable before the Fin", builderclient.Retryable(fmt.Errorf("connection refused")), false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h := newHarness(t)
			event := finalizedTask()
			set := withTaskBuilderSet(t, h)
			h.seedPreparedOutput(t, event)
			if tc.finFirst {
				if err := h.worker.ensureFinDelivered(ctx, event); err != nil {
					t.Fatal(err)
				}
			}
			relays := len(h.taskData.relays)
			gate := &fakeGate{state: DeliveryState{RecordedHeight: event.WinnerConfirmHeight, InferDeadlineHeight: event.InferDeadlineHeight}}
			h.worker.cfg.Dispatch = gate
			h.worker.cfg.ReceivingBuilder = revokedDispatcherProvider{taskBuilderSetProvider{set: set}, tc.err}
			_, err := New(h.worker.cfg).HandleAssignmentFinalized(ctx, event)
			if (err == nil) != tc.success {
				t.Fatalf("err = %v, want success %t", err, tc.success)
			}
			if got := len(gate.receipts) > 0; got != tc.signed {
				t.Fatalf("receipt handed to the dispatch record = %t, want %t", got, tc.signed)
			}
			if got := len(h.taskData.relays); got != relays {
				t.Fatalf("relayed %d receipts to a Builder that cannot be resolved", got-relays)
			}
			want := map[bool]int{true: 3, false: 0}[tc.success]
			for _, builder := range set.endpoints[1:] {
				if got := confirmationsFor(h.persistence.confirmations, builder.OperatorAddress); got != want {
					t.Fatalf("Task Builder %s stored %d confirmations, want %d", builder.OperatorAddress, got, want)
				}
			}
			if got := confirmationsFor(h.persistence.confirmations, set.endpoints[0].OperatorAddress); got != 0 {
				t.Fatalf("the dispatching Builder stored %d confirmations, want none", got)
			}
		})
	}
}

// Before the record there is nothing to sign: the task keeps waiting for it.
func TestWorkerWithoutADispatchingBuilderKeyAwaitsTheRecord(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	set := withTaskBuilderSet(t, h)
	h.seedPreparedOutput(t, event)
	gate := &fakeGate{}
	h.worker.cfg.Dispatch = gate
	h.worker.cfg.ReceivingBuilder = revokedDispatcherProvider{taskBuilderSetProvider{set: set}, fmt.Errorf("Builder: %w at height 7", builderdirectory.ErrServiceKeyRevoked)}
	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("err = %v, want ErrAwaitingDispatchRecord", err)
	}
	if len(gate.receipts) != 0 {
		t.Fatal("a receipt was signed before the record")
	}
}

// countingTaskBuilderSetProvider counts the Task Builder list reads, which on a
// live node are directory or chain reads.
type countingTaskBuilderSetProvider struct {
	taskBuilderSetProvider
	listReads *atomic.Int32
}

func (p countingTaskBuilderSetProvider) ResolveReceivingBuilders(ctx context.Context, ref ReceivingBuilderRef) ([]BuilderEndpoint, error) {
	p.listReads.Add(1)
	return p.taskBuilderSetProvider.ResolveReceivingBuilders(ctx, ref)
}

// The three Task Builders are finalized at the same time, not one after
// another, and each re-reads its identity once to verify its confirmations
// rather than once per bundle. One after another, a Worker far from the
// Builders spent the sum of three Builders' round trips on every order.
func TestWorkerFinalizesOnTaskBuildersConcurrently(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	set := withTaskBuilderSet(t, h)
	var listReads atomic.Int32
	h.worker.cfg.ReceivingBuilder = countingTaskBuilderSetProvider{taskBuilderSetProvider{set: set}, &listReads}
	h.seedPreparedOutput(t, event)

	// Each Builder's first finalize waits until every Builder has reached its
	// own. Finalized one after another, the first would wait for the others
	// forever; the timeout turns that into a failure instead of a hang.
	var (
		mu       sync.Mutex
		arrived  = map[string]bool{}
		all      = make(chan struct{})
		timedOut atomic.Bool
	)
	h.taskData.beforeFinalize = func(endpoint string) {
		mu.Lock()
		if !arrived[endpoint] {
			arrived[endpoint] = true
			if len(arrived) == len(set.endpoints) {
				close(all)
			}
		}
		mu.Unlock()
		select {
		case <-all:
		case <-time.After(3 * time.Second):
			timedOut.Store(true)
		}
	}

	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
		t.Fatalf("HandleAssignmentFinalized: %v", err)
	}
	if timedOut.Load() {
		t.Fatal("a Task Builder's finalize waited for the others in vain: the Builders were finalized one at a time")
	}
	for _, builder := range set.endpoints {
		if got := confirmationsFor(h.persistence.confirmations, builder.OperatorAddress); got != 3 {
			t.Fatalf("Task Builder %s stored %d confirmations, want 3", builder.OperatorAddress, got)
		}
	}
	// One read resolves the set the uploads go to; then one per Builder, after
	// its last finalize, to verify that Builder's confirmations.
	if got, want := int(listReads.Load()), 1+len(set.endpoints); got != want {
		t.Fatalf("Task Builder list reads = %d, want %d", got, want)
	}
}
