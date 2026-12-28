package dispatchstream

import (
	"bytes"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// The session declares input attestation on every stream call, believes only the
// Builder's own declaration, and sends an input pending message on the binding
// it is serving: unsigned, on the next cursor, acked like the others and never
// sent again.
func TestInputPending(t *testing.T) {
	pending := &nexusv1.DispatchInputPendingV1{TaskId: h32(8), DispatchTicketHash: h32(9)}
	h := startSession(t, nil)
	c, _ := h.bind(t)
	if got := c.stream.RequestHeader().Get(dispatch.InputAttestationCapabilityHeader); got != dispatch.InputAttestationCapabilityValue {
		t.Fatalf("declared %q", got)
	}
	if h.current().AttestsInput() || h.current().SendInputPending(pending) == nil {
		t.Fatal("an input pending message went to a Builder that declared nothing")
	}
	c.disconnect()

	h.fake.attests.Store(true)
	c, nonce := h.bind(t)
	h.enqueue(t, reject(1))
	c.recvSkippingKeepalive()
	c.send(ackFrame(nonce, 1))
	eventually(t, "the declaration", h.current().AttestsInput)
	if err := h.current().SendInputPending(pending); err != nil {
		t.Fatal(err)
	}
	f := c.recvSkippingKeepalive()
	validFrame(t, f)
	if f.GetCursor() != 2 || !bytes.Equal(f.GetInputPending().GetDispatchTicketHash(), h32(9)) {
		t.Fatalf("frame = %v", f)
	}
	h.enqueue(t, reject(2))
	if f := c.recvSkippingKeepalive(); f.GetCursor() != 3 || f.GetReject() == nil {
		t.Fatalf("frame after it = %v", f)
	}
	c.send(ackFrame(nonce, 2)) // acks it alone; reject 2 stays unacked
	c.disconnect()

	h.fake.attests.Store(false)
	c, _ = h.bind(t)
	if h.current().AttestsInput() {
		t.Fatal("the declaration of the earlier binding is still believed")
	}
	if f := c.recvSkippingKeepalive(); f.GetCursor() != 1 || f.GetReject() == nil || !bytes.Equal(f.GetReject().GetTaskId(), h32(2)) {
		t.Fatalf("first frame of the next binding = %v", f)
	}
}
