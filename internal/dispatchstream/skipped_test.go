package dispatchstream

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/signer"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// laterField is field 63, length-delimited, of a later protocol; its content
// must not reach the log.
var laterField = append([]byte{0xFA, 0x03, 0x06}, "secret"...)

func offerFrame(nonce []byte, cursor uint64) *nexusv1.DispatchStreamFrameV1 {
	return &nexusv1.DispatchStreamFrameV1{StreamNonce: nonce, Cursor: cursor, Message: &nexusv1.DispatchStreamFrameV1_Offer{
		Offer: &nexusv1.DispatchOfferV1{Ticket: &taskv1.DispatchTicketV1{}, SignedOrder: &taskv1.SignedOrderV2{}}}}
}

func recordResultFrame(nonce []byte, cursor uint64) *nexusv1.DispatchStreamFrameV1 {
	return &nexusv1.DispatchStreamFrameV1{StreamNonce: nonce, Cursor: cursor, Message: &nexusv1.DispatchStreamFrameV1_RecordResult{
		RecordResult: &nexusv1.RecordResultNoticeV1{}}}
}

// undecodable gives f's message a field this node does not know.
func undecodable(t *testing.T, f *nexusv1.DispatchStreamFrameV1) *nexusv1.DispatchStreamFrameV1 {
	t.Helper()
	_, m, _ := inner(f)
	m.ProtoReflect().SetUnknown(laterField)
	raw, err := proto.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if dispatch.ValidateMessage(frameName, raw) == nil {
		t.Fatal("the frame decodes")
	}
	return f
}

// An offer or a record result notice that cannot be decoded is acked and
// skipped; the next offer on the same stream is handled. The log names the
// message and not its content, once for the two.
func TestUndecodableOfferAndNoticeAreSkipped(t *testing.T) {
	var logs bytes.Buffer
	skipped := &SkippedFrames{}
	h := startSession(t, func(c *Config) { c.Skipped, c.Logger = skipped, slog.New(slog.NewTextHandler(&logs, nil)) })
	c, nonce := h.bind(t)
	acked := func(want uint64) {
		t.Helper()
		if f := c.recv(); f.GetAck().GetAckedCursor() != want {
			t.Fatalf("got %v, want the ack of cursor %d", f, want)
		}
	}
	c.send(undecodable(t, offerFrame(nonce, 1)))
	acked(1)
	c.send(undecodable(t, recordResultFrame(nonce, 2)))
	acked(2)
	if n := len(h.handler.calls()); n != 0 {
		t.Fatalf("the Handler was called %d times", n)
	}
	c.send(offerFrame(nonce, 3))
	acked(3)
	calls := h.handler.calls()
	if len(calls) != 1 || calls[0].GetOffer() == nil {
		t.Fatalf("Handler calls = %v, want the offer after the skipped messages", calls)
	}
	if skipped.Offers() != 1 || skipped.RecordResults() != 1 {
		t.Fatalf("counts = %d, %d", skipped.Offers(), skipped.RecordResults())
	}
	h.crash()
	h.waitStopped(t)
	if out := logs.String(); strings.Count(out, "dispatch_message_skipped") != 1 || strings.Contains(out, "secret") || !strings.Contains(out, "nexus.v1.DispatchOfferV1") {
		t.Fatalf("log = %s", out)
	}
}

// A session notice is for a node that declared it, and this one does not: it is
// acked and skipped, decodable or not, and the stream goes on. Its cursor and
// nonce are checked like those of any frame.
func TestUndeclaredSessionNoticeIsSkipped(t *testing.T) {
	notice := func(nonce []byte, cursor uint64) *nexusv1.DispatchStreamFrameV1 {
		f := &nexusv1.DispatchStreamFrameV1{StreamNonce: nonce, Cursor: cursor}
		m := f.ProtoReflect()
		m.Mutable(frameOneof.Fields().ByNumber(25))
		return f
	}
	skipped := &SkippedFrames{}
	h := startSession(t, func(c *Config) { c.Skipped = skipped })
	c, nonce := h.bind(t)
	c.send(notice(nonce, 1))
	if f := c.recv(); f.GetAck().GetAckedCursor() != 1 {
		t.Fatalf("got %v, want the ack of cursor 1", f)
	}
	c.send(undecodable(t, notice(nonce, 2)))
	if f := c.recv(); f.GetAck().GetAckedCursor() != 2 {
		t.Fatalf("got %v, want the ack of cursor 2", f)
	}
	c.send(offerFrame(nonce, 3))
	if f := c.recv(); f.GetAck().GetAckedCursor() != 3 {
		t.Fatalf("got %v, want the ack of cursor 3", f)
	}
	if calls := h.handler.calls(); len(calls) != 1 || calls[0].GetOffer() == nil || skipped.SessionNotices() != 2 {
		t.Fatalf("Handler calls %v, skipped %d", calls, skipped.SessionNotices())
	}
	c.send(notice(nonce, 5))
	c.waitGone()
	c, nonce = h.bind(t)
	c.send(notice(bytes.Repeat([]byte{0x5A}, len(nonce)), 1))
	c.waitGone()
	if skipped.SessionNotices() != 2 {
		t.Fatalf("skipped %d, want the two taken", skipped.SessionNotices())
	}
}

// A Builder sends again on the next binding what was not acked. A skipped
// message is acked, so it does not come back and the one behind it does; where
// the ack was lost and it does come back, it is acked again. Nothing but acks
// leaves the node for it.
func TestSkippedMessageIsNotSentAgain(t *testing.T) {
	skipped := &SkippedFrames{}
	h := startSession(t, func(c *Config) { c.Skipped = skipped })
	type message func(nonce []byte, cursor uint64) *nexusv1.DispatchStreamFrameV1
	bad := func(n []byte, cursor uint64) *nexusv1.DispatchStreamFrameV1 {
		return undecodable(t, offerFrame(n, cursor))
	}
	unacked := []message{bad, offerFrame}
	// serve sends what is unacked, each once, and takes the first acks acks.
	serve := func(acks int) {
		t.Helper()
		c, nonce := h.bind(t)
		for i, m := range unacked {
			c.send(m(nonce, uint64(i+1)))
		}
		var last uint64
		for i := 0; i < len(unacked); i++ {
			f := c.recv()
			if f.GetAck() == nil || f.GetAck().GetAckedCursor() != uint64(i+1) {
				t.Fatalf("got %v, want the ack of cursor %d and nothing else", f, i+1)
			}
			if i < acks {
				last = f.GetAck().GetAckedCursor()
			}
		}
		unacked = unacked[last:]
		c.disconnect()
	}
	serve(0) // both acks are lost with the connection
	if skipped.Offers() != 1 || len(h.handler.calls()) != 1 {
		t.Fatalf("skipped %d, handled %d", skipped.Offers(), len(h.handler.calls()))
	}
	serve(1) // the bad one comes back, and its ack arrives this time
	if skipped.Offers() != 2 || len(unacked) != 1 {
		t.Fatalf("skipped %d, %d messages left to send", skipped.Offers(), len(unacked))
	}
	serve(1) // only the good one is left
	if skipped.Offers() != 2 || len(unacked) != 0 || len(h.handler.calls()) != 1 {
		t.Fatalf("skipped %d, left %d, handled %d: the offer is handled once", skipped.Offers(), len(unacked), len(h.handler.calls()))
	}
}

// Every other kind of message, and any fault of the frame around an offer,
// still ends the binding, and nothing is counted as skipped.
func TestOtherUndecodableFramesEndTheBinding(t *testing.T) {
	for name, frame := range map[string]func(t *testing.T, nonce []byte) *nexusv1.DispatchStreamFrameV1{
		"revoke": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			return undecodable(t, revokeFrame(n, 1, revoke(t, 1, builderKeyHex)))
		},
		"input response": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			return undecodable(t, inputChunkFrame(n, 1, inputChunk(t, 1, 0, 1, builderKeyHex)))
		},
		"open verify": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			return undecodable(t, openVerifyFrame(n, 1, openVerify(t, 1, builderKeyHex)))
		},
		"handraise root": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			return undecodable(t, &nexusv1.DispatchStreamFrameV1{StreamNonce: n, Cursor: 1,
				Message: &nexusv1.DispatchStreamFrameV1_HandraiseRoot{HandraiseRoot: &nexusv1.HandraiseRootNoticeV1{}}})
		},
		"verifier assignment": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			return undecodable(t, &nexusv1.DispatchStreamFrameV1{StreamNonce: n, Cursor: 1,
				Message: &nexusv1.DispatchStreamFrameV1_VerifierAssignment{VerifierAssignment: &nexusv1.VerifierAssignmentNotifyV1{}}})
		},
		"another field next to the offer": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			f := undecodable(t, offerFrame(n, 1))
			f.ProtoReflect().SetUnknown(laterField)
			return f
		},
		"another nonce": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 {
			return undecodable(t, offerFrame(bytes.Repeat([]byte{0x5A}, len(n)), 1))
		},
		"a skipped cursor": func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 { return undecodable(t, offerFrame(n, 2)) },
		"no cursor":        func(t *testing.T, n []byte) *nexusv1.DispatchStreamFrameV1 { return undecodable(t, offerFrame(n, 0)) },
	} {
		t.Run(name, func(t *testing.T) {
			skipped := &SkippedFrames{}
			h := startSession(t, func(c *Config) { c.Skipped = skipped })
			c, nonce := h.bind(t)
			c.send(frame(t, nonce))
			c.waitGone()
			_, _ = h.bind(t)
			if n := len(h.handler.calls()); n != 0 || skipped.Offers()+skipped.RecordResults() != 0 {
				t.Fatalf("Handler calls %d, skipped %d and %d", n, skipped.Offers(), skipped.RecordResults())
			}
		})
	}
}

// What surrounds the message must be exactly a frame of this binding.
func TestSkippableTakesOnlyAnExactFrame(t *testing.T) {
	nonce := bytes.Repeat([]byte{9}, dispatch.StreamNonceSize)
	msg := []byte{0xFA, 0x03, 0x00}
	good := encodeFrame(nonce, 7, variantOffer, msg)
	if cursor, v, got, ok := skippable(good, nonce); !ok || cursor != 7 || v != variantOffer || !bytes.Equal(got, msg) {
		t.Fatalf("skippable = %d %d %x %v", cursor, v, got, ok)
	}
	one := encodeFrame(nonce, 0, variantOffer, msg)
	for name, raw := range map[string][]byte{
		"empty":             nil,
		"truncated":         good[:len(good)-1],
		"message twice":     append(bytes.Clone(good), good[len(good)-len(msg)-2:]...),
		"another message":   append(bytes.Clone(good), encodeFrame(nonce, 0, variantRevoke, msg)[2+len(nonce):]...),
		"cursor twice":      append(bytes.Clone(good), 0x10, 0x07),
		"cursor last":       append(bytes.Clone(one), 0x10, 0x07),
		"long cursor":       append(append(bytes.Clone(one[:2+len(nonce)]), 0x10, 0x87, 0x00), one[2+len(nonce):]...),
		"nonce twice":       append(bytes.Clone(good), good[:2+len(nonce)]...),
		"message of 63":     encodeFrame(nonce, 7, 63, msg),
		"session of others": encodeFrame(bytes.Repeat([]byte{8}, len(nonce)), 7, variantOffer, msg),
	} {
		if _, _, _, ok := skippable(raw, nonce); ok {
			t.Errorf("%s: taken for a frame that can be skipped", name)
		}
	}
}

// A record refused because too few Verifiers are apart from the Worker (reject code
// 50, a chain without reference Verifiers) reaches the Handler like any other
// notice; a code this node does not know is skipped, and the stream goes on.
func TestRecordNoticeWithTheLinkedVerifiersCode(t *testing.T) {
	skipped := &SkippedFrames{}
	h := startSession(t, func(c *Config) { c.Skipped = skipped })
	c, nonce := h.bind(t)
	notice := func(cursor uint64, code taskv1.DispatchRejectCodeV1) *nexusv1.DispatchStreamFrameV1 {
		f := recordResultFrame(nonce, cursor)
		n := f.GetRecordResult()
		n.DispatchTicketHash = bytes.Repeat([]byte{byte(cursor)}, 32)
		n.Status = taskv1.DispatchRecordStatusV1_DISPATCH_RECORD_STATUS_V1_REJECTED
		n.RejectCode, n.ServiceAuthorizationNonce = code, 1
		d, err := dispatchwire.Digest(n)
		if err != nil {
			t.Fatal(err)
		}
		if n.BuilderServiceSignature, err = signer.SignDigestWithPrivateKeyHex(builderKeyHex, codec.Hash(d)); err != nil {
			t.Fatal(err)
		}
		return f
	}
	c.send(notice(1, taskv1.DispatchRejectCodeV1_DISPATCH_REJECT_CODE_V1_WORKER_VERIFIERS_LINKED))
	if f := c.recv(); f.GetAck().GetAckedCursor() != 1 {
		t.Fatalf("got %v, want the ack of cursor 1", f)
	}
	calls := h.handler.calls()
	if len(calls) != 1 || calls[0].GetRecordResult().GetRejectCode() != 50 || skipped.RecordResults() != 0 {
		t.Fatalf("Handler calls %v, skipped %d; want the notice with code 50", calls, skipped.RecordResults())
	}
	later := notice(2, taskv1.DispatchRejectCodeV1_DISPATCH_REJECT_CODE_V1_WORKER_VERIFIERS_LINKED)
	later.GetRecordResult().RejectCode = 9999
	c.send(later)
	if f := c.recv(); f.GetAck().GetAckedCursor() != 2 || skipped.RecordResults() != 1 {
		t.Fatalf("got %v, skipped %d; want an unknown code skipped", f, skipped.RecordResults())
	}
	c.send(offerFrame(nonce, 3))
	if f := c.recv(); f.GetAck().GetAckedCursor() != 3 || len(h.handler.calls()) != 2 {
		t.Fatalf("got %v, %d calls; want the stream to go on", f, len(h.handler.calls()))
	}
}
