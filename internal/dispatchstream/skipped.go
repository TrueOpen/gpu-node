package dispatchstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// Skipping a message this node cannot decode or did not ask for.
//
// A frame that does not pass wire's strict decode ends the binding. For three
// kinds of message the frame is skipped instead, and the stream with everything
// else on it goes on: an offer, which binds this node to nothing until it
// answers; a record result notice, which is a hint about what the chain holds;
// and a session notice, which this node never declares and so never uses,
// decodable or not. The frame around the message must be exactly what a frame
// on this binding is. The message reaches no Handler, leaves no delivery record
// and gets no answer; its cursor is acked.

// skipLogEvery spaces the log lines about skipped frames of one session.
const skipLogEvery = time.Minute

// SkippedFrames counts the frames skipped since the process started. Sessions
// may share one.
type SkippedFrames struct {
	offers, recordResults, sessionNotices atomic.Uint64
}

// Offers is the number of offers skipped.
func (s *SkippedFrames) Offers() uint64 { return s.offers.Load() }

// RecordResults is the number of record result notices skipped.
func (s *SkippedFrames) RecordResults() uint64 { return s.recordResults.Load() }

// SessionNotices is the number of session notices skipped.
func (s *SkippedFrames) SessionNotices() uint64 { return s.sessionNotices.Load() }

// skippable returns the cursor, variant and bytes of the message in raw, a
// frame that did not pass the strict decode. ok is false unless raw is this
// binding's nonce, a cursor and one message of a kind that is skipped, encoded
// as encodeFrame does and with nothing else.
func skippable(raw, nonce []byte) (cursor uint64, v variant, message []byte, ok bool) {
	for b := raw; len(b) > 0; {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0, 0, nil, false
		}
		b = b[n:]
		switch {
		case num == frameCursorField && typ == protowire.VarintType:
			cursor, n = protowire.ConsumeVarint(b)
		case typ == protowire.BytesType:
			message, n = protowire.ConsumeBytes(b)
			v = variant(num)
		default:
			return 0, 0, nil, false
		}
		if n < 0 {
			return 0, 0, nil, false
		}
		b = b[n:]
	}
	if v != variantOffer && v != variantRecordResult && v != variantSessionNotice {
		return 0, 0, nil, false
	}
	// Whatever a looser reading let through above -- a field twice, another
	// one, another order, another nonce -- does not encode back to raw.
	return cursor, v, message, bytes.Equal(raw, encodeFrame(nonce, cursor, v, message))
}

// skipLog limits the log lines about skipped frames.
type skipLog struct {
	mu     sync.Mutex
	next   time.Time
	silent uint64
}

// due reports whether to log now, and how many frames went unlogged before.
func (l *skipLog) due(now time.Time) (bool, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.next) {
		l.silent++
		return false, 0
	}
	silent := l.silent
	l.next, l.silent = now.Add(skipLogEvery), 0
	return true, silent
}

// skip takes the cursor of a frame whose message is not used and acks it. It
// counts the frame and logs what identifies it, never what it says.
func (s *Session) skip(c *conn, cursor uint64, v variant, message []byte, why string) error {
	if verdict := c.in.accept(cursor); verdict != cursorNew {
		return fmt.Errorf("inbound cursor %d after %d: %s", cursor, c.in.ackable(), verdict)
	}
	if n := s.cfg.Skipped; n != nil {
		switch v {
		case variantOffer:
			n.offers.Add(1)
		case variantRecordResult:
			n.recordResults.Add(1)
		case variantSessionNotice:
			n.sessionNotices.Add(1)
		}
	}
	if due, silent := s.skipLog.due(s.cfg.Now()); due {
		sum := sha256.Sum256(message)
		s.cfg.Logger.Warn("dispatch message skipped; the stream goes on", "alert", "dispatch_message_skipped", "reason", why,
			"message", variantName(v), "cursor", cursor, "bytes", len(message), "sha256", hex.EncodeToString(sum[:]), "not_logged_before", silent)
	}
	return s.sendControl(c, &nexusv1.StreamAckV1{AckedCursor: c.in.ackable()})
}
