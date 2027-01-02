package daemon

import (
	"sync/atomic"

	"github.com/TrueOpen/wire/dispatch"
)

// inlineOfferCounter counts the inline_input of the offers this process
// handled, by kind of order.
type inlineOfferCounter struct {
	textUsed, textUnused, mediaUsed, mediaUnused atomic.Uint64
}

// note counts one offer's inline_input: used when it matched the ticket and
// took the place of the input read, unused when it was put aside.
func (c *inlineOfferCounter) note(taskType uint32, used bool) {
	n := &c.mediaUnused
	switch text := dispatch.InlineInputTaskType(taskType); {
	case text && used:
		n = &c.textUsed
	case text:
		n = &c.textUnused
	case used:
		n = &c.mediaUsed
	}
	n.Add(1)
}

// InlineOfferCounts is how often offers brought their input inline since the
// process started. Media counts every order that is not a text order. A
// redelivered offer may be counted again.
type InlineOfferCounts struct {
	TextUsed, TextUnused, MediaUsed, MediaUnused uint64
}

// InlineOfferCounts returns the Dispatcher's counts; zero for a nil plane.
func (p *DispatchPlane) InlineOfferCounts() InlineOfferCounts {
	if p == nil || p.dispatcher == nil {
		return InlineOfferCounts{}
	}
	c := &p.dispatcher.inlineOffers
	return InlineOfferCounts{TextUsed: c.textUsed.Load(), TextUnused: c.textUnused.Load(),
		MediaUsed: c.mediaUsed.Load(), MediaUnused: c.mediaUnused.Load()}
}
