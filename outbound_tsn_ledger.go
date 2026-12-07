// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "iter"

// outboundTSNLedger owns the outbound in-flight queue, next TSN, cumulative
// TSN ack point, advanced peer ack point, and per-fragment byte accounting.
type outboundTSNLedger struct {
	inflightQueue           *payloadQueue
	myNextTSN               uint32
	cumulativeTSNAckPoint   uint32
	advancedPeerTSNAckPoint uint32
}

func newOutboundTSNLedger(initialTSN uint32) outboundTSNLedger {
	return outboundTSNLedger{
		inflightQueue:           newPayloadQueue(),
		myNextTSN:               initialTSN,
		cumulativeTSNAckPoint:   initialTSN - 1,
		advancedPeerTSNAckPoint: initialTSN - 1,
	}
}

// reset re-initializes the ledger for a fresh or restarted association with
// initialTSN as the next TSN to assign and initialTSN-1 as both the cumulative
// TSN ack point and the advanced peer ack point.
func (l *outboundTSNLedger) reset(initialTSN uint32) {
	l.inflightQueue = newPayloadQueue()
	l.myNextTSN = initialTSN
	l.cumulativeTSNAckPoint = initialTSN - 1
	l.advancedPeerTSNAckPoint = initialTSN - 1
}

// assign assigns the next outbound TSN to chunk, marks the fragment inflight
// for message-level abandonment tracking, and retains it in the ledger.
// The ledger must be initialized via newOutboundTSNLedger or reset.
func (l *outboundTSNLedger) assign(chunk *chunkPayloadData) {
	chunk.tsn = l.myNextTSN
	l.myNextTSN++
	chunk.markFragmentInflight()
	l.inflightQueue.pushNoCheck(chunk)
}

// advanceAbandoned applies RFC 3758 Sec 3.5 C2-C3: it advances the advanced
// peer ack point over consecutive retained chunks whose messages are abandoned
// and reports whether a FORWARD-TSN is needed because the advanced peer ack
// point exceeds the cumulative TSN ack point.
//
// Callers must maintain the invariant that advancedPeerTSNAckPoint is at least
// cumulativeTSNAckPoint in serial number arithmetic.
func (l *outboundTSNLedger) advanceAbandoned() bool {
	if l.inflightQueue != nil {
		// RFC 3758 Sec 3.5 C2
		for tsn := l.advancedPeerTSNAckPoint + 1; ; tsn++ {
			chunk, ok := l.inflightQueue.get(tsn)
			if !ok || !chunk.abandoned() {
				break
			}
			l.advancedPeerTSNAckPoint = tsn
		}
	}

	// RFC 3758 Sec 3.5 C3
	return sna32GT(l.advancedPeerTSNAckPoint, l.cumulativeTSNAckPoint)
}

// outstanding yields retained chunks above the cumulative TSN ack point that
// are not acknowledged, in TSN order, including abandoned chunks.
func (l *outboundTSNLedger) outstanding() iter.Seq[*chunkPayloadData] {
	return func(yield func(*chunkPayloadData) bool) {
		if l.inflightQueue == nil {
			return
		}

		for tsn := l.cumulativeTSNAckPoint + 1; ; tsn++ {
			chunk, ok := l.inflightQueue.get(tsn)
			if !ok {
				return
			}
			if chunk.acked {
				continue
			}
			if !yield(chunk) {
				return
			}
		}
	}
}

// cumulativeTSN returns the cumulative TSN ack point.
func (l *outboundTSNLedger) cumulativeTSN() uint32 {
	return l.cumulativeTSNAckPoint
}

// advancedPeerAckPoint returns the advanced peer ack point.
func (l *outboundTSNLedger) advancedPeerAckPoint() uint32 {
	return l.advancedPeerTSNAckPoint
}

// nextTSN returns the next outbound TSN to assign.
func (l *outboundTSNLedger) nextTSN() uint32 {
	return l.myNextTSN
}

// retained returns the retained chunk with the given TSN, if present.
func (l *outboundTSNLedger) retained(tsn uint32) (*chunkPayloadData, bool) {
	if l.inflightQueue == nil {
		return nil, false
	}

	return l.inflightQueue.get(tsn)
}

// retainedCount returns the number of retained chunks in the ledger.
func (l *outboundTSNLedger) retainedCount() int {
	if l.inflightQueue == nil {
		return 0
	}

	return l.inflightQueue.size()
}

// outstandingBytes returns the number of unacknowledged user data bytes
// retained in the ledger.
func (l *outboundTSNLedger) outstandingBytes() int {
	if l.inflightQueue == nil {
		return 0
	}

	return l.inflightQueue.getNumBytes()
}
