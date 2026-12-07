// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"fmt"
	"iter"
)

// outboundTSNLedger owns the outbound in-flight queue, next TSN, cumulative
// TSN ack point, advanced peer ack point, and per-fragment byte accounting.
type outboundTSNLedger struct {
	retainedQueue      *payloadQueue
	nextAssignTSN      uint32
	cumulativeAckTSN   uint32
	advancedPeerAckTSN uint32
}

// ackedChunk describes one fragment newly acknowledged by applySack, carrying
// its original byte count before gap-ack payload clearing and its producing
// stream instance.
type ackedChunk struct {
	chunk      *chunkPayloadData
	bytesAcked int
	stream     *Stream
}

// ackResult summarizes one applySack transition for Association consumers.
type ackResult struct {
	prevCumulative        uint32
	newCumulative         uint32
	htna                  uint32
	highestReportedGapEnd uint32
	newlyAcked            []ackedChunk
	processed             bool
	stopT3                bool
}

func (r ackResult) cumulativeAdvanced() bool {
	return r.processed && sna32LT(r.prevCumulative, r.newCumulative)
}

func newOutboundTSNLedger(initialTSN uint32) outboundTSNLedger {
	return outboundTSNLedger{
		retainedQueue:      newPayloadQueue(),
		nextAssignTSN:      initialTSN,
		cumulativeAckTSN:   initialTSN - 1,
		advancedPeerAckTSN: initialTSN - 1,
	}
}

// reset re-initializes the ledger for a fresh or restarted association with
// initialTSN as the next TSN to assign and initialTSN-1 as both the cumulative
// TSN ack point and the advanced peer ack point.
func (l *outboundTSNLedger) reset(initialTSN uint32) {
	l.retainedQueue = newPayloadQueue()
	l.nextAssignTSN = initialTSN
	l.cumulativeAckTSN = initialTSN - 1
	l.advancedPeerAckTSN = initialTSN - 1
}

// assign assigns the next outbound TSN to chunk, marks the fragment inflight
// for message-level abandonment tracking, and retains it in the ledger.
// The ledger must be initialized via newOutboundTSNLedger or reset.
func (l *outboundTSNLedger) assign(chunk *chunkPayloadData) {
	chunk.tsn = l.nextAssignTSN
	l.nextAssignTSN++
	chunk.markFragmentInflight()
	l.retainedQueue.pushNoCheck(chunk)
}

// applySack validates and applies a SACK or SHUTDOWN acknowledgement in one
// atomic transition. SACKs below the cumulative TSN ack point are dropped with
// processed=false. Validation errors leave the ledger unchanged.
func (l *outboundTSNLedger) applySack(cum uint32, gaps []gapAckBlock) (ackResult, error) {
	if sna32GT(l.cumulativeAckTSN, cum) {
		return ackResult{
			prevCumulative: l.cumulativeAckTSN,
			newCumulative:  l.cumulativeAckTSN,
		}, nil
	}

	stopT3, highestReportedGapEnd, err := l.validateSack(cum, gaps)
	if err != nil {
		return ackResult{}, err
	}

	prevCum := l.cumulativeAckTSN
	newlyAcked, htna, htnaFound, err := l.popCumulativeRange(prevCum, cum)
	if err != nil {
		return ackResult{}, err
	}

	newlyAcked, htna, htnaFound, err = l.markGapBlocks(cum, gaps, newlyAcked, htna, htnaFound)
	if err != nil {
		return ackResult{}, err
	}

	if !htnaFound {
		htna = cum
	}

	l.cumulativeAckTSN = cum
	// RFC 3758 Sec 3.5 C1: keep the advanced peer ack point at or above the
	// cumulative TSN ack point at publication.
	if sna32LT(l.advancedPeerAckTSN, l.cumulativeAckTSN) {
		l.advancedPeerAckTSN = l.cumulativeAckTSN
	}

	return ackResult{
		prevCumulative:        prevCum,
		newCumulative:         cum,
		htna:                  htna,
		highestReportedGapEnd: highestReportedGapEnd,
		newlyAcked:            newlyAcked,
		processed:             true,
		stopT3:                stopT3,
	}, nil
}

func (l *outboundTSNLedger) popCumulativeRange(prevCum, cum uint32) ([]ackedChunk, uint32, bool, error) {
	var newlyAcked []ackedChunk
	var htna uint32
	var htnaFound bool

	if !sna32LT(prevCum, cum) {
		return nil, 0, false, nil
	}

	for idx := prevCum + 1; sna32LTE(idx, cum); idx++ {
		chunk, ok := l.retainedQueue.pop(idx)
		if !ok {
			return nil, 0, false, fmt.Errorf("%w: %v", ErrInflightQueueTSNPop, idx)
		}

		if chunk.acked {
			continue
		}

		newlyAcked = append(newlyAcked, ackedChunk{
			chunk:      chunk,
			bytesAcked: len(chunk.userData),
			stream:     chunk.stream,
		})
		if !htnaFound || sna32LT(htna, chunk.tsn) {
			htna = chunk.tsn
			htnaFound = true
		}
	}

	return newlyAcked, htna, htnaFound, nil
}

func (l *outboundTSNLedger) markGapBlocks(
	cum uint32,
	gaps []gapAckBlock,
	newlyAcked []ackedChunk,
	htna uint32,
	htnaFound bool,
) ([]ackedChunk, uint32, bool, error) {
	for _, gap := range gaps {
		for offset := uint32(gap.start); offset <= uint32(gap.end); offset++ {
			tsn := cum + offset
			chunk, ok := l.retainedQueue.get(tsn)
			if !ok {
				return nil, 0, false, fmt.Errorf("%w: %v", ErrTSNRequestNotExist, tsn)
			}

			if chunk.acked {
				continue
			}

			bytesAcked := l.retainedQueue.markAsAcked(tsn)
			newlyAcked = append(newlyAcked, ackedChunk{
				chunk:      chunk,
				bytesAcked: bytesAcked,
				stream:     chunk.stream,
			})
			if !htnaFound || sna32LT(htna, tsn) {
				htna = tsn
				htnaFound = true
			}
		}
	}

	return newlyAcked, htna, htnaFound, nil
}

// validateSack checks that the cumulative range and every gap block refer to
// retained chunks before applySack mutates ledger state, and computes whether
// the earliest outstanding chunk is acknowledged and the highest reported gap end.
func (l *outboundTSNLedger) validateSack(cum uint32, gaps []gapAckBlock) (bool, uint32, error) {
	var earliest *chunkPayloadData
	if l.retainedQueue != nil {
		earliest = l.retainedQueue.earliestOutstanding()
	}
	stopT3 := earliest != nil && sna32LTE(earliest.tsn, cum)

	if err := l.validateCumulativeRange(cum); err != nil {
		return false, 0, err
	}

	highestReportedGapEnd := cum
	for _, gap := range gaps {
		lastTSN, err := l.validateGapBlock(cum, gap)
		if err != nil {
			return false, 0, err
		}

		if earliest != nil {
			offset := earliest.tsn - cum
			stopT3 = stopT3 || (offset >= uint32(gap.start) && offset <= uint32(gap.end))
		}

		if sna32LT(highestReportedGapEnd, lastTSN) {
			highestReportedGapEnd = lastTSN
		}
	}

	return stopT3, highestReportedGapEnd, nil
}

func (l *outboundTSNLedger) validateCumulativeRange(cum uint32) error {
	if !sna32LT(l.cumulativeAckTSN, cum) {
		return nil
	}

	firstTSN := l.cumulativeAckTSN + 1
	if _, ok := l.retained(firstTSN); !ok || l.retainedQueue.chunks.Front().tsn != firstTSN {
		return fmt.Errorf("%w: %v", ErrInflightQueueTSNPop, firstTSN)
	}
	if _, ok := l.retained(cum); !ok {
		return fmt.Errorf("%w: %v", ErrInflightQueueTSNPop, cum)
	}

	return nil
}

func (l *outboundTSNLedger) validateGapBlock(cum uint32, gap gapAckBlock) (uint32, error) {
	if gap.start == 0 {
		return 0, fmt.Errorf("%w: %v", ErrTSNRequestNotExist, cum)
	}
	if gap.start > gap.end {
		return 0, fmt.Errorf("%w: invalid Gap Ack Block %d-%d", ErrTSNRequestNotExist, gap.start, gap.end)
	}

	firstTSN := cum + uint32(gap.start)
	if _, ok := l.retained(firstTSN); !ok {
		return 0, fmt.Errorf("%w: %v", ErrTSNRequestNotExist, firstTSN)
	}

	lastTSN := cum + uint32(gap.end)
	if lastTSN != firstTSN {
		if _, ok := l.retained(lastTSN); !ok {
			return 0, fmt.Errorf("%w: %v", ErrTSNRequestNotExist, lastTSN)
		}
	}

	return lastTSN, nil
}

// advanceAbandoned applies RFC 3758 Sec 3.5 C2-C3: it advances the advanced
// peer ack point over consecutive retained chunks whose messages are abandoned
// and reports whether a FORWARD-TSN is needed because the advanced peer ack
// point exceeds the cumulative TSN ack point.
//
// Callers must maintain the invariant that advancedPeerAckTSN is at least
// cumulativeAckTSN in serial number arithmetic.
func (l *outboundTSNLedger) advanceAbandoned() bool {
	if l.retainedQueue != nil {
		// RFC 3758 Sec 3.5 C2
		for tsn := l.advancedPeerAckTSN + 1; ; tsn++ {
			chunk, ok := l.retainedQueue.get(tsn)
			if !ok || !chunk.abandoned() {
				break
			}
			l.advancedPeerAckTSN = tsn
		}
	}

	// RFC 3758 Sec 3.5 C3
	return sna32GT(l.advancedPeerAckTSN, l.cumulativeAckTSN)
}

// outstanding yields retained chunks above the cumulative TSN ack point that
// are not acknowledged, in TSN order, including abandoned chunks.
func (l *outboundTSNLedger) outstanding() iter.Seq[*chunkPayloadData] {
	return func(yield func(*chunkPayloadData) bool) {
		if l.retainedQueue == nil {
			return
		}

		for tsn := l.cumulativeAckTSN + 1; ; tsn++ {
			chunk, ok := l.retainedQueue.get(tsn)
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
	return l.cumulativeAckTSN
}

// advancedPeerAckPoint returns the advanced peer ack point.
func (l *outboundTSNLedger) advancedPeerAckPoint() uint32 {
	return l.advancedPeerAckTSN
}

// nextTSN returns the next outbound TSN to assign.
func (l *outboundTSNLedger) nextTSN() uint32 {
	return l.nextAssignTSN
}

// retained returns the retained chunk with the given TSN, if present.
func (l *outboundTSNLedger) retained(tsn uint32) (*chunkPayloadData, bool) {
	if l.retainedQueue == nil {
		return nil, false
	}

	return l.retainedQueue.get(tsn)
}

// retainedCount returns the number of retained chunks in the ledger.
func (l *outboundTSNLedger) retainedCount() int {
	if l.retainedQueue == nil {
		return 0
	}

	return l.retainedQueue.size()
}

// outstandingBytes returns the number of unacknowledged user data bytes
// retained in the ledger.
func (l *outboundTSNLedger) outstandingBytes() int {
	if l.retainedQueue == nil {
		return 0
	}

	return l.retainedQueue.getNumBytes()
}

// latestOutstanding returns the highest-TSN retained chunk that is not yet
// acknowledged, or nil if no unacknowledged chunk remains.
func (l *outboundTSNLedger) latestOutstanding() *chunkPayloadData {
	if l.retainedQueue == nil {
		return nil
	}

	return l.retainedQueue.latestOutstanding()
}
