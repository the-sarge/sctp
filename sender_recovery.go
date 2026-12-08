// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"time"
)

const forwardDelay = 200 * time.Millisecond

// A deferred sender request carries no reference to the input or its replies.
type forwardRequest struct {
	target   uint32
	deadline time.Time
}

// Independent T3 or writer recovery can publish while a packet is open.
type forwardPublication struct {
	serial uint64
	point  uint32
}

// forwardLimit sizes the contiguous prefix before encoding its stream entries.
// A stream already represented in the prefix consumes no additional space.
func (a *Association) forwardLimit(target uint32, budget int64) (uint32, int64) {
	budget = min(budget, math.MaxUint16)
	size := int64(chunkHeaderSize + newCumulativeTSNLength)
	cum := a.outboundTSNLedger.cumulativeTSN()
	point := cum
	if size > budget || !sna32GT(target, cum) {
		return cum, 0
	}
	entrySize := int64(forwardTSNStreamLength)
	if a.useIForwardTSN {
		entrySize = iForwardTSNEntryLength
	}
	seen := make(map[iForwardTSNStreamKey]bool)
	for point != target {
		data, ok := a.outboundTSNLedger.retained(point + 1)
		if !ok {
			break
		}
		key := iForwardTSNStreamKey{identifier: data.streamIdentifier, unordered: data.unordered}
		if (a.useIForwardTSN || !key.unordered) && !seen[key] {
			if size+entrySize > budget {
				break
			}
			size += entrySize
			seen[key] = true
		}
		point++
	}
	return point, size
}

func (a *Association) forwardPrefix(target uint32, budget int64) (chunk, uint32, int64) {
	point, size := a.forwardLimit(target, budget)
	if point == a.outboundTSNLedger.cumulativeTSN() {
		return nil, point, 0
	}
	if a.useIForwardTSN {
		return a.createIForwardTSN(point), point, size
	}
	return a.createForwardTSN(point), point, size
}

func (a *Association) forwardPublished(point, target uint32) {
	a.publishedForward.serial++
	a.publishedForward.point = point
	if a.willSendForwardTSN && !sna32GT(a.immediateForwardTarget, target) {
		a.willSendForwardTSN = false
	}
	if a.forwardPending() {
		// Keep the original deadline if a standalone packet can still advance
		// beyond the shortened prefix we just published.
		if !sna32GT(a.deferredForward.target, point) || !a.canForwardBeyond(a.deferredForward.target, point) {
			a.clearDeferredForward()
		}
	}
	a.t3RTX.start(a.rtoMgr.getRTO())
}

func (a *Association) forwardPending() bool {
	if a.deferredForward.deadline.IsZero() {
		return false
	}
	if !sna32GT(a.deferredForward.target, a.outboundTSNLedger.cumulativeTSN()) {
		a.clearDeferredForward()
		return false
	}
	return true
}

func (a *Association) clearDeferredForward() {
	if a.deferredForward.deadline.IsZero() {
		return
	}
	a.deferredForward = forwardRequest{}
	a.timerMu.Lock()
	a.forwardDeadline = time.Time{}
	a.timerMu.Unlock()
	a.pokeTimerLoop()
}

func (a *Association) deferForward(target uint32, deadline time.Time) {
	if a.forwardPending() && !deadline.Before(a.deferredForward.deadline) {
		a.deferredForward.target = target
		return
	}
	a.deferredForward = forwardRequest{target: target, deadline: deadline}
	a.timerMu.Lock()
	if !a.timersClosed {
		a.forwardDeadline = deadline
	}
	a.timerMu.Unlock()
	a.pokeTimerLoop()
}

// marshalDataWithForward uses spare space after the normal DATA selection.
// The sender deadline and independently scheduled retransmissions also run
// when the writer has no DATA to send.
func (a *Association) marshalDataWithForward(group []chunk) ([]byte, error) {
	p := a.createPacket(group)
	if !a.forwardPending() {
		return a.marshalPacket(p)
	}
	room := int64(a.mtu) - packetHeaderSize
	for _, c := range group {
		data, ok := c.(*chunkPayloadData)
		if !ok {
			return a.marshalPacket(p)
		}
		room -= int64(data.chunkSizeInPacket())
	}
	fwd, point, _ := a.forwardPrefix(a.deferredForward.target, room)
	if fwd == nil || point != a.deferredForward.target {
		return a.marshalPacket(p)
	}
	p.chunks = append([]chunk{fwd}, group...)
	raw, err := a.marshalPacket(p)
	if err == nil {
		a.forwardPublished(point, a.deferredForward.target)
	}
	return raw, err
}

// canForwardBeyond reports whether a standalone forward can cover more than
// the already published wire point without waiting for a cumulative ACK.
func (a *Association) canForwardBeyond(target, point uint32) bool {
	limit, _ := a.forwardLimit(target, int64(a.mtu)-packetHeaderSize)
	return sna32GT(limit, point)
}

// queuedForwardPoint is the greatest advance still waiting for the writer.
// A bundled input snapshots this point before the writer can drain those
// immutable replies between chunks.
func (a *Association) queuedForwardPoint() uint32 {
	point := a.outboundTSNLedger.cumulativeTSN()
	if a.publishedForward.serial == 0 {
		return point
	}
	for _, p := range a.controlQueue.queue {
		point = packetForwardPoint(p, point)
	}
	for _, reply := range a.closingReplies {
		if reply.control != nil {
			point = packetForwardPoint(reply.control, point)
		}
	}
	return point
}

func packetForwardPoint(p *packet, point uint32) uint32 {
	for _, c := range p.chunks {
		var next uint32
		switch f := c.(type) {
		case *chunkForwardTSN:
			next = f.newCumulativeTSN
		case *chunkIForwardTSN:
			next = f.newCumulativeTSN
		default:
			continue
		}
		if sna32GT(next, point) {
			point = next
		}
	}
	return point
}
