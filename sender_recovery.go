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

// forwardPrefix sizes the contiguous prefix before encoding its stream entries.
// A stream already represented in the prefix consumes no additional space.
func (a *Association) forwardPrefix(target uint32, budget int64) (chunk, uint32, int64) {
	budget = min(budget, math.MaxUint16)
	size := int64(chunkHeaderSize + newCumulativeTSNLength)
	cum := a.outboundTSNLedger.cumulativeTSN()
	point := cum
	if size > budget || !sna32GT(target, cum) {
		return nil, cum, 0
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
	if point == cum {
		return nil, cum, 0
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
	if a.forwardPending() && !sna32GT(a.deferredForward.target, target) {
		a.clearDeferredForward()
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
