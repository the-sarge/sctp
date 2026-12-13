// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"fmt"
	"math"
	"strings"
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
	queued bool
	serial uint64
	point  uint32
}

// forwardSelection lives only for one fit under the association lock.
// Each key selects the retained fragment with the greatest SSN or MID.
type forwardSelection struct {
	point   uint32
	size    int64
	entries map[iForwardTSNStreamKey]*chunkPayloadData
}

func (a *Association) fitForward(target uint32, budget int64) forwardSelection {
	budget = min(budget, math.MaxUint16)
	size := int64(chunkHeaderSize + newCumulativeTSNLength)
	cum := a.outboundTSNLedger.cumulativeTSN()
	fit := forwardSelection{point: cum}
	if size > budget || !sna32GT(target, cum) {
		return fit
	}
	entrySize := int64(forwardTSNStreamLength)
	if a.useIForwardTSN {
		entrySize = iForwardTSNEntryLength
	}
	fit.entries = make(map[iForwardTSNStreamKey]*chunkPayloadData)
	for fit.point != target {
		data, ok := a.outboundTSNLedger.retained(fit.point + 1)
		if !ok {
			break
		}
		// RFC 3758: unordered DATA advances the TSN without an SSN entry.
		if a.useIForwardTSN || !data.unordered {
			key := iForwardTSNStreamKey{identifier: data.streamIdentifier, unordered: data.unordered}
			prev := fit.entries[key]
			switch {
			case prev == nil:
				if size+entrySize > budget {
					return fit
				}
				size += entrySize
				fit.entries[key] = data
			case a.useIForwardTSN:
				if sna32LT(prev.messageIdentifier, data.messageIdentifier) {
					fit.entries[key] = data
				}
			case sna16LT(prev.streamSequenceNumber, data.streamSequenceNumber):
				fit.entries[key] = data
			}
		}
		fit.point++
		fit.size = size
	}
	return fit
}

func (a *Association) forwardLimit(target uint32, budget int64) (uint32, int64) {
	fit := a.fitForward(target, budget)
	return fit.point, fit.size
}

func (a *Association) forwardPrefix(target uint32, budget int64) (chunk, uint32, int64) {
	fit := a.fitForward(target, budget)
	if fit.size == 0 {
		return nil, fit.point, 0
	}
	if a.useIForwardTSN {
		streams := make([]chunkIForwardTSNStream, 0, len(fit.entries))
		for _, unordered := range []bool{false, true} {
			for key, data := range fit.entries {
				if key.unordered == unordered {
					streams = append(streams, chunkIForwardTSNStream{
						identifier: key.identifier, unordered: unordered, messageIdentifier: data.messageIdentifier,
					})
				}
			}
		}
		return &chunkIForwardTSN{newCumulativeTSN: fit.point, streams: streams}, fit.point, fit.size
	}

	streams := make([]chunkForwardTSNStream, 0, len(fit.entries))
	var streamStr strings.Builder
	for key, data := range fit.entries {
		fmt.Fprintf(&streamStr, "(si=%d ssn=%d)", key.identifier, data.streamSequenceNumber)
		streams = append(streams, chunkForwardTSNStream{identifier: key.identifier, sequence: data.streamSequenceNumber})
	}
	a.log.Tracef(
		"[%s] building fwdtsn: newCumulativeTSN=%d cumTSN=%d - %s",
		a.name, fit.point, a.outboundTSNLedger.cumulativeTSN(), streamStr.String(),
	)
	return &chunkForwardTSN{newCumulativeTSN: fit.point, streams: streams}, fit.point, fit.size
}

func (a *Association) forwardPublished(point uint32) {
	a.publishedForward.serial++
	a.publishedForward.point = point
	if a.willSendForwardTSN && !a.canForwardBeyond(a.immediateForwardTarget, point) {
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
		a.forwardPublished(point)
	}
	return raw, err
}

// canForwardBeyond reports whether a standalone forward can cover more than
// the already published wire point without waiting for a cumulative ACK.
func (a *Association) canForwardBeyond(target, point uint32) bool {
	limit, _ := a.forwardLimit(target, int64(a.mtu)-packetHeaderSize)
	return sna32GT(limit, point)
}

// A SACK or a bundled input takes this snapshot before the writer can drain
// queued replies or publish an independently scheduled forward.
type forwardSnapshot struct {
	serial uint64
	point  uint32
}

func (a *Association) snapshotForward() forwardSnapshot {
	if a.publishedForward.serial == 0 {
		return forwardSnapshot{}
	}
	point := a.outboundTSNLedger.cumulativeTSN()
	if a.publishedForward.queued && sna32GT(a.publishedForward.point, point) {
		point = a.publishedForward.point
	}
	return forwardSnapshot{serial: a.publishedForward.serial, point: point}
}

func (a *Association) forwardCoverage(snapshot forwardSnapshot) uint32 {
	point := a.outboundTSNLedger.cumulativeTSN()
	if snapshot.serial != 0 && sna32GT(snapshot.point, point) {
		point = snapshot.point
	}
	if a.publishedForward.serial != snapshot.serial && sna32GT(a.publishedForward.point, point) {
		return a.publishedForward.point
	}
	return point
}
