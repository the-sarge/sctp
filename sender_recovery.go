// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"time"
)

// forwardTSN builds the largest contiguous prefix representable in the available
// chunk bytes. Restrict the advertised point without changing the ledger's
// advanced peer ack point, so a subsequent SACK can expose the remainder.
func (l *outboundTSNLedger) forwardTSN(budget int64, interleaved bool) (chunk, int64) {
	size := int64(chunkHeaderSize + newCumulativeTSNLength)
	budget = min(budget, math.MaxUint16)
	cum := l.cumulativeTSN()
	if budget < size || !sna32GT(l.advancedPeerAckPoint(), cum) {
		return nil, 0
	}

	entrySize := int64(forwardTSNStreamLength)
	if interleaved {
		entrySize = iForwardTSNEntryLength
	}
	point := cum
	streams := make(map[iForwardTSNStreamKey]uint32)
	for point != l.advancedPeerAckPoint() {
		data, ok := l.retained(point + 1)
		if !ok {
			break
		}
		if interleaved || !data.unordered {
			key := iForwardTSNStreamKey{identifier: data.streamIdentifier, unordered: data.unordered}
			previous, seen := streams[key]
			if !seen {
				if size+entrySize > budget {
					break
				}
				size += entrySize
			}
			if interleaved {
				if !seen || sna32LT(previous, data.messageIdentifier) {
					streams[key] = data.messageIdentifier
				}
			} else if !seen || sna16LT(uint16(previous), data.streamSequenceNumber) { //nolint:gosec // classic streams store 16-bit SSNs
				streams[key] = uint32(data.streamSequenceNumber)
			}
		}
		point++
	}
	if point == cum {
		return nil, 0
	}
	if interleaved {
		f := &chunkIForwardTSN{newCumulativeTSN: point}
		for key, mid := range streams {
			f.streams = append(f.streams, chunkIForwardTSNStream{identifier: key.identifier, unordered: key.unordered, messageIdentifier: mid})
		}
		return f, size
	}
	f := &chunkForwardTSN{newCumulativeTSN: point}
	for key, ssn := range streams {
		f.streams = append(f.streams, chunkForwardTSNStream{identifier: key.identifier, sequence: uint16(ssn)}) //nolint:gosec // classic entries hold SSNs
	}
	return f, size
}

// The input owns its SACK response until publication. Once deferred, the
// writer can carry it with DATA or the deadline can wake an idle writer.
func (a *Association) includeForwardReply(r *inboundPacketReplies, hasControl bool) {
	if r.forwardSince.IsZero() || !a.outboundTSNLedger.advanceAbandoned() {
		return
	}
	if len(r.heartbeats) == 0 && (!a.forwardDeferred || hasControl) {
		forward, size := a.outboundTSNLedger.forwardTSN(r.remaining, a.useIForwardTSN)
		if forward != nil {
			r.remaining -= size
			r.chunks = append(r.chunks, forward)
			a.forwardPublished()
			return
		}
	}
	a.deferForward(r.forwardSince)
}

func (a *Association) deferForward(since time.Time) {
	if !a.forwardDeferred {
		a.forwardDeferred = true
		a.timerMu.Lock()
		if !a.timersClosed {
			a.forwardDeadline = since.Add(200 * time.Millisecond)
		}
		a.timerMu.Unlock()
		a.pokeTimerLoop()
	}
}

func (a *Association) clearDeferredForward() {
	if !a.forwardDeferred {
		return
	}
	a.forwardDeferred = false
	a.timerMu.Lock()
	a.forwardDeadline = time.Time{}
	a.timerMu.Unlock()
	a.pokeTimerLoop()
}

func (a *Association) forwardPublished() {
	a.clearDeferredForward()
	a.willSendForwardTSN = false
	if r := a.inboundReplies; r != nil {
		r.forwardSince = time.Time{}
	}
	a.t3RTX.start(a.rtoMgr.getRTO())
}

// All three DATA send paths hand off groups already admitted by the DATA
// packer. Control can use spare space without changing DATA placement.
func (a *Association) marshalDataGroup(group []chunk) ([]byte, error) {
	if !a.forwardDeferred {
		return a.marshalPacket(a.createPacket(group))
	}
	remaining := int64(a.mtu) - packetHeaderSize
	for _, c := range group {
		data, ok := c.(*chunkPayloadData)
		if !ok {
			return a.marshalPacket(a.createPacket(group))
		}
		remaining -= int64(data.chunkSizeInPacket())
	}
	forward, _ := a.outboundTSNLedger.forwardTSN(remaining, a.useIForwardTSN)
	if forward == nil {
		return a.marshalPacket(a.createPacket(group))
	}
	raw, err := a.marshalPacket(a.createPacket(append([]chunk{forward}, group...)))
	if err == nil {
		a.forwardPublished()
	}
	return raw, err
}

// Record packet-owned recovery before any buffer-release callback can run.
// A subsequent acknowledgment updates the ledger while retaining the first
// deadline for any still-outstanding deferred send.
func (a *Association) recordSackForward(r *inboundPacketReplies, received time.Time) bool {
	bundled := r != nil && r.bundled
	if (!bundled && !a.forwardDeferred) || !a.partialReliabilityEnabled() {
		return false
	}
	if !a.outboundTSNLedger.advanceAbandoned() {
		a.clearDeferredForward()
		a.willSendForwardTSN = false
		if bundled {
			r.forwardSince = time.Time{}
		}
	} else if bundled && r.forwardSince.IsZero() {
		r.forwardSince = received
	}
	return true
}

// A selected chunk may outlive the response that requested retransmission.
// Once that response ships, retain only whether it used the control packet.
type retransmissionOrigin struct {
	input       *inboundPacketReplies
	sentControl bool
}

func (a *Association) tagRetransmission(data *chunkPayloadData, r *inboundPacketReplies) {
	if r == nil || !r.bundled || !a.partialReliabilityEnabled() || data.retransmit || data.retransmissionOrigin != nil {
		return
	}
	if r.writerOrigin == nil {
		r.writerOrigin = &retransmissionOrigin{input: r}
	}
	data.retransmissionOrigin = r.writerOrigin
}

func (p *packet) finishWriterRecovery(a *Association) {
	r := p.pendingRecovery
	if r == nil {
		return
	}
	p.pendingRecovery = nil
	r.finish(a, p)
	r.writerOrigin.input = nil
	r.writerOrigin.sentControl = len(p.chunks) > 0 || len(r.heartbeats) > 0
}

func (a *Association) finishRetransmission(data *chunkPayloadData, now time.Time) {
	if data.abandoned() {
		a.attributeAbandonment(data, now)
	}
	data.retransmissionOrigin = nil
}

// True means the input accounted for this selection. Independently selected
// DATA retains the ordinary writer/T3 scheduling path.
func (a *Association) attributeAbandonment(data *chunkPayloadData, now time.Time) bool {
	origin := data.retransmissionOrigin
	data.retransmissionOrigin = nil
	if origin == nil {
		return false
	}
	before := a.outboundTSNLedger.advancedPeerAckPoint()
	if !a.outboundTSNLedger.advanceAbandoned() || before == a.outboundTSNLedger.advancedPeerAckPoint() {
		return true
	}
	if r := origin.input; r != nil {
		if r.forwardSince.IsZero() {
			r.forwardSince = now
		}
	} else if origin.sentControl {
		a.deferForward(now)
	} else {
		a.willSendForwardTSN = true
	}
	return true
}
