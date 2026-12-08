// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"time"
)

type forwardPrefix struct {
	chunk      chunk
	size       int64
	point      uint32
	awaitsData bool
}

// forwardTSN builds the largest contiguous prefix representable in the available
// chunk bytes. Restrict the advertised point without changing the ledger's
// advanced peer ack point, so a subsequent SACK can expose the remainder.
func (l *outboundTSNLedger) forwardTSN(budget int64, interleaved bool, target uint32) forwardPrefix {
	size := int64(chunkHeaderSize + newCumulativeTSNLength)
	budget = min(budget, math.MaxUint16)
	cum := l.cumulativeTSN()
	if budget < size || !sna32GT(target, cum) {
		return forwardPrefix{}
	}

	entrySize := int64(forwardTSNStreamLength)
	if interleaved {
		entrySize = iForwardTSNEntryLength
	}
	point := cum
	streams := make(map[iForwardTSNStreamKey]uint32)
	prefix := forwardPrefix{point: cum}
	for point != target {
		data, ok := l.retained(point + 1)
		if !ok {
			break
		}
		needsEntry := interleaved || !data.unordered
		key := iForwardTSNStreamKey{identifier: data.streamIdentifier, unordered: data.unordered}
		previous, seen := streams[key]
		if needsEntry && !seen && size+entrySize > budget {
			break
		}
		if data.messageHead()._pendingWire > 0 {
			prefix.awaitsData = true
			break
		}
		if needsEntry {
			if !seen {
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
		return prefix
	}
	prefix.size, prefix.point = size, point
	if interleaved {
		f := &chunkIForwardTSN{newCumulativeTSN: point}
		for key, mid := range streams {
			f.streams = append(f.streams, chunkIForwardTSNStream{identifier: key.identifier, unordered: key.unordered, messageIdentifier: mid})
		}
		prefix.chunk = f
		return prefix
	}
	f := &chunkForwardTSN{newCumulativeTSN: point}
	for key, ssn := range streams {
		f.streams = append(f.streams, chunkForwardTSNStream{identifier: key.identifier, sequence: uint16(ssn)}) //nolint:gosec // classic entries hold SSNs
	}
	prefix.chunk = f
	return prefix
}

// The first TSN determines whether a mandatory reply can carry any advance.
func (l *outboundTSNLedger) firstForwardFits(budget int64, interleaved bool) bool {
	first, ok := l.retained(l.cumulativeTSN() + 1)
	if !ok {
		return false
	}
	size := int64(chunkHeaderSize + newCumulativeTSNLength)
	switch {
	case interleaved:
		size += iForwardTSNEntryLength
	case !first.unordered:
		size += forwardTSNStreamLength
	}
	return size <= budget
}

// A request authorizes a cumulative target. Its floor excludes anything a
// previous packet already advertised for this request, even before its SACK.
type forwardObligation struct {
	since  time.Time
	target uint32
	floor  uint32
}

func (o *forwardObligation) pending() bool { return !o.since.IsZero() }

func (o *forwardObligation) add(other forwardObligation) {
	if !o.pending() {
		*o = other
		return
	}
	if other.since.Before(o.since) {
		o.since = other.since
	}
	if sna32GT(other.target, o.target) {
		o.target = other.target
	}
	if sna32GT(other.floor, o.floor) {
		o.floor = other.floor
	}
}

func (o *forwardObligation) retire(point uint32) {
	if o.pending() && sna32GT(point, o.floor) {
		o.floor = point
		if sna32GTE(point, o.target) {
			*o = forwardObligation{}
		}
	}
}

func (a *Association) currentForward(since time.Time) forwardObligation {
	return forwardObligation{since: since, target: a.outboundTSNLedger.advancedPeerAckPoint(), floor: a.outboundTSNLedger.cumulativeTSN()}
}

const forwardDelay = 200 * time.Millisecond

func (a *Association) includeForwardReply(r *inboundPacketReplies, hasControl bool, published *uint32) {
	request := r.forward
	request.retire(*published)
	if !request.pending() {
		return
	}
	if len(r.heartbeats) == 0 && (!a.deferredForward.pending() || hasControl) {
		prefix := a.outboundTSNLedger.forwardTSN(r.remaining, a.useIForwardTSN, request.target)
		if prefix.chunk != nil && sna32GT(prefix.point, request.floor) {
			r.remaining -= prefix.size
			r.chunks = append(r.chunks, prefix.chunk)
			a.forwardPublished(prefix.point, published)
			if !prefix.awaitsData {
				return
			}
			request.retire(prefix.point)
		}
	}
	a.deferForward(request)
}

func (a *Association) deferForward(request forwardObligation) {
	previous := a.deferredForward.since
	a.deferredForward.add(request)
	if !previous.Equal(a.deferredForward.since) {
		a.timerMu.Lock()
		if !a.timersClosed {
			a.forwardDeadline = a.deferredForward.since.Add(forwardDelay)
		}
		a.timerMu.Unlock()
		a.pokeTimerLoop()
	}
}

func (a *Association) clearDeferredForward() {
	a.deferredForward = forwardObligation{}
	a.timerMu.Lock()
	a.forwardDeadline = time.Time{}
	a.timerMu.Unlock()
	a.pokeTimerLoop()
}

func (a *Association) retireForward(point uint32) {
	if a.deferredForward.pending() {
		a.deferredForward.retire(point)
		if !a.deferredForward.pending() {
			a.clearDeferredForward()
		}
	}
	if a.willSendForwardTSN && sna32GTE(point, a.immediateForwardTarget) {
		a.willSendForwardTSN = false
	}
	if r := a.inboundReplies; r != nil {
		r.forward.retire(point)
	}
}

func (a *Association) scheduleForward(target uint32) {
	if !a.willSendForwardTSN || sna32GT(target, a.immediateForwardTarget) {
		a.immediateForwardTarget = target
	}
	a.willSendForwardTSN = true
}

func (a *Association) forwardPublished(point uint32, published *uint32) {
	*published = point
	a.retireForward(point)
	a.t3RTX.start(a.rtoMgr.getRTO())
}

// marshalSelectedData emits already-packed groups in wire order. A group
// becomes eligible to be skipped only after its own serialization attempt.
func (a *Association) marshalSelectedData(rawPackets [][]byte, groups [][]chunk, published *uint32) [][]byte {
	request := a.deferredForward
	due := request.pending() && !time.Now().Before(request.since.Add(forwardDelay))
	if due {
		a.clearDeferredForward()
	}
	for _, group := range groups {
		raw, err := a.marshalDataGroup(group, &request, due, published)
		for _, c := range group {
			if d, ok := c.(*chunkPayloadData); ok && d.messageHead()._pendingWire > 0 {
				d.messageHead()._pendingWire--
			}
		}
		if err != nil {
			a.log.Warnf("[%s] failed to serialize selected outbound packet: %v", a.name, err)
			continue
		}
		rawPackets = append(rawPackets, raw)
	}
	if due && request.pending() {
		prefix := a.deferredPrefix(request, int64(a.mtu)-packetHeaderSize, true)
		if prefix.chunk != nil && sna32GT(prefix.point, *published) {
			a.scheduleForward(prefix.point)
		}
	}
	return rawPackets
}

// At the deadline the carrier must hold the largest safe standalone advance.
// A final DATA attempt can make that advance available later in this batch.
func (a *Association) deferredPrefix(request forwardObligation, room int64, due bool) forwardPrefix {
	budget := room
	if due {
		budget = int64(a.mtu) - packetHeaderSize
	}
	prefix := a.outboundTSNLedger.forwardTSN(budget, a.useIForwardTSN, request.target)
	if prefix.chunk == nil || !sna32GT(prefix.point, request.floor) || prefix.size > room || (due && prefix.awaitsData) {
		return forwardPrefix{}
	}
	return prefix
}

// Only DATA-only groups can carry the deferred forward. The first eligible
// group consumes this batch's choice after successful serialization.
func (a *Association) marshalDataGroup(group []chunk, request *forwardObligation, due bool, published *uint32) ([]byte, error) {
	if !request.pending() {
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
	prefix := a.deferredPrefix(*request, remaining, due)
	if prefix.chunk == nil || !sna32GT(prefix.point, *published) {
		return a.marshalPacket(a.createPacket(group))
	}
	raw, err := a.marshalPacket(a.createPacket(append([]chunk{prefix.chunk}, group...)))
	if err == nil {
		a.forwardPublished(prefix.point, published)
		*request = forwardObligation{}
	}
	return raw, err
}

// A repeated standalone SACK can arrive before the writer has visited an
// incompatible reply. Update that queued request in its original position.
func (a *Association) queuedFallback() *forwardObligation {
	cum := a.outboundTSNLedger.cumulativeTSN()
	fallback := func(p *packet) *forwardObligation {
		if p == nil || p.pendingRecovery == nil {
			return nil
		}
		r := p.pendingRecovery
		if r.forward.pending() && sna32GT(r.forward.target, cum) && (len(r.heartbeats) > 0 || !a.outboundTSNLedger.firstForwardFits(r.remaining, a.useIForwardTSN)) {
			return &r.forward
		}
		return nil
	}
	for _, reply := range a.closingReplies {
		if request := fallback(reply.control); request != nil {
			return request
		}
	}
	for _, p := range a.controlQueue.queue {
		if request := fallback(p); request != nil {
			return request
		}
	}
	return nil
}

// Record packet-owned recovery before any buffer-release callback can run.
// A subsequent acknowledgment updates the ledger while retaining the first
// deadline for any still-outstanding deferred send.
func (a *Association) recordSackForward(r *inboundPacketReplies, received time.Time) bool {
	a.retireForward(a.outboundTSNLedger.cumulativeTSN())
	bundled := r != nil && r.bundled
	if !a.partialReliabilityEnabled() {
		return false
	}
	var queued *forwardObligation
	if !bundled && !a.deferredForward.pending() {
		queued = a.queuedFallback()
		if queued == nil {
			return false
		}
	}
	if a.outboundTSNLedger.advanceAbandoned() {
		request := a.currentForward(received)
		switch {
		case bundled:
			r.forward.add(request)
		case queued != nil:
			queued.add(request)
		default:
			a.deferForward(request)
		}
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
	if data.retransmit || (a.willRetransmitFast && data.retransmissionOrigin != nil) {
		return
	}
	data.retransmissionOrigin = nil
	if r == nil || !r.bundled || !a.partialReliabilityEnabled() {
		return
	}
	if r.writerOrigin == nil {
		r.writerOrigin = &retransmissionOrigin{input: r}
	}
	data.retransmissionOrigin = r.writerOrigin
}

func (p *packet) finishWriterRecovery(a *Association, published *uint32) {
	r := p.pendingRecovery
	if r == nil {
		return
	}
	p.pendingRecovery = nil
	a.includeForwardReply(r, len(p.chunks) > 0 || len(r.diagnostics) > 0, published)
	p.chunks = append(p.chunks, r.chunks...)
	r.chunks = nil
	r.appendDiagnostics(p)
	if r.writerOrigin != nil {
		r.writerOrigin.input = nil
		r.writerOrigin.sentControl = len(p.chunks) > 0 || len(r.heartbeats) > 0
	}
}

// An independently expired message may release an older sendable prefix.
// Each outstanding reply reserves the range above its floor through its
// target. Leave any independently scheduled T3 request intact.
func (a *Association) scheduleIndependentExpiry() {
	ledger := &a.outboundTSNLedger
	if !ledger.advanceAbandoned() {
		return
	}
	cum := ledger.cumulativeTSN()
	target := ledger.advancedPeerAckPoint()
	reserve := func(o forwardObligation) {
		if o.pending() && sna32GT(o.target, cum) && sna32GT(target, o.floor) {
			target = o.floor
		}
	}
	if r := a.inboundReplies; r != nil {
		reserve(r.forward)
	}
	for _, p := range a.controlQueue.queue {
		if r := p.pendingRecovery; r != nil {
			reserve(r.forward)
		}
	}
	for _, reply := range a.closingReplies {
		if p := reply.control; p != nil && p.pendingRecovery != nil {
			reserve(p.pendingRecovery.forward)
		}
	}
	reserve(a.deferredForward)
	if sna32GT(target, cum) {
		a.scheduleForward(target)
	}
}

func (a *Association) finishRetransmission(data *chunkPayloadData, now time.Time) {
	if data.abandoned() {
		a.attributeAbandonment(data, now)
	}
	data.retransmissionOrigin = nil
}

// Attribute a newly opened prefix to the input that requested the retransmission.
func (a *Association) attributeAbandonment(data *chunkPayloadData, now time.Time) {
	origin := data.retransmissionOrigin
	data.retransmissionOrigin = nil
	before := a.outboundTSNLedger.advancedPeerAckPoint()
	if !a.outboundTSNLedger.advanceAbandoned() || before == a.outboundTSNLedger.advancedPeerAckPoint() {
		return
	}
	if origin == nil {
		return
	}
	if r := origin.input; r != nil {
		r.forward.add(a.currentForward(now))
	} else if origin.sentControl {
		a.deferForward(a.currentForward(now))
	} else {
		a.scheduleForward(a.outboundTSNLedger.advancedPeerAckPoint())
	}
}

// Decide after loss processing so a third gap report has registered its
// retransmission before application code can block the receive loop.
func (a *Association) deliverAckCallbacks(result acknowledgementResult) {
	r := result.input
	if r.forward.pending() || a.hasPendingRecoverySelection(r) {
		r.callbacks = append(r.callbacks, result.callbacks...)
		return
	}
	a.lock.Unlock()
	defer a.lock.Lock()
	for _, notify := range result.callbacks {
		notify()
	}
}

// A callback can change reliability while the receive loop is unlocked.
// Base its ordering on pending input work, including subsequent SACKs.
func (a *Association) hasPendingRecoverySelection(r *inboundPacketReplies) bool {
	if r.writerOrigin == nil && r.remainingSACKs == 0 {
		return false
	}
	for data := range a.outboundTSNLedger.outstanding() {
		if r.writerOrigin != nil && data.retransmissionOrigin == r.writerOrigin && (data.retransmit || a.willRetransmitFast) {
			return true
		}
		if r.remainingSACKs > 0 && (data.abandoned() || (data.stream != nil && data.payloadType != PayloadTypeWebRTCDCEP)) {
			return true
		}
	}
	return false
}
