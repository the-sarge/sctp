// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// A stream reset result contains one RSN and one result code.
const resetResponseSize = chunkHeaderSize + paramHeaderLength + 8

func (a *Association) reservePerformedReset(rsn uint32) (*packet, bool) {
	r := a.inboundReplies
	if r == nil {
		return a.replyToReset(rsn, reconfigResultSuccessPerformed), true
	}
	return nil, !a.willSendAbort && r.reserveReset(rsn)
}

func (r *inboundPacketReplies) reserveReset(rsn uint32) bool {
	if r.remaining < resetResponseSize {
		return false
	}
	r.remaining -= resetResponseSize
	r.include(rsn)
	r.chunks = append(r.chunks, &chunkReconfig{paramA: &paramReconfigResponse{
		reconfigResponseSequenceNumber: rsn, result: reconfigResultSuccessPerformed,
	}})

	return true
}

// The receive loop reserves space for performed resets before notifying streams.
// At packet completion, other reset responses and invalid-stream diagnostics use
// the remaining space. The writer only sees the finished packet.
type inboundPacketReplies struct {
	writerOrigin          *retransmissionOrigin
	forward               forwardObligation
	callbacks             []func()
	closing               bool
	holdHeartbeat         bool
	remainingSACKs        int
	heartbeats            []*packet
	finalDataAcknowledged bool
	actions               []inboundResetAction
	completing            bool
	detached              []*Stream
	previousTSN           uint32
	remaining             int64
	bundled               bool
	shutdown              chunk
	cookieReply           *packet
	included              map[uint32]bool
	chunks                []chunk
	otherResets           []*paramReconfigResponse
	diagnostics           []*chunkError
}

type inboundResetAction struct {
	received chunk
	state    uint32
	rsn      uint32
	request  *paramOutgoingResetRequest // nil for a previously performed result
}

func (r *inboundPacketReplies) deferReceiveChunk(c chunk, state uint32) bool {
	if r == nil || r.completing || len(r.actions) == 0 {
		return false
	}
	r.actions = append(r.actions, inboundResetAction{received: c, state: state})
	return true
}

func (r *inboundPacketReplies) stageReset(rsn uint32, req *paramOutgoingResetRequest) {
	if r.included[rsn] {
		return
	}
	r.include(rsn)
	r.actions = append(r.actions, inboundResetAction{rsn: rsn, request: req})
}

func (r *inboundPacketReplies) include(rsn uint32) {
	if r.included == nil {
		r.included = make(map[uint32]bool)
	}
	r.included[rsn] = true
}

func (r *inboundPacketReplies) publish(a *Association, p *packet) {
	for _, result := range r.otherResets {
		rsn := result.reconfigResponseSequenceNumber
		if r.remaining >= resetResponseSize && !r.included[rsn] {
			r.remaining -= resetResponseSize
			r.include(rsn)
			r.chunks = append(r.chunks, &chunkReconfig{paramA: result})
		}
	}
	p.chunks = append(p.chunks, r.chunks...)
	r.chunks = nil
	if r.forward.pending() && a.outboundTSNLedger.advanceAbandoned() {
		r.forward.add(a.currentForward(r.forward.since))
		if len(r.heartbeats) > 0 || !a.outboundTSNLedger.firstForwardFits(r.remaining, a.useIForwardTSN) {
			a.deferForward(r.forward)
		}
	}
	if r.writerOrigin != nil || r.forward.pending() {
		p.pendingRecovery = r
		a.hasWriterReplies = a.hasWriterReplies || r.writerOrigin != nil
		return
	}
	r.finish(a, p)
}

func (r *inboundPacketReplies) finish(a *Association, p *packet) {
	a.includeForwardReply(r, len(p.chunks) > 0 || len(r.diagnostics) > 0)
	p.chunks = append(p.chunks, r.chunks...)
	r.chunks = nil
	// Each Invalid Stream Identifier ERROR has one eight-byte cause.

	for _, c := range r.diagnostics {
		wire, err := c.marshal()
		if err != nil {
			continue
		}
		diagnosticSize := int64(len(wire) + getPadding(len(wire)))
		if r.remaining < diagnosticSize {
			continue
		}
		r.remaining -= diagnosticSize
		p.chunks = append(p.chunks, c)
	}
}

func (r *inboundPacketReplies) notifyBufferReleased() {
	if r != nil {
		for _, notify := range r.callbacks {
			notify()
		}
	}
}
