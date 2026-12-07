// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// closingReply captures one completed input. The association lock protects
// both publication and the writer's decision to retire an obsolete SHUTDOWN.
type closingReply struct {
	sack     *packet
	control  *packet
	shutdown chunk
	checksum bool
}

func (a *Association) gatherClosingReplies() [][]byte {
	var raw [][]byte
	// A timer may have made a newer SACK due since publication. It can
	// precede shutdown once all earlier SACK snapshots have been emitted.
	lastSnapshot := -1
	if a.ackState == ackStateImmediate {
		for i := len(a.closingReplies) - 1; i >= 0; i-- {
			if a.closingReplies[i].sack != nil {
				lastSnapshot = i
				break
			}
		}
	}
	for i, reply := range a.closingReplies {
		if reply.sack != nil {
			wire, err := a.marshalPacket(reply.sack)
			if err == nil {
				raw = append(raw, wire)
				a.stats.incSACKsSent()
			}
		}
		p := reply.control
		if _, ok := reply.shutdown.(*chunkShutdown); ok && a.getState() != shutdownSent {
			p.chunks = p.chunks[1:]
			reply.shutdown = nil
		}
		if len(p.chunks) == 0 {
			continue
		}
		if reply.shutdown != nil && i >= lastSnapshot {
			raw = a.gatherOutboundSackPackets(raw)
		}
		wire, err := p.marshal(reply.checksum || p.verificationTag != a.peerVerificationTag || !a.sendZeroChecksum)
		if err == nil {
			raw = append(raw, wire)
			if reply.shutdown != nil {
				switch reply.shutdown.(type) {
				case *chunkShutdown:
					a.willSendShutdown = false
				case *chunkShutdownAck:
					a.willSendShutdownAck = false
				}
				a.t2Shutdown.stop()
				a.t2Shutdown.start(a.rtoMgr.getRTO())
			}
		}
	}
	a.closingReplies = nil

	return raw
}

func newInboundReplies(pkt *packet, state, mtu uint32) *inboundPacketReplies {
	r := &inboundPacketReplies{remaining: int64(mtu) - packetHeaderSize, bundled: len(pkt.chunks) > 1}

	r.closing = isClosingState(state)
	for _, c := range pkt.chunks {
		if _, ok := c.(*chunkShutdown); ok {
			r.closing = true
		}
	}
	return r
}

func (a *Association) requestClosingChunk(c chunk) {
	if r := a.inboundReplies; r != nil {
		r.shutdown = c
		return
	}
	switch c.(type) {
	case *chunkShutdown:
		a.willSendShutdown = true
	case *chunkShutdownAck:
		a.willSendShutdownAck = true
	}
}

func (a *Association) publishClosingReply(r *inboundPacketReplies) bool {
	if r.shutdown == nil && r.cookieReply == nil && len(r.heartbeats) == 0 && len(r.actions) == 0 {
		return false
	}
	reply := closingReply{control: a.createPacket(nil), shutdown: r.shutdown}
	if r.cookieReply != nil {
		reply.control = r.cookieReply
		reply.checksum = true
		encoded, err := reply.control.chunks[0].marshal()
		if err != nil {
			a.log.Warnf("cannot encode closing cookie response: %v", err)
			return true
		}
		r.remaining -= int64(len(encoded) + getPadding(len(encoded)))
	}
	if r.shutdown != nil {
		a.willSendShutdown = false
		a.willSendShutdownAck = false
		if _, ok := r.shutdown.(*chunkShutdown); ok {
			r.remaining -= 4
		}
		r.remaining -= chunkHeaderSize
		reply.control.chunks = append([]chunk{r.shutdown}, reply.control.chunks...)
	}
	var committedResets, overflow *packet
	// Only an initial closing exchange gives a mandatory echo precedence over resets.
	_, shutdown := r.shutdown.(*chunkShutdown)
	_, shutdownAck := r.shutdown.(*chunkShutdownAck)
	mandatory := (shutdown && r.finalDataAcknowledged) || shutdownAck
	if mandatory && len(r.heartbeats) > 0 {
		heartbeat := r.heartbeats[0]
		r.heartbeats = r.heartbeats[1:]
		if !r.fitHeartbeat(reply.control, heartbeat) {
			wire, err := heartbeat.marshal(true)
			if err == nil && len(wire) <= int(a.mtu) {
				echoSize := int64(len(wire) - packetHeaderSize)
				// Before the local shutdown request, these results were already
				// reserved and their resets performed. Move them only if doing so
				// keeps the initial SHUTDOWN and its mandatory echo together.
				committedSize := int64(len(r.chunks)) * resetResponseSize
				if shutdown && r.finalDataAcknowledged && committedSize > 0 && echoSize <= r.remaining+committedSize {
					committedResets = a.createPacket(r.chunks)
					r.chunks = nil
					r.remaining += committedSize - echoSize
					reply.control.chunks = append(reply.control.chunks, heartbeat.chunks[0])
				} else {
					overflow = heartbeat
				}
			}
		}
	}
	r.completing = true
	a.inboundReplies = r
	for _, action := range r.actions {
		switch c := action.received.(type) {
		case *chunkPayloadData:
			a.receiveData(c, action.state)
		case *chunkForwardTSN:
			a.handleForwardTSN(c)
		case *chunkIForwardTSN:
			a.handleIForwardTSN(c)
		case nil:
			if r.reserveReset(action.rsn) && action.request != nil {
				r.detached = append(r.detached, a.applyInboundReset(action.request)...)
			}
		}
		if a.willSendAbort {
			break
		}
	}
	a.inboundReplies = nil
	if a.willSendAbort {
		return true
	}
	if c, ok := r.shutdown.(*chunkShutdown); ok {
		c.cumulativeTSNAck = a.peerLastTSN()
	}
	for _, heartbeat := range r.heartbeats {
		r.fitHeartbeat(reply.control, heartbeat)
	}
	reply.control.chunks = append(reply.control.chunks, r.finish()...)
	if a.immediateAckTriggered || a.ackState == ackStateImmediate {
		reply.sack = a.createPacket([]chunk{a.createSelectiveAckChunk()})
		a.ackState = ackStateIdle
		a.ackTimer.stop()
	} else if a.delayedAckTriggered {
		a.ackState = ackStateDelay
		a.ackTimer.start()
	}
	if committedResets != nil {
		a.closingReplies = append(a.closingReplies, closingReply{control: committedResets})
	}
	a.closingReplies = append(a.closingReplies, reply)
	if overflow != nil {
		a.closingReplies = append(a.closingReplies, closingReply{control: overflow})
	}
	a.awakeWriteLoop()
	return true
}

func (r *inboundPacketReplies) fitHeartbeat(control, heartbeat *packet) bool {
	c := heartbeat.chunks[0]
	wire, err := c.marshal()
	if err != nil {
		return false
	}
	size := int64(len(wire) + getPadding(len(wire)))
	if size > r.remaining {
		return false
	}
	r.remaining -= size
	control.chunks = append(control.chunks, c)
	return true
}

func isClosingState(state uint32) bool {
	return state == shutdownPending || state == shutdownSent || state == shutdownReceived || state == shutdownAckSent
}

// Publish a locally requested shutdown only after the active input settles.
func (a *Association) finishLocalShutdownAfterInput() {
	a.receivingPacket = false
	if !a.shutdownAfterInput {
		return
	}
	a.shutdownAfterInput = false
	if a.advanceShutdownAfterDataDrain(a.getState()) {
		a.awakeWriteLoop()
	}
}
