// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// closingReply captures one completed input. The association lock protects
// both publication and the writer's decision to retire an obsolete SHUTDOWN.
type heartbeatReply struct {
	packet   *packet
	required bool
}

type closingReply struct {
	sack     *packet
	control  *packet
	shutdown chunk
	checksum bool
}

func (a *Association) gatherClosingReplies() [][]byte {
	var raw [][]byte
	for _, reply := range a.closingReplies {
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
		wire, err := p.marshal(reply.checksum || p.verificationTag != a.peerVerificationTag || !a.sendZeroChecksum)
		if err == nil {
			raw = append(raw, wire)
			if reply.shutdown != nil {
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
	crossed := false
	for _, c := range pkt.chunks {
		var prefix int64
		switch c.(type) {
		case *chunkCookieEcho:
			if state == shutdownAckSent {
				prefix = 2*chunkHeaderSize + errorCauseHeaderLength
			}
		case *chunkShutdown:
			crossed = state == shutdownSent
			prefix = chunkHeaderSize
		case *chunkInit:
			prefix = chunkHeaderSize
		case *chunkPayloadData:
			if state == shutdownSent {
				prefix = chunkHeaderSize + 4
			}
		case *chunkSelectiveAck:
			switch state {
			case shutdownPending:
				prefix = chunkHeaderSize + 4
			case shutdownReceived:
				prefix = chunkHeaderSize
			}
		}
		r.prefix = max(r.prefix, prefix)
	}
	if crossed {
		r.prefix = chunkHeaderSize
	}
	r.collectHeartbeat = isClosingState(state) || r.prefix != 0
	// A mandatory heartbeat echoes the received parameter. Reserve its padded
	// size ahead of stream resets when it fits with the closing chunk.
	if r.collectHeartbeat && state != shutdownSent && state != shutdownAckSent {
		for _, c := range pkt.chunks {
			if heartbeat, ok := c.(*chunkHeartbeat); ok {
				size := int64(chunkHeaderSize + len(heartbeat.raw) + getPadding(len(heartbeat.raw)))
				if r.prefix+size <= r.remaining {
					r.prefix += size
				}
			}
		}
	}
	r.remaining -= r.prefix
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
	r.remaining += r.prefix
	if r.shutdown == nil && r.cookieReply == nil && len(r.heartbeats) == 0 {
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
		if c, ok := r.shutdown.(*chunkShutdown); ok {
			c.cumulativeTSNAck = a.peerLastTSN()
			r.remaining -= 4
		}
		r.remaining -= chunkHeaderSize
		reply.control.chunks = append([]chunk{r.shutdown}, reply.control.chunks...)
	}
	var overflow []closingReply
	for _, heartbeat := range r.heartbeats {
		c := heartbeat.packet.chunks[0]
		wire, err := c.marshal()
		if err != nil {
			continue
		}
		size := int64(len(wire) + getPadding(len(wire)))
		if size <= r.remaining {
			r.remaining -= size
			reply.control.chunks = append(reply.control.chunks, c)
		} else if heartbeat.required {
			overflow = append(overflow, closingReply{control: heartbeat.packet})
		}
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
	a.closingReplies = append(a.closingReplies, reply)
	a.closingReplies = append(a.closingReplies, overflow...)
	a.awakeWriteLoop()
	return true
}

func isClosingState(state uint32) bool {
	return state == shutdownPending || state == shutdownSent || state == shutdownReceived || state == shutdownAckSent
}

// Publish a locally requested shutdown only after the active input settles.
func (a *Association) finishLocalShutdownAfterInput() {
	a.receivingPacket = false
	if !a.localShutdownAfterInput {
		return
	}
	a.localShutdownAfterInput = false
	if a.getState() == shutdownPending && a.advanceShutdownAfterDataDrain(shutdownPending) {
		a.awakeWriteLoop()
	}
}
