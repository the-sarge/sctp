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
	switch state {
	case established:
		for _, c := range pkt.chunks {
			if _, ok := c.(*chunkShutdown); ok {
				r.prefix = chunkHeaderSize
				break
			}
		}
	case shutdownAckSent:
		r.prefix = chunkHeaderSize
		for _, c := range pkt.chunks {
			if _, ok := c.(*chunkCookieEcho); ok {
				r.prefix += chunkHeaderSize + errorCauseHeaderLength
				break
			}
		}
	case shutdownSent, shutdownPending, shutdownReceived:
		r.prefix = chunkHeaderSize + 4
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
		r.remaining -= chunkHeaderSize + errorCauseHeaderLength
	}
	if r.shutdown != nil {
		if c, ok := r.shutdown.(*chunkShutdown); ok {
			c.cumulativeTSNAck = a.peerLastTSN()
			r.remaining -= 4
		}
		r.remaining -= chunkHeaderSize
		reply.control.chunks = append([]chunk{r.shutdown}, reply.control.chunks...)
	}
	var overflow []closingReply
	for _, heartbeat := range r.heartbeats {
		c := heartbeat.chunks[0]
		wire, err := c.marshal()
		if err != nil {
			continue
		}
		size := int64(len(wire) + getPadding(len(wire)))
		if size <= r.remaining {
			r.remaining -= size
			reply.control.chunks = append(reply.control.chunks, c)
		} else {
			overflow = append(overflow, closingReply{control: heartbeat})
		}
	}
	reply.control.chunks = append(reply.control.chunks, r.finish()...)
	if a.immediateAckTriggered || a.ackState == ackStateImmediate {
		reply.sack = a.createPacket([]chunk{a.createSelectiveAckChunk()})
		a.ackState = ackStateIdle
		a.ackTimer.stop()
	}
	a.closingReplies = append(a.closingReplies, reply)
	a.closingReplies = append(a.closingReplies, overflow...)
	a.awakeWriteLoop()
	return true
}

func isClosingState(state uint32) bool {
	return state == shutdownPending || state == shutdownSent || state == shutdownReceived || state == shutdownAckSent
}
