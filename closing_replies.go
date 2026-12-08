// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// closingReply captures one completed input. The association lock protects
// both publication and the writer's decision to retire an obsolete SHUTDOWN.
type closingReply struct {
	sacks    []*packet
	control  *packet
	shutdown chunk
	checksum bool
}

// Freeze an independently due SACK at a completed-input boundary. A later
// packet can then be processed without changing the ACK sent before shutdown.
func (a *Association) queueDueSACKBeforeShutdown() {
	if a.ackState != ackStateImmediate || !isClosingState(a.getState()) {
		return
	}
	target := -1
	for i := len(a.closingReplies) - 1; i >= 0; i-- {
		reply := &a.closingReplies[i]
		if reply.shutdown != nil {
			target = i
		}
		if len(reply.sacks) > 0 {
			break
		}
	}
	if target < 0 {
		if !a.willSendShutdown && !a.willSendShutdownAck {
			return
		}
		target = len(a.closingReplies)
		a.closingReplies = append(a.closingReplies, closingReply{})
	}
	reply := &a.closingReplies[target]
	reply.sacks = append(reply.sacks, a.createPacket([]chunk{a.createSelectiveAckChunk()}))
	a.ackState = ackStateIdle
}

func (a *Association) gatherClosingReplies() [][]byte {
	var raw [][]byte
	for _, reply := range a.closingReplies {
		for _, sack := range reply.sacks {
			wire, err := a.marshalPacket(sack)
			if err == nil {
				raw = append(raw, wire)
				a.stats.incSACKsSent()
			}
		}
		p := reply.control
		if p == nil {
			continue
		}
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

// A reset may first report In Progress on the established control queue and
// finish after shutdown begins. Carry the earlier packet (including any
// bundled diagnostics) ahead of the newer result for the same RSN.
func (a *Association) orderPriorResetReplies(included map[uint32]bool) {
	if len(included) == 0 {
		return
	}
	queued := a.controlQueue.queue
	remaining := queued[:0]
	for _, p := range queued {
		if p.hasResetResponse(included) {
			a.closingReplies = append(a.closingReplies, closingReply{control: p})
		} else {
			remaining = append(remaining, p)
		}
	}
	clear(queued[len(remaining):])
	a.controlQueue.queue = remaining
}

func (p *packet) hasResetResponse(included map[uint32]bool) bool {
	for _, c := range p.chunks {
		if rc, ok := c.(*chunkReconfig); ok {
			if result, ok := rc.paramA.(*paramReconfigResponse); ok && included[result.reconfigResponseSequenceNumber] {
				return true
			}
		}
	}
	return false
}

func (a *Association) hasQueuedShutdown() bool {
	if a.willSendShutdown || a.willSendShutdownAck {
		return true
	}
	for _, reply := range a.closingReplies {
		if reply.shutdown != nil {
			return true
		}
	}
	return false
}

func isClosingState(state uint32) bool {
	return state == shutdownPending || state == shutdownSent || state == shutdownReceived || state == shutdownAckSent
}
