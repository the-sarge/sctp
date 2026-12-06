// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// Only the receive path collects replies for a bundled input. The writer
// sees the completed packet through the control queue.
type inboundPacketReplies struct {
	packets          []*packet
	performedResets  []chunk
	resetResults     map[uint32]bool
	shutdown         *packet
	remaining        int64
	tightReset       *paramOutgoingResetRequest
	finalizing       bool
	drainShutdown    bool
	shutdownComplete bool
	abortCause       errorCause
}

func (a *Association) beginInboundPacket(pkt *packet) {
	a.lock.Lock()
	defer a.lock.Unlock()
	a.stats.incPacketsReceived()
	a.delayedAckTriggered = false
	a.immediateAckTriggered = false
	a.shutdownResponseTriggered = false
	if pkt == nil || len(pkt.chunks) < 2 {
		return
	}
	a.inboundReplies = &inboundPacketReplies{remaining: int64(a.mtu) - packetHeaderSize}
}

func (a *Association) discardInboundReplies() {
	a.lock.Lock()
	defer a.lock.Unlock()
	a.inboundReplies = nil
}

// The caller holds the association lock.
func (a *Association) collectInboundReplies(packets []*packet) {
	if len(packets) == 0 {
		return
	}
	for _, p := range packets {
		if r := a.inboundReplies; r != nil {
			switch p.chunks[0].(type) {
			case *chunkError, *chunkReconfig:
				if p.verificationTag == a.peerVerificationTag {
					r.packets = append(r.packets, p)

					continue
				}
			}
		}
		a.controlQueue.push(p)
		a.awakeWriteLoop()
	}
}

func (a *Association) inboundAbortPending() bool {
	return a.willSendAbort || a.inboundReplies != nil && a.inboundReplies.abortCause != nil
}

func (a *Association) queueInboundAbort(cause errorCause) {
	if a.inboundReplies != nil {
		a.inboundReplies.abortCause = cause

		return
	}
	a.willSendAbort = true
	a.willSendAbortCause = cause
	a.awakeWriteLoop()
}

func (a *Association) requestForwardTSNAck() {
	if a.inboundReplies != nil {
		a.immediateAckTriggered = true

		return
	}
	a.ackState = ackStateImmediate
	a.ackTimer.stop()
	a.awakeWriteLoop()
}

func (a *Association) stageShutdown() {
	a.inboundReplies.shutdown = a.createPacket([]chunk{&chunkShutdown{cumulativeTSNAck: a.peerLastTSN()}})
}

func (a *Association) queueInboundShutdownAck() {
	if r := a.inboundReplies; r != nil {
		if r.shutdown == nil || len(r.shutdown.chunks) == 1 {
			r.shutdown = a.createPacket([]chunk{&chunkShutdownAck{}})
		}

		return
	}
	a.t2Shutdown.stop()
	a.willSendShutdown = false
	a.willSendShutdownAck = true
	a.awakeWriteLoop()
}

// reserveResetReply commits space before the association detaches the streams.
// A reset whose result cannot fit stays in reconfigRequests for retry.
func (r *inboundPacketReplies) reserveResetReply(reply *packet, request *paramOutgoingResetRequest) bool {
	const resultSize = chunkHeaderSize + paramHeaderLength + 8 // RSN and Result
	const maxShutdownPrefix = 2*chunkHeaderSize + errorCauseHeaderLength
	if resultSize > r.remaining {
		return false
	}
	// Only one reset result can straddle the space a later shutdown
	// response may need. Revisit it once the actual prefix is known.
	if !r.finalizing && resultSize+maxShutdownPrefix > r.remaining {
		if r.tightReset == nil {
			r.tightReset = request
		}

		return false
	}
	r.remaining -= resultSize
	r.recordResetResult(request.reconfigRequestSequenceNumber)
	r.performedResets = append(r.performedResets, reply.chunks[0])

	return true
}

func (r *inboundPacketReplies) recordResetResult(rsn uint32) {
	if r.resetResults == nil {
		r.resetResults = make(map[uint32]bool)
	}
	r.resetResults[rsn] = true
}

func (r *inboundPacketReplies) takeSpace(c chunk) bool {
	raw, err := c.marshal()
	size := int64(len(raw) + getPadding(len(raw)))
	if err != nil || size > r.remaining {
		return false
	}
	r.remaining -= size

	return true
}

// Finish reset notifications before making this packet's ACK state visible
// to the writer. A stream notification may release the association lock.
func (a *Association) finishInboundResets(r *inboundPacketReplies) {
	if r.shutdown != nil {
		for _, c := range r.shutdown.chunks {
			r.takeSpace(c)
		}
	}
	r.finalizing = true
	if req := r.tightReset; req != nil && a.reconfigRequests[req.reconfigRequestSequenceNumber] == req {
		a.resetStreamsIfAny(req)
	}
}

func (a *Association) finishControlPacket(replies *inboundPacketReplies) *packet {
	response := replies.shutdown
	if response == nil {
		response = a.createPacket(nil)
	}
	response.chunks = append(response.chunks, replies.performedResets...)
	for _, reply := range replies.packets {
		if c, ok := reply.chunks[0].(*chunkReconfig); ok {
			result, ok := c.paramA.(*paramReconfigResponse)
			if ok && !replies.resetResults[result.reconfigResponseSequenceNumber] && replies.takeSpace(c) {
				replies.recordResetResult(result.reconfigResponseSequenceNumber)
				response.chunks = append(response.chunks, c)
			}
		}
	}
	for _, reply := range replies.packets {
		if c, ok := reply.chunks[0].(*chunkError); ok && replies.takeSpace(c) {
			response.chunks = append(response.chunks, c)
		}
	}

	return response
}

// The caller holds the association lock.
func (a *Association) publishInboundReplies() {
	replies := a.inboundReplies
	a.inboundReplies = nil
	if replies == nil || a.getState() == closed || a.willSendAbort {
		return
	}
	if replies.abortCause != nil {
		a.willSendAbort = true
		a.willSendAbortCause = replies.abortCause
		a.awakeWriteLoop()

		return
	}
	if replies.shutdownComplete {
		a.willSendShutdownComplete = true
		a.awakeWriteLoop()

		return
	}
	if a.shutdownCompletePending {
		return
	}
	response := a.finishControlPacket(replies)
	if len(response.chunks) == 0 {
		return
	}
	if replies.shutdown != nil {
		a.queueCompletedShutdown(response)
	} else {
		a.controlQueue.push(response)
	}
	a.awakeWriteLoop()
}

func (a *Association) queueCompletedShutdown(response *packet) {
	a.t2Shutdown.stop()
	a.willSendShutdown = false
	a.willSendShutdownAck = false
	if _, ok := response.chunks[0].(*chunkShutdown); ok && a.ackState == ackStateImmediate {
		a.ackState = ackStateIdle
		a.controlQueue.pushShutdown(a.createPacket([]chunk{a.createSelectiveAckChunk()}))
	}
	a.controlQueue.pushShutdown(response)
}
