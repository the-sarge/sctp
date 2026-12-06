// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "slices"

// Only the receive path collects replies for a bundled input. The writer
// sees the completed packet through the control queue.
type inboundPacketReplies struct {
	packets          []*packet
	performedResets  []*packet
	shutdown         *packet
	resetReplyLimit  int64
	resetReplySize   int64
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
	// A later DATA chunk or a receive-side transition can require one
	// shutdown chunk. Leave room before committing any stream reset.
	reserve := 0
	for _, c := range pkt.chunks {
		switch c.(type) {
		case *chunkPayloadData, *chunkSelectiveAck:
			reserve = max(reserve, chunkHeaderSize+4)
		case *chunkShutdown, *chunkCookieEcho:
			reserve = max(reserve, chunkHeaderSize)
		}
	}
	a.inboundReplies = &inboundPacketReplies{
		resetReplyLimit: int64(a.mtu) - packetHeaderSize - int64(reserve),
	}
}

func (r *inboundPacketReplies) discardPreviousGeneration() {
	*r = inboundPacketReplies{resetReplyLimit: r.resetReplyLimit}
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
	if a.inboundReplies != nil {
		a.inboundReplies.packets = append(a.inboundReplies.packets, packets...)

		return
	}
	a.controlQueue.pushAll(packets)
	a.awakeWriteLoop()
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
		if r.shutdown == nil || !r.shutdown.forceChecksum {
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
func (r *inboundPacketReplies) reserveResetReply(p *packet) bool {
	size, ok := encodedControlSize(p.chunks[0])
	if !ok || r.resetReplySize+size > r.resetReplyLimit {
		return false
	}
	r.resetReplySize += size
	r.performedResets = append(r.performedResets, p)

	return true
}

func encodedControlSize(c chunk) (int64, bool) {
	raw, err := c.marshal()
	if err != nil {
		return 0, false
	}

	return int64(len(raw) + getPadding(len(raw))), true
}

func (r *inboundPacketReplies) selectPacket(mtu uint32) *packet {
	// A shutdown response or a completed handshake anchors the packet.
	// Performed resets come next, before replayed results and diagnostics.
	replies := slices.Concat(r.performedResets, r.packets)
	slices.SortStableFunc(replies, func(left, right *packet) int {
		return controlPriority(left.chunks[0]) - controlPriority(right.chunks[0])
	})

	result := controlPacketSelection{remaining: int64(mtu) - packetHeaderSize}
	if r.shutdown != nil {
		result.include(r.shutdown)
	}
	for _, candidate := range replies {
		result.include(candidate)
	}

	return result.packet
}

func controlPriority(c chunk) int {
	switch c.(type) {
	case *chunkInitAck, *chunkCookieEcho, *chunkCookieAck:
		return 0
	case *chunkReconfig:
		return 1
	default:
		return 2
	}
}

type controlPacketSelection struct {
	packet    *packet
	remaining int64
	resetRSNs map[uint32]bool
}

func (s *controlPacketSelection) include(candidate *packet) {
	if s.packet != nil && !compatibleControlHeaders(s.packet, candidate) {
		return
	}
	for _, c := range candidate.chunks {
		size, ok := encodedControlSize(c)
		if !ok || size > s.remaining || s.duplicateReset(c) {
			continue
		}
		if s.packet == nil {
			header := *candidate
			header.chunks = nil
			s.packet = &header
		}
		s.packet.chunks = append(s.packet.chunks, c)
		s.remaining -= size
	}
}

func (s *controlPacketSelection) duplicateReset(c chunk) bool {
	reconfig, ok := c.(*chunkReconfig)
	if !ok {
		return false
	}
	response, ok := reconfig.paramA.(*paramReconfigResponse)
	if !ok {
		return false
	}
	rsn := response.reconfigResponseSequenceNumber
	if s.resetRSNs[rsn] {
		return true
	}
	if s.resetRSNs == nil {
		s.resetRSNs = make(map[uint32]bool)
	}
	s.resetRSNs[rsn] = true

	return false
}

func compatibleControlHeaders(selected, candidate *packet) bool {
	if selected.sourcePort != candidate.sourcePort || selected.destinationPort != candidate.destinationPort ||
		selected.verificationTag != candidate.verificationTag {
		return false
	}
	switch selected.chunks[0].(type) {
	case *chunkInitAck, *chunkShutdownComplete, *chunkAbort:
		return false
	}
	switch candidate.chunks[0].(type) {
	case *chunkInitAck, *chunkCookieEcho, *chunkShutdownComplete, *chunkAbort:
		return false
	}

	return true
}

// The caller holds the association lock.
func (a *Association) publishInboundReplies() {
	replies := a.inboundReplies
	a.inboundReplies = nil
	if replies == nil || a.getState() == closed || a.willSendAbort {
		return
	}
	if replies.abortCause != nil {
		a.queueInboundAbort(replies.abortCause)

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
	response := replies.selectPacket(a.mtu)
	if response == nil {
		return
	}
	if replies.shutdown != nil {
		a.t2Shutdown.stop()
		a.willSendShutdown = false
		a.willSendShutdownAck = false
		a.controlQueue.pushShutdown(response)
	} else {
		a.controlQueue.push(response)
	}
	a.awakeWriteLoop()
}
