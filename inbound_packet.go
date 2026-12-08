// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// A stream reset result contains one RSN and one result code.
const resetResponseSize = chunkHeaderSize + paramHeaderLength + 8

// inboundPacketMode says whether a received packet is open and, if it is,
// whether its obligations are held until packet completion.
type inboundPacketMode uint8

const (
	// No received packet is open. Obligations are released at once.
	inboundDetached inboundPacketMode = iota
	// A packet is open and its obligations leave during their chunk.
	inboundReleasing
	// A packet is open and its obligations wait for packet completion.
	inboundHolding
)

// inboundPacket owns the packet obligations of the received packet being
// processed: whether a packet is open, whether it holds its obligations until
// packet completion, and what it holds. The receive loop reserves space for
// performed resets before notifying streams. At packet completion, other reset
// responses and invalid-stream diagnostics use the remaining space. The writer
// only sees the finished packet.
//
// The association holds exactly one inboundPacket in its inbound field. Address
// it in place (r := &a.inbound); a copy would silently drop the writes made
// through it.
type inboundPacket struct {
	mode                  inboundPacketMode
	shutdownAfterInput    bool
	closing               bool
	holdHeartbeat         bool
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

// newInboundPacket is the policy that decides, once per packet, whether the
// packet holds its obligations until packet completion. A packet holds when it
// bundles chunks on an established association or arrives in a closing state.
// A nil packet opens nothing.
func newInboundPacket(pkt *packet, state, mtu uint32) inboundPacket {
	if pkt == nil {
		return inboundPacket{}
	}
	if (len(pkt.chunks) <= 1 || state != established) && !isClosingState(state) {
		return inboundPacket{mode: inboundReleasing}
	}
	closing := isClosingState(state)
	holdHeartbeat := false
	for _, c := range pkt.chunks {
		switch c.(type) {
		case *chunkShutdown:
			closing = true
		case *chunkSelectiveAck:
			holdHeartbeat = true
		}
	}

	return inboundPacket{
		mode:          inboundHolding,
		remaining:     int64(mtu) - packetHeaderSize,
		bundled:       len(pkt.chunks) > 1,
		closing:       closing,
		holdHeartbeat: holdHeartbeat,
	}
}

func (r *inboundPacket) isOpen() bool {
	return r.mode != inboundDetached
}

func (r *inboundPacket) holds() bool {
	return r.mode == inboundHolding
}

// An accepted restart drops held obligations and a postponed local shutdown.
// The rest of an open packet belongs to the new association and is released.
func (r *inboundPacket) restart() {
	mode := inboundDetached
	if r.isOpen() {
		mode = inboundReleasing
	}
	*r = inboundPacket{mode: mode}
}

// The tests call handlers directly between handleChunksStart and
// handleChunksEnd, with no packet open.
func (a *Association) handleChunksStart() {
	a.beginInboundPacket(nil)
}

func (a *Association) beginInboundPacket(pkt *packet) {
	a.lock.Lock()
	defer a.lock.Unlock()

	a.inbound = newInboundPacket(pkt, a.getState(), a.mtu)
	if a.inbound.holds() {
		a.queueDueSACKBeforeShutdown()
		a.inbound.previousTSN = a.peerLastTSN()
	}
	a.stats.incPacketsReceived()

	a.delayedAckTriggered = false
	a.immediateAckTriggered = false
	a.shutdownResponseTriggered = false
}

func (a *Association) handleChunksEnd() {
	var detached []*Stream
	defer func() { notifyInboundResets(detached) }()
	a.lock.Lock()
	defer a.lock.Unlock()

	defer a.finishLocalShutdownAfterInput()
	if a.ackState == ackStateImmediate {
		a.awakeWriteLoop()
	}
	if r := &a.inbound; r.holds() {
		r.mode = inboundReleasing
		if a.shutdownCompletePending {
			a.closingReplies = nil
			a.willSendShutdownComplete = true
			a.awakeWriteLoop()
			return
		}
		if a.willSendAbort || a.getState() == closed {
			return
		}
		a.queueDueSACKBeforeShutdown()
		if a.shutdownResponseTriggered && a.getState() == shutdownSent {
			r.shutdown = &chunkShutdown{}
		}
		if a.publishClosingReply(r) {
			detached = r.detached
			return
		}
		if len(r.heartbeats) > 0 {
			a.controlQueue.pushAll(r.heartbeats)
			a.awakeWriteLoop()
		}
		if chunks := r.finish(); len(chunks) > 0 {
			a.controlQueue.push(a.createPacket(chunks))
			a.awakeWriteLoop()
		}
	}
	if a.immediateAckTriggered {
		a.ackState = ackStateImmediate
		if a.shutdownResponseTriggered && a.getState() == shutdownSent && !a.shutdownCompletePending {
			// An earlier SHUTDOWN may have rearmed T2 during packet processing.
			a.t2Shutdown.stop()
			a.willSendShutdown = true
		}
		a.ackTimer.stop()
		a.awakeWriteLoop()
	} else if a.delayedAckTriggered && a.ackState != ackStateImmediate {
		// Will send delayed ack in the next ack timeout
		a.ackState = ackStateDelay
		a.ackTimer.start()
	}
}

func (a *Association) publishClosingReply(r *inboundPacket) bool {
	if !r.closing || (r.shutdown == nil && r.cookieReply == nil && len(r.heartbeats) == 0 && len(r.actions) == 0 && len(r.otherResets) == 0) {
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
	// Staged actions replay through the ordinary handlers, which find the
	// packet holding again.
	r.completing = true
	r.mode = inboundHolding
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
	r.mode = inboundReleasing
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
		reply.sacks = append(reply.sacks, a.createPacket([]chunk{a.createSelectiveAckChunk()}))
		a.ackState = ackStateIdle
		a.ackTimer.stop()
	} else if a.delayedAckTriggered {
		a.ackState = ackStateDelay
		a.ackTimer.start()
	}
	a.orderPriorResetReplies(r.included)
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

func (r *inboundPacket) fitHeartbeat(control, heartbeat *packet) bool {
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

// A peer ABORT ends the packet without packet completion. Held obligations
// are dropped.
// The caller should hold the lock.
func (a *Association) abandonInboundPacket() {
	a.finishLocalShutdownAfterInput()
}

// Publish a locally requested shutdown only after the active input settles.
// This is the last step of every packet; it leaves no packet open.
// The caller should hold the lock.
func (a *Association) finishLocalShutdownAfterInput() {
	postponed := a.inbound.shutdownAfterInput
	a.inbound = inboundPacket{}
	if postponed && a.advanceShutdownAfterDataDrain(a.getState()) {
		a.awakeWriteLoop()
	}
}

func (a *Association) reservePerformedReset(rsn uint32) (*packet, bool) {
	r := &a.inbound
	if !r.holds() {
		return a.replyToReset(rsn, reconfigResultSuccessPerformed), true
	}
	return nil, !a.willSendAbort && r.reserveReset(rsn)
}

func (r *inboundPacket) reserveReset(rsn uint32) bool {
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

type inboundResetAction struct {
	received chunk
	state    uint32
	rsn      uint32
	request  *paramOutgoingResetRequest // nil for a previously performed result
}

func (r *inboundPacket) deferReceiveChunk(c chunk, state uint32) bool {
	if !r.holds() || r.completing || len(r.actions) == 0 {
		return false
	}
	r.actions = append(r.actions, inboundResetAction{received: c, state: state})
	return true
}

func (r *inboundPacket) stageReset(rsn uint32, req *paramOutgoingResetRequest) {
	if r.included[rsn] {
		return
	}
	r.include(rsn)
	r.actions = append(r.actions, inboundResetAction{rsn: rsn, request: req})
}

func (r *inboundPacket) include(rsn uint32) {
	if r.included == nil {
		r.included = make(map[uint32]bool)
	}
	r.included[rsn] = true
}

func (r *inboundPacket) finish() []chunk {
	for _, result := range r.otherResets {
		rsn := result.reconfigResponseSequenceNumber
		if r.remaining >= resetResponseSize && !r.included[rsn] {
			r.remaining -= resetResponseSize
			r.include(rsn)
			r.chunks = append(r.chunks, &chunkReconfig{paramA: result})
		}
	}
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
		r.chunks = append(r.chunks, c)
	}

	return r.chunks
}

// The caller should hold the lock.
func (a *Association) replyToReset(rsn uint32, result reconfigResult) *packet {
	response := &paramReconfigResponse{reconfigResponseSequenceNumber: rsn, result: result}
	if r := &a.inbound; r.holds() {
		r.otherResets = append(r.otherResets, response)

		return nil
	}

	return a.createPacket([]chunk{&chunkReconfig{paramA: response}})
}

func (a *Association) requestClosingChunk(c chunk) {
	if r := &a.inbound; r.holds() {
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

// The caller should hold the lock.
func (a *Association) retransmitShutdownAck() {
	if a.shutdownCompletePending {
		return
	}

	if !a.inbound.holds() {
		a.t2Shutdown.stop()
	}
	a.willSendShutdown = false
	a.requestClosingChunk(&chunkShutdownAck{})
	a.awakeWriteLoop()
}
