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
	containsSACK          bool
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
	forward               forwardRequest
	forwardSnapshot       forwardSnapshot

	// What the packet decided about acknowledgement. Packet completion
	// publishes it as ackState, a SACK and a SHUTDOWN response.
	delayedAckTriggered       bool
	immediateAckTriggered     bool
	shutdownResponseTriggered bool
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
	containsSACK := false
	for _, c := range pkt.chunks {
		switch c.(type) {
		case *chunkShutdown:
			closing = true
		case *chunkSelectiveAck:
			containsSACK = true
		}
	}

	return inboundPacket{
		mode:         inboundHolding,
		remaining:    int64(mtu) - packetHeaderSize,
		bundled:      len(pkt.chunks) > 1,
		closing:      closing,
		containsSACK: containsSACK,
	}
}

func (r *inboundPacket) isOpen() bool {
	return r.mode != inboundDetached
}

func (r *inboundPacket) holds() bool {
	return r.mode == inboundHolding
}

// An accepted restart drops held obligations, the acknowledgement triggers and
// a postponed local shutdown.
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
	if a.inbound.isOpen() {
		a.inbound.forwardSnapshot = a.snapshotForward()
	}
	if a.inbound.holds() {
		a.queueDueSACKBeforeShutdown()
		a.inbound.previousTSN = a.peerLastTSN()
	}
	a.stats.incPacketsReceived()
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
	r := &a.inbound
	if r.holds() {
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
		if r.shutdownResponseTriggered && a.getState() == shutdownSent {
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
		if chunks := a.finishInboundChunks(len(r.heartbeats) == 0); len(chunks) > 0 {
			a.controlQueue.push(a.createPacket(chunks))
			a.awakeWriteLoop()
		}
	}
	if r.immediateAckTriggered {
		a.ackState = ackStateImmediate
		if r.shutdownResponseTriggered && a.getState() == shutdownSent && !a.shutdownCompletePending {
			// An earlier SHUTDOWN may have rearmed T2 during packet processing.
			a.t2Shutdown.stop()
			a.willSendShutdown = true
		}
		a.ackTimer.stop()
		a.awakeWriteLoop()
	} else if r.delayedAckTriggered && a.ackState != ackStateImmediate {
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
	allowForward := len(r.heartbeats) == 0 && r.cookieReply == nil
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
	reply.control.chunks = append(reply.control.chunks, a.finishInboundChunks(allowForward)...)
	if r.immediateAckTriggered || a.ackState == ackStateImmediate {
		reply.sacks = append(reply.sacks, a.createPacket([]chunk{a.createSelectiveAckChunk()}))
		a.ackState = ackStateIdle
		a.ackTimer.stop()
	} else if r.delayedAckTriggered {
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

func (a *Association) finishInboundChunks(allowForward bool) []chunk {
	r := &a.inbound
	for _, result := range r.otherResets {
		rsn := result.reconfigResponseSequenceNumber
		if r.remaining >= resetResponseSize && !r.included[rsn] {
			r.remaining -= resetResponseSize
			r.include(rsn)
			r.chunks = append(r.chunks, &chunkReconfig{paramA: result})
		}
	}
	deferred := a.publishInboundForward(allowForward)
	// The separate mandatory echo takes precedence over an optional invalid
	// stream diagnostic. Other ERROR causes retain their usual handling.
	echoOnly := deferred && !r.closing && len(r.heartbeats) > 0 && len(r.chunks) == 0
	for _, c := range r.diagnostics {
		if !echoOnly || !isInvalidStreamDiagnostic(c) {
			r.appendDiagnostic(c)
		}
	}

	return r.chunks
}

func isInvalidStreamDiagnostic(c *chunkError) bool {
	return len(c.errorCauses) == 1 && c.errorCauses[0].errorCauseCode() == invalidStreamIdentifier
}

func (r *inboundPacket) appendDiagnostic(c *chunkError) {
	wire, err := c.marshal()
	if err != nil {
		return
	}
	size := int64(len(wire) + getPadding(len(wire)))
	if size <= r.remaining {
		r.remaining -= size
		r.chunks = append(r.chunks, c)
	}
}

// Recovery may displace an optional Invalid Stream Identifier. Preserve the
// peer's existing Protocol Violation response before fitting the forward.
func (r *inboundPacket) reserveReconfigErrors() {
	optional := r.diagnostics[:0]
	for _, c := range r.diagnostics {
		if isInvalidStreamDiagnostic(c) {
			optional = append(optional, c)
		} else {
			r.appendDiagnostic(c)
		}
	}
	r.diagnostics = optional
}

// The verbs below, with reservePerformedReset, are the only way a producer
// states a packet obligation. Each makes the one hold-or-release decision for
// its obligation: a packet that holds records it for packet completion; a
// releasing packet, or a detached owner, releases it at once to where it goes.
// The caller should hold the lock for every verb.

// replyToReset states a reset result. It returns the result packet when it is
// released at once.
func (a *Association) replyToReset(rsn uint32, result reconfigResult) *packet {
	response := &paramReconfigResponse{reconfigResponseSequenceNumber: rsn, result: result}
	if r := &a.inbound; r.holds() {
		r.otherResets = append(r.otherResets, response)

		return nil
	}

	return a.createPacket([]chunk{&chunkReconfig{paramA: response}})
}

// resetAlreadyAnswered reports whether a held packet already answers the
// request, or will answer nothing because a local abort is pending.
func (a *Association) resetAlreadyAnswered(rsn uint32) bool {
	r := &a.inbound
	return r.holds() && (a.willSendAbort || r.included[rsn])
}

// replayPerformedReset states the result of the last completed request, which
// the peer has sent again. A closing packet stages the replay for packet
// completion before a later reset can replace the completed RSN.
func (a *Association) replayPerformedReset(rsn uint32) *packet {
	if r := &a.inbound; r.holds() && r.closing {
		r.stageReset(rsn, nil)
		return nil
	}
	response, _ := a.reservePerformedReset(rsn)

	return response
}

// resetMustWait reports whether the open packet keeps a new request from being
// answered during its chunk: it has no space left for a result, or it is
// closing and stages its resets.
func (a *Association) resetMustWait() bool {
	r := &a.inbound
	return r.holds() && (r.remaining < resetResponseSize || r.closing)
}

// deferReceiveChunk defers a DATA or forward chunk that follows a staged reset
// in the same packet, so the chunks keep their order, and reports whether it
// did.
func (a *Association) deferReceiveChunk(c chunk, state uint32) bool {
	r := &a.inbound
	if !r.holds() || r.completing || len(r.actions) == 0 {
		return false
	}
	r.actions = append(r.actions, inboundResetAction{received: c, state: state})
	return true
}

// stageInboundReset takes an eligible reset into a closing packet. Before
// packet completion it is staged; during packet completion's replay it is
// reserved and performed, and its streams are notified after packet
// completion. It reports false when the packet does not stage resets and the
// caller performs the reset at once.
func (a *Association) stageInboundReset(rsn uint32, req *paramOutgoingResetRequest) bool {
	r := &a.inbound
	if !r.holds() || !r.closing {
		return false
	}
	if !r.completing {
		r.stageReset(rsn, req)
	} else if !r.included[rsn] && r.reserveReset(rsn) {
		r.detached = append(r.detached, a.applyInboundReset(req)...)
	}

	return true
}

// stateDiagnostic states an invalid-stream ERROR found during a chunk.
func (a *Association) stateDiagnostic(diagnostic *chunkError) {
	if r := &a.inbound; r.holds() {
		r.diagnostics = append(r.diagnostics, diagnostic)
		return
	}
	a.controlQueue.push(a.createPacket([]chunk{diagnostic}))
	a.awakeWriteLoop()
}

// stateReplies states the replies a chunk handler returned. A held packet
// merges a lone ERROR for the peer's tag into its diagnostics; every other
// reply is released to the control queue.
func (a *Association) stateReplies(packets []*packet) {
	if r := &a.inbound; r.holds() && len(packets) == 1 && len(packets[0].chunks) == 1 && packets[0].verificationTag == a.peerVerificationTag {
		if diagnostic, ok := packets[0].chunks[0].(*chunkError); ok {
			r.diagnostics = append(r.diagnostics, diagnostic)
			return
		}
	}
	if len(packets) > 0 {
		a.controlQueue.pushAll(packets)
		a.awakeWriteLoop()
	}
}

// holdHeartbeatAcks states HEARTBEAT ACKs. A closing packet, or one that
// carries a SACK, holds them; otherwise they are returned for release.
func (a *Association) holdHeartbeatAcks(packets []*packet) []*packet {
	if r := &a.inbound; r.holds() && (r.closing || r.containsSACK) {
		r.heartbeats = append(r.heartbeats, packets...)
		return nil
	}

	return packets
}

// stateCookieReply states the ERROR that answers a COOKIE ECHO received in a
// state. A bundled packet that holds, in a closing state, holds the reply with
// heldTag and publishes it with a CRC32c at packet completion; the rest of
// that packet is discarded. Otherwise the reply is returned for release with
// its own tag.
func (a *Association) stateCookieReply(state uint32, response *packet, heldTag uint32) []*packet {
	if r := &a.inbound; r.holds() && isClosingState(state) && r.bundled {
		response.verificationTag = heldTag
		r.cookieReply = response
		return nil
	}

	return pack(response)
}

// restOfPacketDiscarded reports whether a held cookie reply ends the packet.
func (a *Association) restOfPacketDiscarded() bool {
	r := &a.inbound
	return r.holds() && r.cookieReply != nil
}

// requestClosingChunk states a SHUTDOWN or SHUTDOWN ACK. A held packet carries
// it in its closing reply; otherwise its will-send flag is set. It reports
// whether the chunk was released at once.
func (a *Association) requestClosingChunk(c chunk) bool {
	if r := &a.inbound; r.holds() {
		r.shutdown = c
		return false
	}
	switch c.(type) {
	case *chunkShutdown:
		a.willSendShutdown = true
	case *chunkShutdownAck:
		a.willSendShutdownAck = true
	}

	return true
}

// retransmitShutdownAck states a SHUTDOWN ACK sent again. When it is released
// at once, T2 is stopped for the writer to restart; a held reply restarts T2
// when the writer sends it.
func (a *Association) retransmitShutdownAck() {
	if a.shutdownCompletePending {
		return
	}

	a.willSendShutdown = false
	if a.requestClosingChunk(&chunkShutdownAck{}) {
		a.t2Shutdown.stop()
	}
	a.awakeWriteLoop()
}

// The three acknowledgement triggers are recorded in every mode, detached
// included: packet completion publishes them, and handleChunksEnd also runs
// with no packet open.

// immediateAckDue states that the packet requires an immediate SACK.
func (a *Association) immediateAckDue() {
	a.inbound.immediateAckTriggered = true
}

// delayedAckDue states that the packet requires a delayed SACK.
func (a *Association) delayedAckDue() {
	a.inbound.delayedAckTriggered = true
}

// shutdownResponseDue states that DATA received in SHUTDOWN-SENT requires a
// SACK and a SHUTDOWN at packet completion. When the packet does not hold, T2
// is stopped for the SHUTDOWN that packet completion requests.
func (a *Association) shutdownResponseDue() {
	r := &a.inbound
	r.shutdownResponseTriggered = true
	if !r.holds() {
		a.t2Shutdown.stop()
	}
}

// shutdownCompleteDue states the SHUTDOWN COMPLETE that a received SHUTDOWN
// ACK requires. A held packet sends it at packet completion.
func (a *Association) shutdownCompleteDue() {
	if !a.inbound.holds() {
		a.willSendShutdownComplete = true
	}
}

// finalDataAcknowledged states that a SACK in this packet acknowledged the
// last DATA before the local SHUTDOWN, so a held SHUTDOWN keeps its mandatory
// HEARTBEAT ACK echo.
func (a *Association) finalDataAcknowledged() {
	if r := &a.inbound; r.holds() {
		r.finalDataAcknowledged = true
	}
}

// requestLocalShutdown states a local shutdown request and reports whether it
// is postponed to packet completion. A releasing packet postpones it. A held
// packet becomes closing and postpones it only when nothing is outstanding or
// no SHUTDOWN chunk fits; otherwise a final SACK in this packet stages the
// SHUTDOWN. A detached owner does not postpone it.
func (a *Association) requestLocalShutdown() bool {
	r := &a.inbound
	if !r.isOpen() {
		return false
	}
	r.shutdownAfterInput = true
	if r.holds() {
		r.closing = true
		// A final SACK can make SHUTDOWN part of this input. Honor reset
		// results already committed before the local request arrived.
		r.shutdownAfterInput = !a.hasPendingOrInflightData() ||
			r.remaining < chunkHeaderSize+cumulativeTSNAckLength
	}

	return r.shutdownAfterInput
}

// observeShutdownDrain states what the write loop saw while gathering DATA in
// SHUTDOWN-PENDING or SHUTDOWN-RECEIVED, and reports whether the open packet
// takes the drain. A drain this gather performed postpones the shutdown to
// packet completion; without one, the packet leaves the shutdown to whoever
// drains the data. A detached owner takes nothing, and the caller advances
// the shutdown at once.
func (a *Association) observeShutdownDrain(drained bool) bool {
	r := &a.inbound
	if !r.isOpen() {
		return false
	}
	if drained {
		r.shutdownAfterInput = true
	}

	return true
}

// localShutdownPostponed reports whether a local shutdown waits for packet
// completion.
func (a *Association) localShutdownPostponed() bool {
	return a.inbound.shutdownAfterInput
}

// The writer asks the owner three questions and nothing else.

// sackWithheld reports whether a packet that holds outside ESTABLISHED keeps
// the writer from sending a SACK until packet completion decides where it
// goes.
func (a *Association) sackWithheld() bool {
	return a.inbound.holds() && a.getState() != established
}

// shutdownCumulativeTSN is the cumulative TSN a SHUTDOWN sent by the writer
// carries. While a packet holds, it is the one from before the packet.
func (a *Association) shutdownCumulativeTSN() uint32 {
	if r := &a.inbound; r.holds() {
		return r.previousTSN
	}

	return a.peerLastTSN()
}

// dueSACKFrozen reports whether a SACK that became due during a held packet
// must wait for packet completion because a SHUTDOWN is queued behind it.
func (a *Association) dueSACKFrozen() bool {
	return a.inbound.holds() && a.ackState == ackStateImmediate && a.hasQueuedShutdown()
}

// stateAcknowledgedForward records a bundled SACK's recovery with the input
// that discovered it. Standalone acknowledgements release recovery immediately,
// unless a previous control response already deferred it.
func (a *Association) stateAcknowledgedForward(ack acknowledgementResult, source chunkType) {
	pending := a.forwardPending()
	if !a.outboundTSNLedger.advanceAbandoned() {
		a.inbound.forward = forwardRequest{}
		return
	}
	target := a.outboundTSNLedger.advancedPeerAckPoint()
	r := &a.inbound
	if source == ctShutdown && !r.forward.deadline.IsZero() && r.forward.target == target {
		return // The SACK already recorded this advance.
	}
	if source == ctSack && r.holds() && r.bundled {
		if r.forward.deadline.IsZero() {
			r.forward.deadline = ack.ackTime.Add(forwardDelay)
		}
		r.forward.target = target
		return
	}
	// Both ACK sources release the lock for stream callbacks. A publication
	// made in that window satisfies either source. Only a SACK also shares
	// coverage already queued when its packet entered.
	covered := a.outboundTSNLedger.cumulativeTSN()
	if source == ctSack {
		snapshot := ack.forwardSnapshot
		if r.isOpen() {
			snapshot = r.forwardSnapshot
		}
		covered = a.forwardCoverage(snapshot)
	} else if ack.forwardSnapshot.serial != a.publishedForward.serial {
		covered = a.publishedForward.point
	}
	if sna32GT(covered, a.outboundTSNLedger.cumulativeTSN()) && !a.canForwardBeyond(target, covered) {
		return
	}
	if pending && source == ctSack {
		a.deferredForward.target = target
		return
	}
	a.willSendForwardTSN = true
	a.immediateForwardTarget = target
}

func (a *Association) publishInboundForward(compatible bool) bool {
	r := &a.inbound
	if r.forward.deadline.IsZero() || !sna32GT(r.forward.target, a.outboundTSNLedger.cumulativeTSN()) {
		return false
	}
	a.outboundTSNLedger.advanceAbandoned()
	target := a.outboundTSNLedger.advancedPeerAckPoint()
	covered := a.forwardCoverage(r.forwardSnapshot)
	largest, _ := a.forwardLimit(target, int64(a.mtu)-packetHeaderSize)
	if !sna32GT(largest, covered) {
		return false
	}
	r.reserveReconfigErrors()
	pending := a.forwardPending()
	if pending {
		// Coalesce the newly exposed suffix before a fitted send decides
		// whether the original sender deadline is satisfied.
		a.deferredForward.target = target
	}
	if compatible && (!pending || len(r.chunks)+len(r.diagnostics) > 0 || r.shutdown != nil) {
		if fwd, point, size := a.forwardPrefix(target, r.remaining); fwd != nil && sna32GT(point, covered) {
			r.chunks = append(r.chunks, fwd)
			r.remaining -= size
			a.forwardPublished(point)
			a.publishedForward.queued = true
			return false
		}
	}
	a.deferForward(target, r.forward.deadline)
	return true
}
