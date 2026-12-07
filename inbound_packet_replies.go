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
	if r.remaining < resetResponseSize || a.willSendAbort {
		return nil, false
	}
	r.remaining -= resetResponseSize
	r.include(rsn)
	r.chunks = append(r.chunks, &chunkReconfig{paramA: &paramReconfigResponse{
		reconfigResponseSequenceNumber: rsn, result: reconfigResultSuccessPerformed,
	}})

	return nil, true
}

// The receive loop reserves space for performed resets before notifying streams.
// At packet completion, other reset responses and invalid-stream diagnostics use
// the remaining space. The writer only sees the finished packet.
type inboundPacketReplies struct {
	collectHeartbeat bool
	heartbeats       []heartbeatReply
	previousTSN      uint32
	remaining        int64
	prefix           int64
	bundled          bool
	shutdown         chunk
	cookieReply      *packet
	included         map[uint32]bool
	chunks           []chunk
	otherResets      []*paramReconfigResponse
	diagnostics      []*chunkError
}

func (r *inboundPacketReplies) include(rsn uint32) {
	if r.included == nil {
		r.included = make(map[uint32]bool)
	}
	r.included[rsn] = true
}

func (r *inboundPacketReplies) finish() []chunk {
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
