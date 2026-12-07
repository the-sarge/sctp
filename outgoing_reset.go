// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "slices"

type outgoingResetTimerAction uint8

type outgoingResetRequest struct {
	chunk   *chunkReconfig
	streams []*Stream
	sids    []uint16
}

type parkedResetFIFO struct {
	entries [][]*chunkPayloadData
	head    int
}

// outgoingResetOwner owns the local outgoing stream reset protocol state:
// RSN allocation, outstanding outgoing reset requests with their captured
// stream instances, queued reset-marker counts, parked FIFOs, sequence
// suspension, synchronous retry decisions, and response matching.
// Callers must serialize all operations under the association lock.
type outgoingResetOwner struct {
	nextRSN         uint32
	requests        map[uint32]*outgoingResetRequest
	queuedMarkers   map[uint16]int
	parked          map[uint16]*parkedResetFIFO
	parkedChunks    int
	parkedDataBytes int
	retransmit      bool
}

const (
	outgoingResetTimerNone outgoingResetTimerAction = iota
	outgoingResetTimerRearm
	outgoingResetTimerStop
)

func newOutgoingResetOwner(nextRSN uint32) outgoingResetOwner {
	return outgoingResetOwner{
		nextRSN:       nextRSN,
		requests:      map[uint32]*outgoingResetRequest{},
		queuedMarkers: map[uint16]int{},
		parked:        map[uint16]*parkedResetFIFO{},
	}
}

// admitMarker records that a reset marker for sid has been admitted into the
// pending queue, suspending sequence assignment for sid until the resulting
// outgoing reset request completes.
func (o *outgoingResetOwner) admitMarker(sid uint16) {
	if o.queuedMarkers == nil {
		o.queuedMarkers = map[uint16]int{}
	}
	o.queuedMarkers[sid]++
}

// park appends an unnumbered write or a reset marker to sid's parked FIFO.
func (o *outgoingResetOwner) park(sid uint16, entry []*chunkPayloadData) {
	if len(entry) == 0 {
		return
	}
	if o.parked == nil {
		o.parked = map[uint16]*parkedResetFIFO{}
	}
	fifo := o.parked[sid]
	if fifo == nil {
		fifo = &parkedResetFIFO{}
		o.parked[sid] = fifo
	}
	fifo.entries = append(fifo.entries, entry)
	o.parkedChunks += len(entry)
	for _, chunk := range entry {
		o.parkedDataBytes += len(chunk.userData)
	}
}

// request transitions popped reset markers into a new outstanding outgoing
// reset request, allocates the next RSN, captures the closing stream instances,
// and returns the RE-CONFIG chunk to transmit.
func (o *outgoingResetOwner) request(
	targets []*Stream,
	sids []uint16,
	senderLastTSN uint32,
) *chunkReconfig {
	if o.requests == nil {
		o.requests = map[uint32]*outgoingResetRequest{}
	}

	sidsCopy := slices.Clone(sids)
	targetsCopy := slices.Clone(targets)

	for _, sid := range sidsCopy {
		if count := o.queuedMarkers[sid]; count > 1 {
			o.queuedMarkers[sid] = count - 1
		} else {
			delete(o.queuedMarkers, sid)
		}
	}

	rsn := o.nextRSN
	o.nextRSN++

	chunk := &chunkReconfig{
		paramA: &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: rsn,
			senderLastTSN:                 senderLastTSN,
			streamIdentifiers:             sidsCopy,
		},
	}
	o.requests[rsn] = &outgoingResetRequest{
		chunk:   chunk,
		streams: targetsCopy,
		sids:    sidsCopy,
	}

	return chunk
}

// pending reports whether sequence assignment on sid is suspended by a queued
// reset marker or an outstanding outgoing reset request.
func (o *outgoingResetOwner) pending(sid uint16) bool {
	if o.queuedMarkers[sid] > 0 {
		return true
	}
	for _, req := range o.requests {
		if slices.Contains(req.sids, sid) {
			return true
		}
	}

	return false
}

// onResponse matches an inbound RE-CONFIG response against outstanding
// requests. For In Progress it requests a timer re-arm without completing the
// request. For terminal results it completes Success Performed against the
// captured stream instances, removes the request, stops the timer when idle,
// and drains parked entries in FIFO order for each affected identifier that is
// no longer suspended.
func (o *outgoingResetOwner) onResponse(
	rsn uint32,
	result reconfigResult,
) (outgoingResetTimerAction, [][]*chunkPayloadData) {
	req, ok := o.requests[rsn]
	if !ok {
		return outgoingResetTimerNone, nil
	}
	if result == reconfigResultInProgress {
		return outgoingResetTimerRearm, nil
	}

	if result == reconfigResultSuccessPerformed {
		for _, stream := range req.streams {
			if stream != nil {
				stream.resetOutgoingStreamSequenceNumbers()
			}
		}
	}

	delete(o.requests, rsn)

	timerAction := outgoingResetTimerNone
	if len(o.requests) == 0 {
		o.retransmit = false
		timerAction = outgoingResetTimerStop
	}

	var released [][]*chunkPayloadData
	for _, sid := range req.sids {
		released = o.drainParked(sid, released)
	}

	return timerAction, released
}

func (f *parkedResetFIFO) pop() ([]*chunkPayloadData, bool) {
	if f.head >= len(f.entries) {
		return nil, false
	}

	entry := f.entries[f.head]
	f.entries[f.head] = nil
	f.head++

	return entry, true
}

func (f *parkedResetFIFO) empty() bool {
	return f.head >= len(f.entries)
}

func (f *parkedResetFIFO) compact() {
	if f.head < 64 || f.head*2 < len(f.entries) {
		return
	}

	remaining := copy(f.entries, f.entries[f.head:])
	clear(f.entries[remaining:])
	f.entries = f.entries[:remaining]
	f.head = 0
}

func (o *outgoingResetOwner) drainParked(
	sid uint16,
	released [][]*chunkPayloadData,
) [][]*chunkPayloadData {
	if o.pending(sid) {
		return released
	}
	fifo := o.parked[sid]
	if fifo == nil {
		return released
	}

	for {
		entry, ok := fifo.pop()
		if !ok {
			break
		}
		if len(entry) == 0 {
			continue
		}
		if len(entry) == 1 && entry[0].isResetMarker() {
			o.parkedChunks--
			o.admitMarker(sid)
			released = append(released, entry)

			break
		}

		o.parkedChunks -= len(entry)
		for _, chunk := range entry {
			o.parkedDataBytes -= len(chunk.userData)
		}
		released = append(released, entry)
	}

	if fifo.empty() {
		delete(o.parked, sid)
	} else {
		fifo.compact()
	}

	return released
}

// onExpiry records a validated reconfiguration-timer expiry so the next
// retransmissions call returns all currently outstanding requests.
func (o *outgoingResetOwner) onExpiry() {
	if len(o.requests) == 0 {
		return
	}
	o.retransmit = true
}

// retransmissions returns the outstanding RE-CONFIG chunks scheduled by a
// validated expiry and clears the retransmission flag.
func (o *outgoingResetOwner) retransmissions() []*chunkReconfig {
	if !o.retransmit {
		return nil
	}
	o.retransmit = false
	if len(o.requests) == 0 {
		return nil
	}

	chunks := make([]*chunkReconfig, 0, len(o.requests))
	for _, req := range o.requests {
		chunks = append(chunks, req.chunk)
	}

	return chunks
}

// outstanding reports whether any outgoing reset request is awaiting a
// terminal response.
func (o *outgoingResetOwner) outstanding() bool {
	return len(o.requests) > 0
}

// hasParked reports whether any parked write chunks or reset markers remain.
func (o *outgoingResetOwner) hasParked() bool {
	return o.parkedChunks > 0
}

// parkedBytes returns the total user payload bytes currently parked.
func (o *outgoingResetOwner) parkedBytes() int {
	return o.parkedDataBytes
}

// reset discards all outstanding requests, queued markers, parked entries, and
// retry state, and sets the next RSN to allocate.
func (o *outgoingResetOwner) reset(nextRSN uint32) {
	o.nextRSN = nextRSN
	clear(o.requests)
	clear(o.queuedMarkers)
	clear(o.parked)
	o.parkedChunks = 0
	o.parkedDataBytes = 0
	o.retransmit = false
}
