// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertOwnerStreamCursors(
	t *testing.T,
	stream *Stream,
	expectedSSN uint16,
	expectedOrderedMID uint32,
	expectedUnorderedMID uint32,
) {
	t.Helper()

	stream.lock.RLock()
	defer stream.lock.RUnlock()

	assert.Equal(t, expectedSSN, stream.sequenceNumber)
	assert.Equal(t, expectedOrderedMID, stream.nextOrderedMID)
	assert.Equal(t, expectedUnorderedMID, stream.nextUnorderedMID)
}

func newTestResetStream(sid uint16, ssn uint16, orderedMID, unorderedMID uint32) *Stream {
	return &Stream{
		streamIdentifier: sid,
		sequenceNumber:   ssn,
		nextOrderedMID:   orderedMID,
		nextUnorderedMID: unorderedMID,
	}
}

func newTestParkedData(stream *Stream, payload string) []*chunkPayloadData {
	return []*chunkPayloadData{{
		stream:            stream,
		streamIdentifier:  stream.streamIdentifier,
		beginningFragment: true,
		endingFragment:    true,
		userData:          []byte(payload),
	}}
}

func newTestParkedMarker(stream *Stream) []*chunkPayloadData {
	return []*chunkPayloadData{{
		stream:            stream,
		streamIdentifier:  stream.streamIdentifier,
		beginningFragment: true,
		endingFragment:    true,
		userData:          nil,
	}}
}

func TestOutgoingResetOwner(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "consecutive RSN allocation across wrap and reset",
			run:  testOutgoingResetOwnerRSNAndReset,
		},
		{
			name: "queued and outstanding pending",
			run:  testOutgoingResetOwnerPending,
		},
		{
			name: "park and drain order stopping after parked marker",
			run:  testOutgoingResetOwnerParkAndDrain,
		},
		{
			name: "Success Performed zeroes only captured instances",
			run:  testOutgoingResetOwnerSuccessPerformed,
		},
		{
			name: "In Progress re-arms timer and preserves state",
			run:  testOutgoingResetOwnerInProgress,
		},
		{
			name: "Denied, NOP, Error, duplicate and unknown RSN",
			run:  testOutgoingResetOwnerDeniedDuplicateUnknown,
		},
		{
			name: "onExpiry with zero and one outstanding request",
			run:  testOutgoingResetOwnerExpiry,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}

func testOutgoingResetOwnerRSNAndReset(t *testing.T) {
	t.Helper()

	owner := newOutgoingResetOwner(math.MaxUint32)
	s1 := newTestResetStream(1, 2, 0, 0)
	s2 := newTestResetStream(2, 3, 0, 0)

	owner.admitMarker(1)
	first := owner.request([]*Stream{s1}, []uint16{1}, 100)
	firstParam, ok := first.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	assert.Equal(t, uint32(math.MaxUint32), firstParam.reconfigRequestSequenceNumber)
	assert.Equal(t, uint32(100), firstParam.senderLastTSN)
	assert.Equal(t, []uint16{1}, firstParam.streamIdentifiers)

	owner.admitMarker(2)
	second := owner.request([]*Stream{s2}, []uint16{2}, 101)
	secondParam, ok := second.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	assert.Equal(t, uint32(0), secondParam.reconfigRequestSequenceNumber)
	assert.Equal(t, uint32(101), secondParam.senderLastTSN)
	assert.Equal(t, []uint16{2}, secondParam.streamIdentifiers)

	owner.admitMarker(3)
	owner.park(1, newTestParkedData(s1, "parked"))
	owner.onExpiry()
	assert.True(t, owner.outstanding())
	assert.True(t, owner.hasParked())
	assert.Equal(t, len("parked"), owner.parkedBytes())

	owner.reset(42)
	assert.False(t, owner.outstanding())
	assert.False(t, owner.pending(1))
	assert.False(t, owner.pending(2))
	assert.False(t, owner.pending(3))
	assert.False(t, owner.hasParked())
	assert.Zero(t, owner.parkedBytes())
	assert.Empty(t, owner.retransmissions())

	owner.admitMarker(1)
	afterReset := owner.request([]*Stream{s1}, []uint16{1}, 200)
	afterParam, ok := afterReset.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	assert.Equal(t, uint32(42), afterParam.reconfigRequestSequenceNumber)
	assert.Equal(t, uint32(200), afterParam.senderLastTSN)
}

func testOutgoingResetOwnerPending(t *testing.T) {
	t.Helper()

	var owner outgoingResetOwner
	s1 := newTestResetStream(1, 1, 0, 0)

	assert.False(t, owner.pending(1))
	assert.False(t, owner.pending(2))
	assert.False(t, owner.outstanding())

	owner.admitMarker(1)
	assert.True(t, owner.pending(1))
	assert.False(t, owner.pending(2))
	assert.False(t, owner.outstanding())

	chunk := owner.request([]*Stream{s1}, []uint16{1}, 50)
	req, ok := chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	assert.True(t, owner.pending(1))
	assert.False(t, owner.pending(2))
	assert.True(t, owner.outstanding())

	action, released := owner.onResponse(req.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	assert.Empty(t, released)
	assert.False(t, owner.pending(1))
	assert.False(t, owner.outstanding())
}

func testOutgoingResetOwnerParkAndDrain(t *testing.T) {
	t.Helper()

	owner := newOutgoingResetOwner(10)
	first := newTestResetStream(1, 1, 0, 0)
	second := newTestResetStream(1, 0, 0, 0)
	third := newTestResetStream(1, 0, 0, 0)

	owner.admitMarker(1)
	firstReqChunk := owner.request([]*Stream{first}, []uint16{1}, 500)
	firstReq, ok := firstReqChunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	writeA := newTestParkedData(second, "alpha")
	writeB := newTestParkedData(second, "beta")
	marker := newTestParkedMarker(second)
	writeC := newTestParkedData(third, "gamma")

	owner.park(1, nil)
	owner.park(1, writeA)
	owner.park(1, writeB)
	owner.park(1, marker)
	owner.park(1, writeC)

	assert.True(t, owner.hasParked())
	assert.Equal(t, len("alpha")+len("beta")+len("gamma"), owner.parkedBytes())

	// Terminal response drains writes before the parked marker, releases the marker,
	// re-suspends SID 1 for that queued marker, and leaves writeC parked.
	action, released := owner.onResponse(firstReq.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	require.Len(t, released, 3)
	assert.Equal(t, writeA, released[0])
	assert.Equal(t, writeB, released[1])
	assert.Equal(t, marker, released[2])
	assert.True(t, owner.pending(1), "released reset marker must keep SID 1 suspended")
	assert.False(t, owner.outstanding())
	assert.True(t, owner.hasParked())
	assert.Equal(t, len("gamma"), owner.parkedBytes())

	// Building the second request transitions the queued marker to outstanding;
	// completing it drains writeC and ends suspension.
	secondReqChunk := owner.request([]*Stream{second}, []uint16{1}, 502)
	secondReq, ok := secondReqChunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	assert.True(t, owner.pending(1))

	action, released = owner.onResponse(secondReq.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	require.Len(t, released, 1)
	assert.Equal(t, writeC, released[0])
	assert.False(t, owner.pending(1))
	assert.False(t, owner.hasParked())
	assert.Zero(t, owner.parkedBytes())

	// Partial drain past the compaction threshold (63 writes + 1 marker = 64 drained,
	// 2 distinct trailing writes remaining) compacts in place and preserves FIFO order and bytes.
	owner.admitMarker(1)
	compactReqChunk := owner.request([]*Stream{first}, []uint16{1}, 510)
	compactReq, ok := compactReqChunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	prefixWrites := make([][]*chunkPayloadData, 63)
	for i := range prefixWrites {
		prefixWrites[i] = newTestParkedData(second, fmt.Sprintf("w-%02d", i))
		owner.park(1, prefixWrites[i])
	}
	compactMarker := newTestParkedMarker(second)
	owner.park(1, compactMarker)
	trailFirst := newTestParkedData(third, "trail-1")
	trailSecond := newTestParkedData(third, "trail-22")
	owner.park(1, trailFirst)
	owner.park(1, trailSecond)

	action, released = owner.onResponse(compactReq.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	require.Len(t, released, 64)
	for i, write := range prefixWrites {
		assert.Equal(t, write, released[i])
	}
	assert.Equal(t, compactMarker, released[63])
	assert.True(t, owner.pending(1))
	assert.True(t, owner.hasParked())
	assert.Equal(t, len("trail-1")+len("trail-22"), owner.parkedBytes())

	nextReqChunk := owner.request([]*Stream{second}, []uint16{1}, 575)
	nextReq, ok := nextReqChunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	action, released = owner.onResponse(nextReq.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	require.Len(t, released, 2)
	assert.Equal(t, trailFirst, released[0])
	assert.Equal(t, trailSecond, released[1])
	assert.False(t, owner.pending(1))
	assert.False(t, owner.hasParked())
	assert.Zero(t, owner.parkedBytes())
}

func testOutgoingResetOwnerSuccessPerformed(t *testing.T) {
	t.Helper()

	owner := newOutgoingResetOwner(7)
	capturedA := newTestResetStream(1, 5, 11, 22)
	capturedB := newTestResetStream(2, 6, 12, 23)
	replacement := newTestResetStream(1, 9, 13, 24)

	owner.admitMarker(1)
	owner.admitMarker(2)
	chunk := owner.request([]*Stream{capturedA, capturedB}, []uint16{1, 2}, 700)
	req, ok := chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	action, released := owner.onResponse(req.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	assert.Empty(t, released)

	assertOwnerStreamCursors(t, capturedA, 0, 0, 0)
	assertOwnerStreamCursors(t, capturedB, 0, 0, 0)
	assertOwnerStreamCursors(t, replacement, 9, 13, 24)
}

func testOutgoingResetOwnerInProgress(t *testing.T) {
	t.Helper()

	owner := newOutgoingResetOwner(20)
	closing := newTestResetStream(1, 4, 8, 9)
	replacement := newTestResetStream(1, 0, 0, 0)

	owner.admitMarker(1)
	chunk := owner.request([]*Stream{closing}, []uint16{1}, 800)
	req, ok := chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	owner.park(1, newTestParkedData(replacement, "waiting"))

	action, released := owner.onResponse(req.reconfigRequestSequenceNumber, reconfigResultInProgress)
	assert.Equal(t, outgoingResetTimerRearm, action)
	assert.Empty(t, released)
	assert.True(t, owner.outstanding())
	assert.True(t, owner.pending(1))
	assert.True(t, owner.hasParked())
	assert.Equal(t, len("waiting"), owner.parkedBytes())
	assertOwnerStreamCursors(t, closing, 4, 8, 9)
}

func testOutgoingResetOwnerDeniedDuplicateUnknown(t *testing.T) {
	t.Helper()

	owner := newOutgoingResetOwner(30)
	s1 := newTestResetStream(1, 3, 4, 5)
	s2 := newTestResetStream(2, 6, 7, 8)
	s3 := newTestResetStream(3, 9, 10, 11)

	owner.admitMarker(1)
	req1Chunk := owner.request([]*Stream{s1}, []uint16{1}, 900)
	req1, ok := req1Chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	owner.admitMarker(2)
	req2Chunk := owner.request([]*Stream{s2}, []uint16{2}, 901)
	req2, ok := req2Chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	owner.admitMarker(3)
	req3Chunk := owner.request([]*Stream{s3}, []uint16{3}, 902)
	req3, ok := req3Chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)

	parked1 := newTestParkedData(s1, "after-denied")
	owner.park(1, parked1)

	// Denied while other requests remain outstanding: timer stays running (none),
	// cursors stay unchanged, parked entries drain.
	action, released := owner.onResponse(req1.reconfigRequestSequenceNumber, reconfigResultDenied)
	assert.Equal(t, outgoingResetTimerNone, action)
	require.Len(t, released, 1)
	assert.Equal(t, parked1, released[0])
	assert.False(t, owner.pending(1))
	assert.True(t, owner.outstanding())
	assertOwnerStreamCursors(t, s1, 3, 4, 5)

	// Duplicate and unknown RSNs have no effect.
	for _, rsn := range []uint32{req1.reconfigRequestSequenceNumber, req3.reconfigRequestSequenceNumber + 99} {
		action, released = owner.onResponse(rsn, reconfigResultSuccessPerformed)
		assert.Equal(t, outgoingResetTimerNone, action)
		assert.Empty(t, released)
		assertOwnerStreamCursors(t, s1, 3, 4, 5)
		assertOwnerStreamCursors(t, s2, 6, 7, 8)
		assertOwnerStreamCursors(t, s3, 9, 10, 11)
	}

	// Success NOP and Error results remove requests without zeroing cursors;
	// removing the last outstanding request returns timer stop.
	action, released = owner.onResponse(req2.reconfigRequestSequenceNumber, reconfigResultSuccessNOP)
	assert.Equal(t, outgoingResetTimerNone, action)
	assert.Empty(t, released)
	assert.True(t, owner.outstanding())
	assertOwnerStreamCursors(t, s2, 6, 7, 8)

	action, released = owner.onResponse(req3.reconfigRequestSequenceNumber, reconfigResultErrorWrongSSN)
	assert.Equal(t, outgoingResetTimerStop, action)
	assert.Empty(t, released)
	assert.False(t, owner.outstanding())
	assertOwnerStreamCursors(t, s3, 9, 10, 11)
}

func testOutgoingResetOwnerExpiry(t *testing.T) {
	t.Helper()

	owner := newOutgoingResetOwner(100)
	s1 := newTestResetStream(1, 1, 0, 0)
	s2 := newTestResetStream(2, 1, 0, 0)

	// Zero outstanding requests: expiry must not arm a retry that leaks onto a later request.
	owner.onExpiry()
	owner.admitMarker(1)
	req1Chunk := owner.request([]*Stream{s1}, []uint16{1}, 1000)
	req1, ok := req1Chunk.paramA.(*paramOutgoingResetRequest)
	require.True(t, ok)
	assert.Empty(t, owner.retransmissions())

	// One outstanding request: expiry schedules its retransmission once.
	owner.onExpiry()
	chunks := owner.retransmissions()
	require.Len(t, chunks, 1)
	assert.Same(t, req1Chunk, chunks[0])
	assert.Empty(t, owner.retransmissions())

	// Completing the last request after an expiry clears the pending retransmission flag
	// before any retransmissions() call, so a later request is not retransmitted spuriously.
	owner.onExpiry()
	action, released := owner.onResponse(req1.reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assert.Equal(t, outgoingResetTimerStop, action)
	assert.Empty(t, released)

	owner.admitMarker(2)
	_ = owner.request([]*Stream{s2}, []uint16{2}, 1001)
	assert.Empty(t, owner.retransmissions())
}
