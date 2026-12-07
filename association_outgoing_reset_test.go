// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type resetCountingScheduler struct {
	InterleavingStreamScheduler
	resets int
}

func (s *resetCountingScheduler) Reset() {
	s.resets++
	s.InterleavingStreamScheduler.Reset()
}

func gatherTestDataAndResetRequests(
	t *testing.T,
	assoc *Association,
) ([]*chunkPayloadData, []*paramOutgoingResetRequest) {
	t.Helper()

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)

	var (
		dataChunks    []*chunkPayloadData
		resetRequests []*paramOutgoingResetRequest
	)
	for _, raw := range rawPackets {
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(true, raw))
		for _, chk := range pkt.chunks {
			switch typed := chk.(type) {
			case *chunkPayloadData:
				dataChunks = append(dataChunks, typed)
			case *chunkReconfig:
				if req, ok := typed.paramA.(*paramOutgoingResetRequest); ok {
					resetRequests = append(resetRequests, req)
				}
			}
		}
	}

	return dataChunks, resetRequests
}

func assertStreamOutboundCursors(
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

func resetTestModes() []struct {
	name        string
	interleaved bool
} {
	return []struct {
		name        string
		interleaved bool
	}{
		{name: "DATA mode", interleaved: false},
		{name: "I-DATA mode", interleaved: true},
	}
}

func TestAssociationOutgoingResetCompletesClosingInstance(t *testing.T) {
	for _, tc := range resetTestModes() {
		t.Run(tc.name, func(t *testing.T) {
			const sid uint16 = 1

			assoc := createTestAssociation(t, Config{MinCwnd: 65536})
			t.Cleanup(func() {
				assoc.closeAllTimers()
				assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
			})
			assoc.setState(established)
			assoc.setRWND(65536)
			assoc.useInterleaving = tc.interleaved
			require.NoError(t, assoc.pendingQueue.setInterleaving(tc.interleaved))

			closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = closing.WriteSCTP([]byte("closing-ordered"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			if tc.interleaved {
				closing.SetReliabilityParams(true, ReliabilityTypeReliable, 0)
				_, err = closing.WriteSCTP([]byte("closing-unordered"), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
			}
			_, initialClosingResets := gatherTestDataAndResetRequests(t, assoc)
			require.Empty(t, initialClosingResets)

			// Crossing peer reset detaches the still-open closing instance from the registry.
			detachStreamsViaInboundReset(t, assoc, 1, sid)

			replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NotSame(t, closing, replacement)

			// Advance the replacement's cursors before the detached closing instance initiates reset.
			for range 3 {
				_, err = replacement.WriteSCTP([]byte("replacement"), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
			}
			initialChunks, initialResets := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, initialChunks, 3)
			require.Empty(t, initialResets)

			require.NoError(t, closing.Close())
			_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, resetRequests, 1)
			require.Equal(t, []uint16{sid}, resetRequests[0].streamIdentifiers)
			localRSN := resetRequests[0].reconfigRequestSequenceNumber

			if tc.interleaved {
				assertStreamOutboundCursors(t, closing, 0, 1, 1)
			} else {
				assertStreamOutboundCursors(t, closing, 1, 0, 0)
			}

			// Success Performed must zero only the closing instance, not the replacement.
			assoc.lock.Lock()
			respPackets, err := assoc.handleReconfig(&chunkReconfig{
				paramA: &paramReconfigResponse{
					reconfigResponseSequenceNumber: localRSN,
					result:                         reconfigResultSuccessPerformed,
				},
			})
			stillOutstanding := assoc.outgoingResets.outstanding()
			assoc.lock.Unlock()
			require.NoError(t, err)
			assert.Empty(t, respPackets)
			assert.False(t, stillOutstanding)

			assertStreamOutboundCursors(t, closing, 0, 0, 0)

			_, err = replacement.WriteSCTP([]byte("after-reset"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			afterChunks, afterResets := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, afterChunks, 1)
			require.Empty(t, afterResets)
			if tc.interleaved {
				assert.Equal(t, uint32(3), afterChunks[0].messageIdentifier)
			} else {
				assert.Equal(t, uint16(3), afterChunks[0].streamSequenceNumber)
			}

			// Denied removes the request without touching cursors; duplicate and unknown RSNs do nothing.
			require.NoError(t, replacement.Close())
			_, deniedRequests := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, deniedRequests, 1)
			deniedRSN := deniedRequests[0].reconfigRequestSequenceNumber

			assoc.lock.Lock()
			respPackets, err = assoc.handleReconfig(&chunkReconfig{
				paramA: &paramReconfigResponse{
					reconfigResponseSequenceNumber: deniedRSN,
					result:                         reconfigResultDenied,
				},
			})
			deniedOutstanding := assoc.outgoingResets.outstanding()
			assoc.lock.Unlock()
			require.NoError(t, err)
			assert.Empty(t, respPackets)
			assert.False(t, deniedOutstanding)

			expectedSSN := uint16(4)
			expectedOrderedMID := uint32(0)
			if tc.interleaved {
				expectedSSN = 0
				expectedOrderedMID = 4
			}
			assertStreamOutboundCursors(t, replacement, expectedSSN, expectedOrderedMID, 0)

			for _, rsn := range []uint32{deniedRSN, deniedRSN + 100} {
				assoc.lock.Lock()
				respPackets, err = assoc.handleReconfig(&chunkReconfig{
					paramA: &paramReconfigResponse{
						reconfigResponseSequenceNumber: rsn,
						result:                         reconfigResultSuccessPerformed,
					},
				})
				stillOutstanding := assoc.outgoingResets.outstanding()
				assoc.lock.Unlock()
				require.NoError(t, err)
				assert.Empty(t, respPackets)
				assert.False(t, stillOutstanding)
				assertStreamOutboundCursors(t, replacement, expectedSSN, expectedOrderedMID, 0)
			}
		})
	}
}

func TestAssociationTeardownReleasesOutgoingResetStreams(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interleaved bool
	}{
		{name: "DATA teardown", interleaved: false},
		{name: "I-DATA teardown", interleaved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localConn, peerConn := net.Pipe()
			t.Cleanup(func() {
				_ = peerConn.Close()
			})

			var (
				scheduler *resetCountingScheduler
				opts      []AssociationOption
			)
			if tc.interleaved {
				scheduler = &resetCountingScheduler{
					InterleavingStreamScheduler: newRoundRobinPendingQueuePolicy(),
				}
				opts = append(opts, WithInterleavingOptions(
					WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler {
						return scheduler
					}),
				))
			}

			assoc := createTestAssociationWithOptions(t, Config{NetConn: localConn}, opts...)
			assoc.setState(established)
			assoc.useInterleaving = tc.interleaved
			require.NoError(t, assoc.pendingQueue.setInterleaving(tc.interleaved))
			go assoc.readLoop()
			t.Cleanup(func() {
				_ = assoc.Close()
			})

			gatheredStream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NoError(t, gatheredStream.Close())
			_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, resetRequests, 1)

			queuedStream, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NoError(t, queuedStream.Close())

			assoc.lock.Lock()
			replies, err := assoc.handleReconfig(&chunkReconfig{
				paramA: &paramOutgoingResetRequest{
					reconfigRequestSequenceNumber: 1,
					senderLastTSN:                 assoc.peerLastTSN(),
					streamIdentifiers:             []uint16{1, 2},
				},
			})
			streamsBeforeClose := len(assoc.streams)
			outstandingBeforeClose := assoc.outgoingResets.outstanding()
			pendingBeforeClose := assoc.pendingQueue.size()
			queuedMarker := assoc.pendingQueue.peek()
			assoc.lock.Unlock()
			require.NoError(t, err)
			requireInboundResetResult(t, replies, 1, reconfigResultSuccessPerformed)
			require.Zero(t, streamsBeforeClose)
			require.True(t, outstandingBeforeClose)
			require.Equal(t, 1, pendingBeforeClose)
			require.NotNil(t, queuedMarker)
			require.Same(t, queuedStream, queuedMarker.stream)

			// Park a write and a marker while SID 1 is suspended so teardown must clear them too.
			parkedStream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = parkedStream.WriteSCTP([]byte("parked-before-teardown"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NoError(t, parkedStream.Close())
			require.Positive(t, assoc.BufferedAmount())

			require.NoError(t, assoc.Close())

			assoc.lock.RLock()
			outstandingAfterClose := assoc.outgoingResets.outstanding()
			pendingSID1AfterClose := assoc.outgoingResets.pending(1)
			pendingSID2AfterClose := assoc.outgoingResets.pending(2)
			hasParkedAfterClose := assoc.outgoingResets.hasParked()
			parkedBytesAfterClose := assoc.outgoingResets.parkedBytes()
			pendingAfterClose := assoc.pendingQueue.size()
			peekAfterClose := assoc.pendingQueue.peek()
			pendingBytesAfterClose := assoc.pendingQueue.getNumBytes()
			assoc.lock.RUnlock()

			assert.False(t, outstandingAfterClose)
			assert.False(t, pendingSID1AfterClose)
			assert.False(t, pendingSID2AfterClose)
			assert.False(t, hasParkedAfterClose)
			assert.Zero(t, parkedBytesAfterClose)
			assert.Zero(t, pendingAfterClose)
			assert.Nil(t, peekAfterClose)
			assert.Zero(t, pendingBytesAfterClose)
			if tc.interleaved {
				assert.Equal(t, 2, scheduler.resets)
			}
		})
	}
}

func detachStreamsViaInboundReset(t *testing.T, assoc *Association, rsn uint32, sids ...uint16) {
	t.Helper()

	assoc.lock.Lock()
	replies, err := assoc.handleReconfig(&chunkReconfig{
		paramA: &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: rsn,
			senderLastTSN:                 assoc.peerLastTSN(),
			streamIdentifiers:             sids,
		},
	})
	assoc.lock.Unlock()
	require.NoError(t, err)
	requireInboundResetResult(t, replies, rsn, reconfigResultSuccessPerformed)
}

func deliverOutgoingResetResponse(
	t *testing.T,
	assoc *Association,
	rsn uint32,
	result reconfigResult,
) {
	t.Helper()

	assoc.lock.Lock()
	respPackets, err := assoc.handleReconfig(&chunkReconfig{
		paramA: &paramReconfigResponse{
			reconfigResponseSequenceNumber: rsn,
			result:                         result,
		},
	})
	assoc.lock.Unlock()
	require.NoError(t, err)
	assert.Empty(t, respPackets)
}

func newEstablishedResetTestAssociation(t *testing.T, cfg Config, interleaved bool) *Association {
	t.Helper()

	if cfg.MinCwnd == 0 {
		cfg.MinCwnd = 65536
	}
	assoc := createTestAssociation(t, cfg)
	t.Cleanup(func() {
		assoc.closeAllTimers()
		assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
	})
	assoc.setState(established)
	assoc.setRWND(65536)
	assoc.useInterleaving = interleaved
	require.NoError(t, assoc.pendingQueue.setInterleaving(interleaved))

	return assoc
}

func drainSignalCh(ch <-chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func TestAssociationOutgoingResetSuspendsIdentifier(t *testing.T) {
	t.Run("crossing", testOutgoingResetSuspendsCrossing)
	t.Run("DCEP", testOutgoingResetSuspendsDCEP)
	t.Run("race", testOutgoingResetSuspendsRace)
	t.Run("result", testOutgoingResetSuspendsResult)
	t.Run("blocking-write", testOutgoingResetSuspendsBlockingWrite)
	t.Run("restart", testOutgoingResetSuspendsRestart)
}

func testOutgoingResetSuspendsCrossing(t *testing.T) {
	for _, tc := range resetTestModes() {
		t.Run(tc.name, func(t *testing.T) {
			const sid uint16 = 1

			assoc := newEstablishedResetTestAssociation(t, Config{}, tc.interleaved)

			closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = closing.WriteSCTP([]byte("closing-0"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NoError(t, closing.Close())

			// Crossing peer reset detaches closing while its marker is still queued.
			detachStreamsViaInboundReset(t, assoc, 1, sid)

			replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NotSame(t, closing, replacement)

			// Queued step: write returns success, parked unnumbered, buffered amount charged.
			n, err := replacement.WriteSCTP([]byte("rep-0"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assert.Equal(t, len("rep-0"), n)
			assertStreamOutboundCursors(t, replacement, 0, 0, 0)
			assert.Equal(t, uint64(len("rep-0")), replacement.BufferedAmount())
			assert.Equal(t, len("closing-0")+len("rep-0"), assoc.BufferedAmount())
			assoc.lock.RLock()
			pendingDuringQueued := assoc.pendingQueue.size()
			assoc.lock.RUnlock()
			assert.Equal(t, 2, pendingDuringQueued, "only closing's DATA and reset marker may be in pendingQueue")

			// Empty-write step: returns (0, nil) and is never parked.
			n, err = replacement.WriteSCTP(nil, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assert.Zero(t, n)
			assertStreamOutboundCursors(t, replacement, 0, 0, 0)
			assert.Equal(t, uint64(len("rep-0")), replacement.BufferedAmount())
			assert.Equal(t, len("closing-0")+len("rep-0"), assoc.BufferedAmount())

			// Outstanding step: gather pops closing's DATA and reset request, leaving rep-0 parked.
			gatheredData, resetRequests := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, gatheredData, 1)
			assert.Equal(t, []byte("closing-0"), gatheredData[0].userData)
			require.Len(t, resetRequests, 1)
			require.Equal(t, []uint16{sid}, resetRequests[0].streamIdentifiers)
			localRSN := resetRequests[0].reconfigRequestSequenceNumber

			for _, payload := range []string{"rep-1", "rep-2"} {
				n, err = replacement.WriteSCTP([]byte(payload), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				assert.Equal(t, len(payload), n)
			}
			assertStreamOutboundCursors(t, replacement, 0, 0, 0)
			assert.Equal(t, uint64(15), replacement.BufferedAmount())
			assert.Equal(t, len("closing-0")+15, assoc.BufferedAmount())

			midData, midResets := gatherTestDataAndResetRequests(t, assoc)
			assert.Empty(t, midData)
			assert.Empty(t, midResets)

			// Completion step: Success Performed zeroes closing, drains parked writes in order, wakes writeLoop.
			drainSignalCh(assoc.awakeWriteLoopCh)
			deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultSuccessPerformed)

			assoc.lock.RLock()
			stillOutstanding := assoc.outgoingResets.outstanding()
			assoc.lock.RUnlock()
			assert.False(t, stillOutstanding)
			assertStreamOutboundCursors(t, closing, 0, 0, 0)
			select {
			case <-assoc.awakeWriteLoopCh:
			default:
				assert.Fail(t, "draining parked writes must wake writeLoop")
			}

			if tc.interleaved {
				assertStreamOutboundCursors(t, replacement, 0, 3, 0)
			} else {
				assertStreamOutboundCursors(t, replacement, 3, 0, 0)
			}

			// Next new write follows the drained writes.
			_, err = replacement.WriteSCTP([]byte("rep-3"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			releasedData, releasedResets := gatherTestDataAndResetRequests(t, assoc)
			assert.Empty(t, releasedResets)
			require.Len(t, releasedData, 4)
			expectedPayloads := []string{"rep-0", "rep-1", "rep-2", "rep-3"}
			for i, chunk := range releasedData {
				assert.Equal(t, []byte(expectedPayloads[i]), chunk.userData)
				assert.False(t, chunk.unordered)
				if tc.interleaved {
					assert.Equal(t, uint32(i), chunk.messageIdentifier)
				} else {
					assert.Equal(t, uint16(i), chunk.streamSequenceNumber)
				}
			}
		})
	}
}

func testOutgoingResetSuspendsDCEP(t *testing.T) {
	for _, tc := range resetTestModes() {
		t.Run(tc.name, func(t *testing.T) {
			const sid uint16 = 1

			assoc := newEstablishedResetTestAssociation(t, Config{}, tc.interleaved)

			closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = closing.WriteSCTP([]byte("closing"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NoError(t, closing.Close())

			_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, resetRequests, 1)
			localRSN := resetRequests[0].reconfigRequestSequenceNumber

			detachStreamsViaInboundReset(t, assoc, 1, sid)

			replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCDCEP)
			require.NoError(t, err)
			require.NotSame(t, closing, replacement)

			// First parked write is DCEP ACK; then flip stream to unordered and park a binary write.
			_, err = replacement.WriteSCTP([]byte{0x02}, PayloadTypeWebRTCDCEP)
			require.NoError(t, err)
			replacement.SetReliabilityParams(true, ReliabilityTypeReliable, 0)
			_, err = replacement.WriteSCTP([]byte("bin"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			assertStreamOutboundCursors(t, replacement, 0, 0, 0)
			preData, preResets := gatherTestDataAndResetRequests(t, assoc)
			assert.Empty(t, preData)
			assert.Empty(t, preResets)

			deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultSuccessPerformed)

			releasedData, releasedResets := gatherTestDataAndResetRequests(t, assoc)
			assert.Empty(t, releasedResets)
			require.Len(t, releasedData, 2)

			// In DATA mode the message policy serves its unordered FIFO before its ordered FIFO;
			// in I-DATA mode both chunks stay in the per-stream FIFO in drain order.
			dcepChunk, binChunk := releasedData[0], releasedData[1]
			if !tc.interleaved {
				binChunk, dcepChunk = releasedData[0], releasedData[1]
			}

			assert.Equal(t, []byte{0x02}, dcepChunk.userData)
			assert.Equal(t, PayloadTypeWebRTCDCEP, dcepChunk.payloadType)
			assert.False(t, dcepChunk.unordered)

			assert.Equal(t, []byte("bin"), binChunk.userData)
			assert.Equal(t, PayloadTypeWebRTCBinary, binChunk.payloadType)
			assert.True(t, binChunk.unordered)

			if tc.interleaved {
				assert.Equal(t, uint32(0), dcepChunk.messageIdentifier)
				assert.Equal(t, uint32(0), binChunk.messageIdentifier)
				assertStreamOutboundCursors(t, replacement, 0, 1, 1)
			} else {
				assert.Equal(t, uint16(0), dcepChunk.streamSequenceNumber)
				assert.Equal(t, uint16(1), binChunk.streamSequenceNumber)
				assertStreamOutboundCursors(t, replacement, 1, 0, 0)
			}
		})
	}
}

func testOutgoingResetSuspendsRace(t *testing.T) {
	const sid uint16 = 1

	assoc := newEstablishedResetTestAssociation(t, Config{}, false)

	closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	detachStreamsViaInboundReset(t, assoc, 1, sid)

	replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NotSame(t, closing, replacement)

	// Packetize before the marker is queued, then close the other instance, then admit.
	chunks, generation, err := replacement.packetize([]byte("raced"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing.Close())
	require.NoError(t, assoc.sendPayloadData(context.Background(), replacement, generation, chunks))

	assertStreamOutboundCursors(t, replacement, 0, 0, 0)
	dataChunks, resetRequests := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, dataChunks)
	require.Len(t, resetRequests, 1)

	deliverOutgoingResetResponse(t, assoc, resetRequests[0].reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)

	releasedData, releasedResets := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, releasedResets)
	require.Len(t, releasedData, 1)
	assert.Equal(t, []byte("raced"), releasedData[0].userData)
	assert.Equal(t, uint16(0), releasedData[0].streamSequenceNumber)
}

func testOutgoingResetSuspendsResult(t *testing.T) {
	t.Run("InProgress, Close while parked, and Denied", testOutgoingResetSuspendsInProgressCloseDenied)
	t.Run("shutdown waits for parked DATA", testOutgoingResetSuspendsShutdown)
}

func testOutgoingResetSuspendsInProgressCloseDenied(t *testing.T) {
	const sid uint16 = 1

	assoc := newEstablishedResetTestAssociation(t, Config{}, false)

	closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing.WriteSCTP([]byte("closing"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing.Close())

	_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, resetRequests, 1)
	localRSN := resetRequests[0].reconfigRequestSequenceNumber

	detachStreamsViaInboundReset(t, assoc, 1, sid)

	replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = replacement.WriteSCTP([]byte("during-in-progress"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	// In Progress keeps the request, re-arms the timer, and keeps entries parked.
	assoc.lock.Lock()
	assoc.tReconfig.stop()
	assoc.lock.Unlock()
	deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultInProgress)

	assoc.lock.RLock()
	stillOutstanding := assoc.outgoingResets.outstanding()
	timerRunning := assoc.tReconfig.isRunning()
	assoc.lock.RUnlock()
	assert.True(t, stillOutstanding)
	assert.True(t, timerRunning)
	assertStreamOutboundCursors(t, replacement, 0, 0, 0)

	// Write and Close while suspended: marker parks behind earlier parked writes.
	_, err = replacement.WriteSCTP([]byte("before-close"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, replacement.Close())

	// A third instance opens and writes behind the parked marker.
	detachStreamsViaInboundReset(t, assoc, 2, sid)
	third, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NotSame(t, replacement, third)
	_, err = third.WriteSCTP([]byte("after-second-close"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	assoc.lock.RLock()
	pendingBeforeDenied := assoc.pendingQueue.size()
	assoc.lock.RUnlock()
	assert.Zero(t, pendingBeforeDenied)

	// Denied leaves closing's cursors unchanged, drains up through replacement's marker, and stops.
	deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultDenied)

	assertStreamOutboundCursors(t, closing, 1, 0, 0)
	assertStreamOutboundCursors(t, replacement, 2, 0, 0)
	assertStreamOutboundCursors(t, third, 0, 0, 0)

	assoc.lock.RLock()
	pendingAfterDenied := assoc.pendingQueue.size()
	assoc.lock.RUnlock()
	assert.Equal(t, 3, pendingAfterDenied, "pendingQueue must hold the two writes and the parked marker only")

	dataChunks, nextResets := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, dataChunks, 2)
	assert.Equal(t, []byte("during-in-progress"), dataChunks[0].userData)
	assert.Equal(t, uint16(0), dataChunks[0].streamSequenceNumber)
	assert.Equal(t, []byte("before-close"), dataChunks[1].userData)
	assert.Equal(t, uint16(1), dataChunks[1].streamSequenceNumber)
	require.Len(t, nextResets, 1)
	assert.Equal(t, []uint16{sid}, nextResets[0].streamIdentifiers)
	assertStreamOutboundCursors(t, third, 0, 0, 0)

	// Completing the second request releases third's parked write.
	deliverOutgoingResetResponse(t, assoc, nextResets[0].reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)
	assertStreamOutboundCursors(t, replacement, 0, 0, 0)

	finalData, finalResets := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, finalResets)
	require.Len(t, finalData, 1)
	assert.Equal(t, []byte("after-second-close"), finalData[0].userData)
	assert.Equal(t, uint16(0), finalData[0].streamSequenceNumber)
}

func gatherTestDataAndShutdown(t *testing.T, assoc *Association) ([]*chunkPayloadData, bool) {
	t.Helper()

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)

	var (
		dataChunks    []*chunkPayloadData
		foundShutdown bool
	)
	for _, raw := range rawPackets {
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(true, raw))
		for _, chk := range pkt.chunks {
			switch typed := chk.(type) {
			case *chunkPayloadData:
				dataChunks = append(dataChunks, typed)
			case *chunkShutdown:
				foundShutdown = true
			}
		}
	}

	return dataChunks, foundShutdown
}

func testOutgoingResetSuspendsShutdown(t *testing.T) {
	const sid uint16 = 1

	assoc := newEstablishedResetTestAssociation(t, Config{}, false)

	closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing.WriteSCTP([]byte("closing"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing.Close())

	closingData, resetRequests := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, closingData, 1)
	require.Len(t, resetRequests, 1)
	localRSN := resetRequests[0].reconfigRequestSequenceNumber

	// Acknowledge closing's DATA so only the parked write keeps data buffered.
	assoc.lock.Lock()
	require.NoError(t, assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck:               closingData[0].tsn,
		advertisedReceiverWindowCredit: 65536,
	}))
	assoc.lock.Unlock()

	detachStreamsViaInboundReset(t, assoc, 1, sid)
	replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = replacement.WriteSCTP([]byte("parked-before-shutdown"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	assert.Equal(t, len("parked-before-shutdown"), assoc.BufferedAmount())

	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	shutdownErrCh := make(chan error, 1)
	go func() {
		shutdownErrCh <- assoc.Shutdown(shutdownCtx)
	}()
	t.Cleanup(func() {
		cancelShutdown()
		<-shutdownErrCh
	})

	require.Eventually(t, func() bool {
		return assoc.getState() == shutdownPending
	}, time.Second, time.Millisecond)

	// While parked, gather emits no SHUTDOWN chunk and stays in shutdownPending.
	_, foundShutdown := gatherTestDataAndShutdown(t, assoc)
	assert.False(t, foundShutdown)
	assert.Equal(t, shutdownPending, assoc.getState())

	// Releasing the reset drains the parked write; gather sends DATA and still no SHUTDOWN.
	deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultSuccessPerformed)

	drainedData, foundShutdown := gatherTestDataAndShutdown(t, assoc)
	assert.False(t, foundShutdown)
	require.Len(t, drainedData, 1)
	assert.Equal(t, []byte("parked-before-shutdown"), drainedData[0].userData)
	assert.Equal(t, uint16(0), drainedData[0].streamSequenceNumber)
	assert.Equal(t, shutdownPending, assoc.getState())

	// Acknowledging the drained DATA advances shutdown and emits SHUTDOWN.
	assoc.lock.Lock()
	require.NoError(t, assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck:               drainedData[0].tsn,
		advertisedReceiverWindowCredit: 65536,
	}))
	assoc.lock.Unlock()
	assert.Equal(t, shutdownSent, assoc.getState())

	_, foundShutdown = gatherTestDataAndShutdown(t, assoc)
	assert.True(t, foundShutdown)
}

type waitEntryContext struct {
	once    sync.Once
	entered chan struct{}
	done    chan struct{}
}

func newWaitEntryContext(t *testing.T) *waitEntryContext {
	t.Helper()

	ctx := &waitEntryContext{
		entered: make(chan struct{}),
		done:    make(chan struct{}),
	}
	t.Cleanup(func() { close(ctx.done) })

	return ctx
}

func (c *waitEntryContext) Deadline() (time.Time, bool) { return time.Time{}, false }

func (c *waitEntryContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.entered) })

	return c.done
}

func (c *waitEntryContext) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

func (c *waitEntryContext) Value(any) any { return nil }

func startBlockedSend(
	t *testing.T,
	assoc *Association,
	stream *Stream,
	payload []byte,
) <-chan error {
	t.Helper()

	chunks, generation, err := stream.packetize(payload, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	waitCtx := newWaitEntryContext(t)
	errCh := make(chan error, 1)
	go func() {
		errCh <- assoc.sendPayloadData(waitCtx, stream, generation, chunks)
	}()

	select {
	case <-waitCtx.entered:
	case <-time.After(time.Second):
		require.FailNow(t, "writer did not reach sendPayloadData reservation wait")
	}

	return errCh
}

func awaitWriteResult(t *testing.T, errCh <-chan error, timeoutMsg string) {
	t.Helper()

	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, timeoutMsg)
	}
}

func assertDrainWokeWriteLoopOnly(t *testing.T, assoc *Association) {
	t.Helper()

	select {
	case <-assoc.awakeWriteLoopCh:
	default:
		assert.Fail(t, "drain must wake writeLoop")
	}
	select {
	case <-assoc.writeNotify:
		assert.Fail(t, "drain must never wake blocked writers")
	default:
	}
}

func testOutgoingResetSuspendsBlockingWrite(t *testing.T) {
	t.Run("awakened writer parks without taking reservation", testOutgoingResetSuspendsBlockingWriteSingle)
	t.Run("awakened suspended writer relays wakeup to concurrent waiter", testOutgoingResetSuspendsBlockingWriteRelay)
}

func testOutgoingResetSuspendsBlockingWriteSingle(t *testing.T) {
	const sid uint16 = 1

	assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)

	closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing.WriteSCTP([]byte("closing"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing.Close())

	_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, resetRequests, 1)
	localRSN := resetRequests[0].reconfigRequestSequenceNumber

	detachStreamsViaInboundReset(t, assoc, 1, sid)
	replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	// Hold an existing blocking-write reservation so replacement blocks in sendPayloadData.
	assoc.lock.Lock()
	assoc.writePending = true
	drainSignalCh(assoc.writeNotify)
	assoc.lock.Unlock()

	writeErrCh := startBlockedSend(t, assoc, replacement, []byte("blocked-parked"))

	select {
	case err = <-writeErrCh:
		require.FailNowf(t, "write returned while writePending was set", "err=%v", err)
	default:
	}

	// Clear the reservation; the woken writer revalidates and parks without setting writePending.
	assoc.lock.Lock()
	assoc.notifyBlockWritable()
	assoc.lock.Unlock()

	awaitWriteResult(t, writeErrCh, "blocked writer did not wake and park")

	assoc.lock.RLock()
	pendingAfterPark := assoc.writePending
	queueSizeAfterPark := assoc.pendingQueue.size()
	assoc.lock.RUnlock()
	require.False(t, pendingAfterPark, "parking must neither set nor clear writePending")
	require.Zero(t, queueSizeAfterPark)
	assertStreamOutboundCursors(t, replacement, 0, 0, 0)

	// A second write while suspended also parks without taking a reservation.
	_, err = replacement.WriteSCTP([]byte("second-parked"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	assoc.lock.RLock()
	assert.False(t, assoc.writePending)
	assoc.lock.RUnlock()

	// Drain pushes both writes together, sets writePending once, wakes writeLoop, and never signals writeNotify.
	drainSignalCh(assoc.awakeWriteLoopCh)
	drainSignalCh(assoc.writeNotify)
	deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultSuccessPerformed)

	assoc.lock.RLock()
	pendingAfterDrain := assoc.writePending
	queueSizeAfterDrain := assoc.pendingQueue.size()
	assoc.lock.RUnlock()
	assert.True(t, pendingAfterDrain, "drain must set writePending when pushing DATA")
	assert.Equal(t, 2, queueSizeAfterDrain)
	assertDrainWokeWriteLoopOnly(t, assoc)

	releasedData, releasedResets := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, releasedResets)
	require.Len(t, releasedData, 2)
	assert.Equal(t, []byte("blocked-parked"), releasedData[0].userData)
	assert.Equal(t, uint16(0), releasedData[0].streamSequenceNumber)
	assert.Equal(t, []byte("second-parked"), releasedData[1].userData)
	assert.Equal(t, uint16(1), releasedData[1].streamSequenceNumber)
}

func testOutgoingResetSuspendsBlockingWriteRelay(t *testing.T) {
	const (
		suspendedSID   uint16 = 1
		unsuspendedSID uint16 = 2
	)

	assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)

	closing, err := assoc.OpenStream(suspendedSID, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing.WriteSCTP([]byte("closing"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing.Close())

	_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, resetRequests, 1)
	localRSN := resetRequests[0].reconfigRequestSequenceNumber

	detachStreamsViaInboundReset(t, assoc, 1, suspendedSID)
	suspended, err := assoc.OpenStream(suspendedSID, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	unsuspended, err := assoc.OpenStream(unsuspendedSID, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	// Stage the suspended writer on sid1Notify first so we deterministically deliver
	// the single writable notification to it while the unsuspended writer waits on a.writeNotify.
	sid1Notify := make(chan struct{}, 1)
	assoc.lock.Lock()
	assoc.writePending = true
	assoc.writeNotify = sid1Notify
	assoc.lock.Unlock()

	suspendedErrCh := startBlockedSend(t, assoc, suspended, []byte("suspended-waiter"))

	// Stage the unsuspended writer on the live a.writeNotify channel (empty).
	assoc.lock.Lock()
	assoc.writeNotify = make(chan struct{}, 1)
	assoc.lock.Unlock()

	unsuspendedErrCh := startBlockedSend(t, assoc, unsuspended, []byte("unsuspended-waiter"))

	// Deliver the single notification to the suspended writer; the unsuspended writer
	// can wake only if the suspended writer relays a token to a.writeNotify on parking.
	assoc.lock.Lock()
	assoc.writePending = false
	sid1Notify <- struct{}{}
	assoc.lock.Unlock()

	awaitWriteResult(t, suspendedErrCh, "suspended writer did not wake and park")
	awaitWriteResult(t, unsuspendedErrCh, "unsuspended waiter stalled after suspended writer parked")

	// While the reset is still outstanding: suspended stayed parked unnumbered,
	// unsuspended queued its DATA and took writePending.
	assertStreamOutboundCursors(t, suspended, 0, 0, 0)
	assertStreamOutboundCursors(t, unsuspended, 1, 0, 0)
	assoc.lock.RLock()
	assert.True(t, assoc.writePending)
	assert.Equal(t, 1, assoc.pendingQueue.size())
	assoc.lock.RUnlock()

	gatheredData, gatheredResets := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, gatheredResets)
	require.Len(t, gatheredData, 1)
	assert.Equal(t, unsuspendedSID, gatheredData[0].streamIdentifier)
	assert.Equal(t, []byte("unsuspended-waiter"), gatheredData[0].userData)
	assert.Equal(t, uint16(0), gatheredData[0].streamSequenceNumber)

	// Reset drain still wakes writeLoop without signaling writeNotify.
	drainSignalCh(assoc.awakeWriteLoopCh)
	drainSignalCh(assoc.writeNotify)
	deliverOutgoingResetResponse(t, assoc, localRSN, reconfigResultSuccessPerformed)

	assoc.lock.RLock()
	assert.True(t, assoc.writePending)
	assoc.lock.RUnlock()
	assertDrainWokeWriteLoopOnly(t, assoc)

	drainedData, drainedResets := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, drainedResets)
	require.Len(t, drainedData, 1)
	assert.Equal(t, suspendedSID, drainedData[0].streamIdentifier)
	assert.Equal(t, []byte("suspended-waiter"), drainedData[0].userData)
	assert.Equal(t, uint16(0), drainedData[0].streamSequenceNumber)
}

func testOutgoingResetSuspendsRestart(t *testing.T) {
	assoc := newEstablishedResetTestAssociation(t, Config{}, false)
	assoc.sourcePort = 5000
	assoc.destinationPort = 5000
	assoc.peerVerificationTag = 1234
	assoc.myVerificationTag = 5678
	assoc.myMaxNumOutboundStreams = 10
	assoc.myMaxNumInboundStreams = 10

	// SID 1: outstanding reset with parked write on surviving open instance.
	closing1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing1.WriteSCTP([]byte("c1"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing1.Close())
	_, resets := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, resets, 1)
	detachStreamsViaInboundReset(t, assoc, 1, 1)
	surviving, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = surviving.WriteSCTP([]byte("parked-1"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	// SID 2: queued marker with parked write and parked marker.
	closing2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing2.Close())
	detachStreamsViaInboundReset(t, assoc, 2, 2)
	rep2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = rep2.WriteSCTP([]byte("parked-2"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, rep2.Close())

	// SID 3: detached handle that stays open until restart.
	detached, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	detachStreamsViaInboundReset(t, assoc, 3, 3)

	require.Positive(t, assoc.BufferedAmount())
	assertStreamOutboundCursors(t, surviving, 0, 0, 0)
	assertStreamOutboundCursors(t, rep2, 0, 0, 0)

	restartInboundResetTestPeer(t, assoc)

	assert.Zero(t, assoc.BufferedAmount())
	assoc.lock.RLock()
	assert.False(t, assoc.outgoingResets.outstanding())
	assert.Zero(t, assoc.pendingQueue.size())
	assert.False(t, assoc.hasPendingOrInflightData())
	assoc.lock.RUnlock()
	assert.Zero(t, surviving.BufferedAmount())
	assert.Equal(t, StreamStateOpen, surviving.State())

	// Surviving open instance (formerly outstanding reset on SID 1) writes immediately at SSN 0.
	_, err = surviving.WriteSCTP([]byte("after-restart"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	afterData, afterResets := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, afterResets)
	require.Len(t, afterData, 1)
	assert.Equal(t, []byte("after-restart"), afterData[0].userData)
	assert.Equal(t, uint16(0), afterData[0].streamSequenceNumber)

	// Reopening SID 2 (formerly queued marker + parked write/marker) writes immediately at SSN 0.
	reopened2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = reopened2.WriteSCTP([]byte("after-restart-2"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	afterData2, afterResets2 := gatherTestDataAndResetRequests(t, assoc)
	assert.Empty(t, afterResets2)
	require.Len(t, afterData2, 1)
	assert.Equal(t, []byte("after-restart-2"), afterData2[0].userData)
	assert.Equal(t, uint16(0), afterData2[0].streamSequenceNumber)

	// Detached handle from the previous generation gets ErrAssociationRestarted.
	_, err = detached.WriteSCTP([]byte("stale"), PayloadTypeWebRTCBinary)
	assert.ErrorIs(t, err, ErrAssociationRestarted)
}

func TestBlockWriteReleasesReservationAfterResetMarker(t *testing.T) {
	assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
	closing, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	waiting, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing.WriteSCTP([]byte("first"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, closing.Close())
	assoc.setRWND(0)
	result := startBlockedSend(t, assoc, waiting, []byte("second"))

	data, resets := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, data, 1)
	require.Empty(t, resets)
	assoc.lock.RLock()
	held := assoc.writePending
	queued := assoc.pendingQueue.size()
	marker := assoc.pendingQueue.peek()
	assoc.lock.RUnlock()
	require.True(t, held)
	require.Equal(t, 1, queued)
	require.NotNil(t, marker)
	require.True(t, marker.isResetMarker())

	data, resets = gatherTestDataAndResetRequests(t, assoc)
	require.Empty(t, data)
	require.Len(t, resets, 1)
	require.Equal(t, []uint16{1}, resets[0].streamIdentifiers)
	awaitWriteResult(t, result, "marker-only drain did not release waiting writer")

	assoc.setRWND(65536)
	data, resets = gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, data, 1)
	require.Equal(t, []byte("second"), data[0].userData)
	require.Empty(t, resets)
	require.False(t, assoc.writePending)
	select {
	case <-assoc.writeNotify:
	default:
		t.Fatal("DATA drain did not signal writable")
	}
	gatherTestDataAndResetRequests(t, assoc)
	select {
	case <-assoc.writeNotify:
		t.Fatal("idle gather signaled writable")
	default:
	}
}
