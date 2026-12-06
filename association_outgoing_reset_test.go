// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"net"
	"testing"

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

func TestAssociationOutgoingResetCompletesClosingInstance(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interleaved bool
	}{
		{name: "DATA mode", interleaved: false},
		{name: "I-DATA mode", interleaved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const sid uint16 = 1

			assoc := createTestAssociation(t, Config{})
			t.Cleanup(func() {
				assoc.closeAllTimers()
				assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
			})
			assoc.setState(established)
			assoc.setCWND(65536)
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
			require.NoError(t, closing.Close())

			_, resetRequests := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, resetRequests, 1)
			require.Equal(t, []uint16{sid}, resetRequests[0].streamIdentifiers)
			localRSN := resetRequests[0].reconfigRequestSequenceNumber

			// Crossing peer reset detaches the closing instance from the registry.
			assoc.lock.Lock()
			replies, err := assoc.handleReconfig(&chunkReconfig{
				paramA: &paramOutgoingResetRequest{
					reconfigRequestSequenceNumber: 1,
					senderLastTSN:                 assoc.peerLastTSN(),
					streamIdentifiers:             []uint16{sid},
				},
			})
			assoc.lock.Unlock()
			require.NoError(t, err)
			requireInboundResetResult(t, replies, 1, reconfigResultSuccessPerformed)

			replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NotSame(t, closing, replacement)

			for range 3 {
				_, err = replacement.WriteSCTP([]byte("replacement"), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
			}
			initialChunks, initialResets := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, initialChunks, 3)
			require.Empty(t, initialResets)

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
			_, stillOutstanding := assoc.reconfigs[localRSN]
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
			_, deniedOutstanding := assoc.reconfigs[deniedRSN]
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
				remaining := len(assoc.reconfigs)
				assoc.lock.Unlock()
				require.NoError(t, err)
				assert.Empty(t, respPackets)
				assert.Zero(t, remaining)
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
			reconfigsBeforeClose := len(assoc.reconfigs)
			pendingBeforeClose := assoc.pendingQueue.size()
			queuedMarker := assoc.pendingQueue.peek()
			assoc.lock.Unlock()
			require.NoError(t, err)
			requireInboundResetResult(t, replies, 1, reconfigResultSuccessPerformed)
			require.Zero(t, streamsBeforeClose)
			require.Equal(t, 1, reconfigsBeforeClose)
			require.Equal(t, 1, pendingBeforeClose)
			require.NotNil(t, queuedMarker)
			require.Same(t, queuedStream, queuedMarker.stream)

			require.NoError(t, assoc.Close())

			assoc.lock.RLock()
			reconfigsAfterClose := len(assoc.reconfigs)
			pendingAfterClose := assoc.pendingQueue.size()
			peekAfterClose := assoc.pendingQueue.peek()
			pendingBytesAfterClose := assoc.pendingQueue.getNumBytes()
			assoc.lock.RUnlock()

			assert.Zero(t, reconfigsAfterClose)
			assert.Zero(t, pendingAfterClose)
			assert.Nil(t, peekAfterClose)
			assert.Zero(t, pendingBytesAfterClose)
			if tc.interleaved {
				assert.Equal(t, 2, scheduler.resets)
			}
		})
	}
}
