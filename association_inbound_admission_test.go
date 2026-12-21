// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inboundAdmissionReceiveCount = 2

func TestDirectionalStreamLimitsInbound(t *testing.T) {
	const (
		boundarySID = inboundAdmissionReceiveCount - 1
		invalidSID  = inboundAdmissionReceiveCount
	)

	for _, payloadType := range []chunkType{ctPayloadData, ctIData} {
		iData := payloadType == ctIData
		t.Run(payloadType.String(), func(t *testing.T) {
			t.Run("valid receive-only boundary", func(t *testing.T) {
				assoc := newInboundAdmissionAssociation(t, boundarySID, iData)
				replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, boundarySID, iData))
				require.Len(t, replies, 1)
				requireInboundAdmissionSACK(t, replies[0], 1)
				requireInboundAdmissionRead(t, assoc, boundarySID)
			})

			t.Run("invalid inbound identifier", func(t *testing.T) {
				assoc := newInboundAdmissionAssociation(t, invalidSID+1, iData)
				var sendOnly *Stream
				if iData {
					var err error
					sendOnly, err = assoc.OpenStream(invalidSID, PayloadTypeWebRTCBinary)
					require.NoError(t, err)
				}

				replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, invalidSID, iData))
				assert.Empty(t, assoc.acceptCh)
				if sendOnly == nil {
					assert.NotContains(t, assoc.streams, uint16(invalidSID))
				} else {
					assert.Same(t, sendOnly, assoc.streams[invalidSID])
					assert.Zero(t, sendOnly.getNumBytesInReassemblyQueue())
				}
				require.Len(t, replies, 2, "invalid SID produces an ERROR and acknowledges its TSN")
				requireInboundAdmissionError(t, replies[0], invalidSID)
				requireInboundAdmissionSACK(t, replies[1], 1)
				require.Equal(t, established, assoc.getState())

				replies = receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(2, boundarySID, iData))
				require.Len(t, replies, 1)
				requireInboundAdmissionSACK(t, replies[0], 2)
				requireInboundAdmissionRead(t, assoc, boundarySID)
				if sendOnly != nil {
					n, err := sendOnly.Write([]byte("outbound"))
					require.NoError(t, err)
					require.Equal(t, len("outbound"), n)
				}
			})
		})
	}
	t.Run("zero credit and cumulative progress", func(t *testing.T) {
		const (
			cumulativeTSN = math.MaxUint32 - 1
			invalidSID    = 0x1234
			resetRSN      = 10
		)
		assoc := newInboundAdmissionAssociation(t, boundarySID, false)
		assoc.inboundTSNLedger.reset(cumulativeTSN)
		assoc.maxReceiveBufferSize = uint32(len("payload"))

		// TSN zero is ahead of the cumulative point across wrap and leaves one gap.
		replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(0, boundarySID, false))
		require.Len(t, replies, 1)
		sack := requireInboundAdmissionSACK(t, replies[0], cumulativeTSN)
		require.Zero(t, sack.advertisedReceiverWindowCredit)
		require.Equal(t, []gapAckBlock{{start: 2, end: 2}}, sack.gapAckBlocks)

		replies = receiveInboundAdmissionChunks(t, assoc, &chunkReconfig{
			paramA: &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: resetRSN,
				senderLastTSN:                 0,
				streamIdentifiers:             []uint16{boundarySID},
			},
		})
		require.Len(t, replies, 1)
		requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[0])}, resetRSN, reconfigResultInProgress)

		// This new TSN is above the highest one held. Report the SID and leave its TSN unacknowledged.
		replies = receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, invalidSID, false))
		require.Len(t, replies, 2)
		requireInboundAdmissionError(t, replies[0], invalidSID)
		sack = requireInboundAdmissionSACK(t, replies[1], cumulativeTSN)
		require.Zero(t, sack.advertisedReceiverWindowCredit)
		require.Equal(t, []gapAckBlock{{start: 2, end: 2}}, sack.gapAckBlocks)
		require.NotContains(t, assoc.streams, uint16(invalidSID))

		// The missing TSN may fill the gap at zero credit and release the deferred reset.
		replies = receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(math.MaxUint32, invalidSID, false))
		require.Len(t, replies, 3)
		requireInboundAdmissionError(t, replies[0], invalidSID)
		requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[1])}, resetRSN, reconfigResultSuccessPerformed)
		require.Empty(t, requireInboundAdmissionSACK(t, replies[2], 0).gapAckBlocks)
		require.NotContains(t, assoc.streams, uint16(invalidSID))

		for _, tc := range []struct {
			tsn      uint32
			wantDups []uint32
		}{
			{tsn: math.MaxUint32, wantDups: []uint32{math.MaxUint32}},
			{tsn: ((getMaxTSNOffset(initialRecvBufSize)+63)/64)*64 + 1},
		} {
			replies = receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(tc.tsn, invalidSID, false))
			require.Len(t, replies, 1, "duplicate or out-of-horizon TSNs do not produce an ERROR")
			sack = requireInboundAdmissionSACK(t, replies[0], 0)
			require.Empty(t, sack.gapAckBlocks)
			if len(tc.wantDups) == 0 {
				require.Empty(t, sack.duplicateTSN)
			} else {
				require.Equal(t, tc.wantDups, sack.duplicateTSN)
			}
		}
	})
	t.Run("shutdown response orders SACK before SHUTDOWN", func(t *testing.T) {
		const resetRSN = 10
		assoc := newInboundAdmissionAssociation(t, boundarySID, false)
		first := inboundAdmissionData(2, boundarySID, false)
		second := inboundAdmissionData(4, boundarySID, false)
		second.streamSequenceNumber = 1
		replies := receiveInboundAdmissionChunks(t, assoc, first, second)
		require.Len(t, replies, 1)
		require.Equal(t, []gapAckBlock{{start: 2, end: 2}, {start: 4, end: 4}}, requireInboundAdmissionSACK(t, replies[0], 0).gapAckBlocks)

		replies = receiveInboundAdmissionChunks(t, assoc, &chunkReconfig{paramA: &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: resetRSN,
			senderLastTSN:                 2,
			streamIdentifiers:             []uint16{boundarySID},
		}})
		require.Len(t, replies, 1)
		requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[0])}, resetRSN, reconfigResultInProgress)

		assoc.setState(shutdownSent)
		old := assoc.streams[boundarySID]
		require.NotNil(t, old)
		invalidGapFill := inboundAdmissionData(1, invalidSID, false)
		invalidLater := inboundAdmissionData(5, invalidSID, false)
		incoming := peerPacket(assoc, []chunk{invalidGapFill, invalidLater})
		assoc.beginInboundPacket(incoming)
		require.NoError(t, assoc.handleChunk(incoming, invalidGapFill))
		// The reset is eligible, but the remaining chunks still determine its budget.
		require.Same(t, old, assoc.streams[boundarySID])
		betweenChunks, keepRunning := assoc.gatherOutbound()
		require.True(t, keepRunning)
		require.Empty(t, betweenChunks)

		require.NoError(t, assoc.handleChunk(incoming, invalidLater))
		assoc.handleChunksEnd()
		require.NotContains(t, assoc.streams, boundarySID)
		replies, keepRunning = assoc.gatherOutbound()
		require.True(t, keepRunning)
		require.Len(t, replies, 2)
		sack := requireInboundAdmissionSACK(t, replies[0], 2)
		require.Equal(t, []gapAckBlock{{start: 2, end: 3}}, sack.gapAckBlocks)
		control := &packet{}
		require.NoError(t, control.unmarshal(true, replies[1]))
		require.Len(t, control.chunks, 4)
		require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, control.chunks[1]).result)
		require.IsType(t, &chunkError{}, control.chunks[2])
		require.IsType(t, &chunkError{}, control.chunks[3])
		shutdown, ok := control.chunks[0].(*chunkShutdown)
		require.True(t, ok)
		require.Equal(t, uint32(2), shutdown.cumulativeTSNAck)
	})
}

func TestInboundDataPreservesDefaultPayloadType(t *testing.T) {
	for _, typ := range []chunkType{ctPayloadData, ctIData} {
		t.Run(typ.String(), func(t *testing.T) {
			iData := typ == ctIData
			assoc := newInboundAdmissionAssociation(t, 1, iData)
			stream, err := assoc.OpenStream(0, PayloadTypeWebRTCString)
			require.NoError(t, err)

			replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, 0, iData))
			require.Len(t, replies, 1)
			requireInboundAdmissionSACK(t, replies[0], 1)

			_, err = stream.Write([]byte("reply"))
			require.NoError(t, err)
			data, _ := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, data, 1)
			require.Equal(t, PayloadTypeWebRTCString, data[0].payloadType)
		})
	}
}

func TestAssociationDuplicateTSNReport(t *testing.T) {
	t.Run("duplicate-only packet at idle ack state", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.ackMode = ackModeNormal

		first := inboundAdmissionData(1, 0, false)
		first.immediateSack = true
		replies := receiveInboundAdmissionChunks(t, assoc, first)
		require.Len(t, replies, 1)
		sack := requireInboundAdmissionSACK(t, replies[0], 1)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)

		replies = receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, 0, false))
		require.Len(t, replies, 1)
		sack = requireInboundAdmissionSACK(t, replies[0], 1)
		require.Empty(t, sack.gapAckBlocks)
		require.Equal(t, []uint32{1}, sack.duplicateTSN)

		next := inboundAdmissionData(2, 0, false)
		next.streamSequenceNumber = 1
		next.immediateSack = true
		replies = receiveInboundAdmissionChunks(t, assoc, next)
		require.Len(t, replies, 1)
		sack = requireInboundAdmissionSACK(t, replies[0], 2)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
	})

	t.Run("duplicate of held gap TSN", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.ackMode = ackModeNormal

		gap := inboundAdmissionData(2, 0, false)
		gap.streamSequenceNumber = 1
		replies := receiveInboundAdmissionChunks(t, assoc, gap)
		require.Len(t, replies, 1)
		sack := requireInboundAdmissionSACK(t, replies[0], 0)
		require.Equal(t, []gapAckBlock{{start: 2, end: 2}}, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)

		dup := inboundAdmissionData(2, 0, false)
		dup.streamSequenceNumber = 1
		replies = receiveInboundAdmissionChunks(t, assoc, dup)
		require.Len(t, replies, 1)
		sack = requireInboundAdmissionSACK(t, replies[0], 0)
		require.Equal(t, []gapAckBlock{{start: 2, end: 2}}, sack.gapAckBlocks)
		require.Equal(t, []uint32{2}, sack.duplicateTSN)
	})

	t.Run("duplicate bundled with fresh in-order TSN at idle ack state", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.ackMode = ackModeNormal

		first := inboundAdmissionData(1, 0, false)
		first.immediateSack = true
		replies := receiveInboundAdmissionChunks(t, assoc, first)
		require.Len(t, replies, 1)
		requireInboundAdmissionSACK(t, replies[0], 1)

		second := inboundAdmissionData(2, 0, false)
		second.streamSequenceNumber = 1
		replies = receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, 0, false), second)
		require.Len(t, replies, 1)
		sack := requireInboundAdmissionSACK(t, replies[0], 2)
		require.Empty(t, sack.gapAckBlocks)
		require.Equal(t, []uint32{1}, sack.duplicateTSN)

		third := inboundAdmissionData(3, 0, false)
		third.streamSequenceNumber = 2
		dupSecond := inboundAdmissionData(2, 0, false)
		dupSecond.streamSequenceNumber = 1
		replies = receiveInboundAdmissionChunks(t, assoc, third, dupSecond)
		require.Len(t, replies, 1)
		sack = requireInboundAdmissionSACK(t, replies[0], 3)
		require.Empty(t, sack.gapAckBlocks)
		require.Equal(t, []uint32{2}, sack.duplicateTSN)
	})

	t.Run("beyond-horizon TSN near half-space triggers immediate SACK without duplicate report", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.ackMode = ackModeNormal
		require.Equal(t, inboundTSNFresh, assoc.inboundTSNLedger.classify(8448))
		require.Equal(t, inboundTSNBeyondHorizon, assoc.inboundTSNLedger.classify(8449))

		replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(0x80000002, 0, false))
		require.Len(t, replies, 1)
		sack := requireInboundAdmissionSACK(t, replies[0], 0)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.False(t, assoc.inboundTSNLedger.hasGaps())
	})
}

func TestAssociationStaleForwardTSNAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		iData   bool
		forward chunk
	}{
		{
			name:  "DATA with FORWARD-TSN",
			iData: false,
			forward: &chunkForwardTSN{
				newCumulativeTSN: 1,
				streams:          []chunkForwardTSNStream{{identifier: 0, sequence: 0}},
			},
		},
		{
			name:  "I-DATA with I-FORWARD-TSN",
			iData: true,
			forward: &chunkIForwardTSN{
				newCumulativeTSN: 1,
				streams:          []chunkIForwardTSNStream{{identifier: 0, messageIdentifier: 0}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newRecoveryAssociation(t, testAssociationSetup{}, inboundAdmissionPeer(1), tc.iData)
			assoc.ackMode = ackModeNormal

			replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, 0, tc.iData), tc.forward)
			require.Len(t, replies, 1)
			sack := requireInboundAdmissionSACK(t, replies[0], 1)
			require.Empty(t, sack.gapAckBlocks)
			require.Empty(t, sack.duplicateTSN)

			assoc.ackTimer.mutex.Lock()
			timerState := assoc.ackTimer.state
			assoc.ackTimer.mutex.Unlock()
			require.Equal(t, ackTimerStopped, timerState)
		})
	}
}

func inboundAdmissionPeer(sendCount uint16) testPeer {
	peer := defaultTestPeer()
	peer.numInboundStreams = sendCount
	peer.numOutboundStreams = inboundAdmissionReceiveCount

	return peer
}

func newInboundAdmissionAssociation(t *testing.T, sendCount uint16, iData bool) *Association {
	t.Helper()

	peer := inboundAdmissionPeer(sendCount)
	peer.interleaving = iData
	assoc := newEstablishedTestAssociation(t, testAssociationSetup{}, peer)
	assoc.ackMode = ackModeNoDelay

	return assoc
}

func newRecoveryAssociation(t *testing.T, setup testAssociationSetup, peer testPeer, interleaved bool) *Association {
	t.Helper()

	peer.interleaving = interleaved
	peer.forwardTSN = !interleaved
	peer.iForwardTSN = interleaved
	assoc := newEstablishedTestAssociation(t, setup, peer)
	require.Equal(t, interleaved, assoc.useInterleaving)
	require.Equal(t, !interleaved, assoc.useForwardTSN)
	require.Equal(t, interleaved, assoc.useIForwardTSN)
	assoc.ackMode = ackModeNoDelay

	return assoc
}

func TestRecoveryPeerModes(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		recovery, iData                             bool
		wantInterleaving, wantForward, wantIForward bool
	}{
		{"classic recovery", true, false, false, true, false},
		{"interleaved recovery", true, true, true, false, true},
		{"I-DATA only", false, true, true, false, false},
		{"no extensions", false, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var assoc *Association
			if tc.recovery {
				assoc = newRecoveryAssociation(t, testAssociationSetup{}, inboundAdmissionPeer(1), tc.iData)
			} else {
				assoc = newInboundAdmissionAssociation(t, 1, tc.iData)
			}
			require.Equal(t, tc.wantInterleaving, assoc.useInterleaving)
			require.Equal(t, tc.wantForward, assoc.useForwardTSN)
			require.Equal(t, tc.wantIForward, assoc.useIForwardTSN)
		})
	}
}

func inboundAdmissionData(tsn uint32, sid uint16, iData bool) *chunkPayloadData {
	return &chunkPayloadData{
		tsn:               tsn,
		streamIdentifier:  sid,
		iData:             iData,
		beginningFragment: true,
		endingFragment:    true,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("payload"),
	}
}

func receiveInboundAdmissionChunks(t *testing.T, assoc *Association, chunks ...chunk) [][]byte {
	t.Helper()

	raw, err := assoc.marshalPacket(peerPacket(assoc, chunks))
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
	replies, keepRunning := assoc.gatherOutbound()
	require.True(t, keepRunning)

	return replies
}

func requireInboundAdmissionError(t *testing.T, raw []byte, sid uint16) {
	t.Helper()

	require.GreaterOrEqual(t, len(raw), int(commonHeaderSize))
	assert.Equal(t, []byte{
		9, 0, 0, 12, // ERROR chunk, no flags.
		0, 1, 0, 8, // Invalid Stream Identifier cause, eight bytes.
		byte(sid >> 8), byte(sid & 0xff), 0, 0,
	}, raw[commonHeaderSize:])
}

func decodeInboundAdmissionReply(t *testing.T, raw []byte) *packet {
	t.Helper()

	pkt := &packet{}
	require.NoError(t, pkt.unmarshal(true, raw))
	require.Len(t, pkt.chunks, 1)

	return pkt
}

func requireInboundAdmissionSACK(t *testing.T, raw []byte, cumulativeTSN uint32) *chunkSelectiveAck {
	t.Helper()

	sack, ok := decodeInboundAdmissionReply(t, raw).chunks[0].(*chunkSelectiveAck)
	require.True(t, ok, "expected a SACK")
	require.Equal(t, cumulativeTSN, sack.cumulativeTSNAck)

	return sack
}

func requireInboundAdmissionRead(t *testing.T, assoc *Association, sid uint16) {
	t.Helper()

	require.Len(t, assoc.acceptCh, 1)
	stream, err := assoc.AcceptStream()
	require.NoError(t, err)
	require.Equal(t, sid, stream.StreamIdentifier())
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, len("payload"))
	n, ppi, err := stream.ReadSCTP(buf)
	require.NoError(t, err)
	require.Equal(t, PayloadTypeWebRTCBinary, ppi)
	require.Equal(t, "payload", string(buf[:n]))
}
