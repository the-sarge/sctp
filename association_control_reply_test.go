// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAssociationBundledRestartWhileClosing(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	const closingPeerTag, proposedPeerTag = 100, 200
	assoc.myVerificationTag = 300
	assoc.peerVerificationTag = closingPeerTag
	assoc.restartGeneration = 1

	init := &chunkInit{chunkInitCommon: chunkInitCommon{
		initiateTag:                    proposedPeerTag,
		advertisedReceiverWindowCredit: 65535,
		numOutboundStreams:             1,
		numInboundStreams:              1,
		initialTSN:                     1,
	}}
	request := assoc.createPacket([]chunk{init})
	request.verificationTag = 0
	raw, err := request.marshal(true)
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
	replies, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, replies, 1)
	initAck, ok := decodeInboundAdmissionReply(t, replies[0]).chunks[0].(*chunkInitAck)
	require.True(t, ok)
	require.NotEmpty(t, initAck.params)
	cookie, ok := initAck.params[0].(*paramStateCookie)
	require.True(t, ok)

	assoc.setState(shutdownAckSent)
	request = assoc.createPacket([]chunk{
		&chunkCookieEcho{cookie: cookie.cookie},
		&chunkCookieAck{},
	})
	request.verificationTag = initAck.initiateTag
	raw, err = request.marshal(true)
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))

	replies, running = assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, replies, 1)
	response := &packet{}
	require.NoError(t, response.unmarshal(true, replies[0]))
	require.EqualValues(t, closingPeerTag, response.verificationTag)
	require.Len(t, response.chunks, 2)
	require.IsType(t, &chunkShutdownAck{}, response.chunks[0])
	operationError, ok := response.chunks[1].(*chunkError)
	require.True(t, ok)
	require.Len(t, operationError.errorCauses, 1)
	require.Equal(t, cookieReceivedWhileShuttingDown, operationError.errorCauses[0].errorCauseCode())
	require.Equal(t, shutdownAckSent, assoc.getState())
	require.EqualValues(t, 1, assoc.restartGeneration)

	// The restarted peer treats SHUTDOWN ACK as out of the blue and reflects
	// the common header tag in SHUTDOWN COMPLETE (RFC 9260 Section 9.2).
	request = assoc.createPacket([]chunk{&chunkShutdownComplete{chunkHeader: chunkHeader{flags: 1}}})
	request.verificationTag = response.verificationTag
	raw, err = request.marshal(true)
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
	require.Equal(t, closed, assoc.getState())
}

func TestAssociationBundledControlReplyCapacity(t *testing.T) {
	const firstRSN, secondRSN = 10, 11
	const invalidSID = inboundAdmissionReceiveCount
	for _, trial := range []struct {
		name      string
		mtu       uint32
		wantError bool
	}{
		{name: "reset plus diagnostic exact fit", mtu: 40, wantError: true},
		{name: "reserve the reset result", mtu: 39},
	} {
		t.Run(trial.name, func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.mtu = trial.mtu
			reset := func(rsn uint32, sid uint16) *chunkReconfig {
				return &chunkReconfig{paramA: &paramOutgoingResetRequest{
					reconfigRequestSequenceNumber: rsn,
					streamIdentifiers:             []uint16{sid},
					senderLastTSN:                 1,
				}}
			}
			first, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			second, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			for _, req := range []*chunkReconfig{reset(firstRSN, 0), reset(secondRSN, 1)} {
				replies := receiveInboundAdmissionChunks(t, assoc, req)
				require.Len(t, replies, 1)
				result := requireBundledResetResponse(t, decodeInboundAdmissionReply(t, replies[0]).chunks[0])
				require.Equal(t, reconfigResultInProgress, result.result)
			}

			replies := receiveInboundAdmissionChunks(t, assoc, inboundAdmissionData(1, invalidSID, false), &chunkCookieAck{})
			require.Len(t, replies, 2)
			requireInboundAdmissionSACK(t, replies[1], 1)
			control := &packet{}
			require.NoError(t, control.unmarshal(true, replies[0]))
			require.LessOrEqual(t, len(replies[0]), int(trial.mtu))
			require.NotEmpty(t, control.chunks)
			result := requireBundledResetResponse(t, control.chunks[0])
			require.Equal(t, reconfigResultSuccessPerformed, result.result)
			if trial.wantError {
				require.Len(t, control.chunks, 2)
				require.IsType(t, &chunkError{}, control.chunks[1])
			} else {
				require.Len(t, control.chunks, 1)
			}

			applied, deferred := first, second
			deferRSN, deferSID := uint32(secondRSN), uint16(1)
			if result.reconfigResponseSequenceNumber == secondRSN {
				applied, deferred = second, first
				deferRSN, deferSID = firstRSN, 0
			} else {
				require.EqualValues(t, firstRSN, result.reconfigResponseSequenceNumber)
			}
			require.NoError(t, applied.SetReadDeadline(time.Now().Add(time.Second)))
			_, err = applied.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			stillOpen, err := assoc.OpenStream(deferSID, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.Same(t, deferred, stillOpen, "the reset without a result still awaits performance")
			extra, running := assoc.gatherOutbound()
			require.True(t, running)
			require.Empty(t, extra)

			replies = receiveInboundAdmissionChunks(t, assoc, reset(deferRSN, deferSID))
			require.Len(t, replies, 1)
			requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[0])}, deferRSN, reconfigResultSuccessPerformed)
			require.NoError(t, deferred.SetReadDeadline(time.Now().Add(time.Second)))
			_, err = deferred.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestAssociationConsecutiveBundledControlReplies(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	const invalidSID = inboundAdmissionReceiveCount

	for tsn := uint32(1); tsn <= 2; tsn++ {
		data := inboundAdmissionData(tsn, invalidSID+uint16(tsn), false)
		request := assoc.createPacket([]chunk{data, &chunkCookieAck{}})
		raw, err := request.marshal(true)
		require.NoError(t, err)
		require.NoError(t, assoc.handleInbound(raw))
	}

	replies, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, replies, 3)
	requireInboundAdmissionError(t, replies[0], invalidSID+1)
	requireInboundAdmissionError(t, replies[1], invalidSID+2)
	requireInboundAdmissionSACK(t, replies[2], 2)
}

func TestAssociationBundledTerminalReply(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	assoc.setState(shutdownSent)
	data := inboundAdmissionData(1, inboundAdmissionReceiveCount, false)
	shutdownAck := &chunkShutdownAck{}
	request := assoc.createPacket([]chunk{data, shutdownAck})

	assoc.beginInboundPacket(request)
	require.NoError(t, assoc.handleChunk(request, data))
	require.NoError(t, assoc.handleChunk(request, shutdownAck))
	replies, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Empty(t, replies)

	assoc.handleChunksEnd()
	replies, running = assoc.gatherOutbound()
	require.False(t, running)
	require.Len(t, replies, 1)
	require.IsType(t, &chunkShutdownComplete{}, decodeInboundAdmissionReply(t, replies[0]).chunks[0])
	replies, _ = assoc.gatherOutbound()
	require.Empty(t, replies, "recorded replies cannot escape after terminal completion")
}

func requireBundledResetResponse(t *testing.T, c chunk) *paramReconfigResponse {
	t.Helper()
	reconfig, ok := c.(*chunkReconfig)
	require.True(t, ok)
	result, ok := reconfig.paramA.(*paramReconfigResponse)
	require.True(t, ok)

	return result
}

func TestBundledShutdownSnapshotsSACK(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 1, false)
	a.setState(shutdownSent)
	for tsn := uint32(1); tsn <= 2; tsn++ {
		p := a.createPacket([]chunk{inboundAdmissionData(tsn, inboundAdmissionReceiveCount, false), &chunkCookieAck{}})
		raw, err := p.marshal(true)
		require.NoError(t, err)
		require.NoError(t, a.handleInbound(raw))
	}
	replies, running := a.gatherOutbound()
	require.True(t, running)
	require.Len(t, replies, 4)
	requireInboundAdmissionSACK(t, replies[0], 1)
	requireInboundAdmissionSACK(t, replies[2], 2)
}

func TestBundledResetsUseAvailableSpace(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 2, false)
	a.mtu = 44 // common header plus two reset results
	reset := func(rsn uint32) *chunkReconfig {
		return &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn, senderLastTSN: 1}}
	}
	replies := receiveInboundAdmissionChunks(t, a, reset(1), reset(2), inboundAdmissionData(1, inboundAdmissionReceiveCount, false))
	require.Len(t, replies, 2)
	bundle := &packet{}
	require.NoError(t, bundle.unmarshal(true, replies[0]))
	require.Len(t, bundle.chunks, 2)
	for _, c := range bundle.chunks {
		require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, c).result)
	}
}

func TestBundledCrossedShutdownRetiresT2(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 1, false)
	a.setState(shutdownSent)
	a.t2Shutdown.start(a.rtoMgr.getRTO())
	shutdown := &chunkShutdown{}
	p := a.createPacket([]chunk{shutdown, &chunkCookieAck{}})
	a.beginInboundPacket(p)
	require.NoError(t, a.handleChunk(p, shutdown))
	require.False(t, a.t2Shutdown.isRunning())
	a.handleChunksEnd()
	replies, ok := a.gatherOutbound()
	require.True(t, ok)
	require.Len(t, replies, 1)
	require.True(t, a.t2Shutdown.isRunning())
}

func TestBundledDeferredResetRespectsPendingLimit(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 1, false)
	req := &paramOutgoingResetRequest{reconfigRequestSequenceNumber: maxReconfigRequests}
	a.lock.Lock()
	defer a.lock.Unlock()
	for rsn := range uint32(maxReconfigRequests) {
		a.reconfigRequests[rsn] = &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn, senderLastTSN: 1}
	}
	a.inboundReplies = &inboundPacketReplies{remaining: 0}
	reply, err := a.handleReconfigParam(req)
	require.ErrorIs(t, err, ErrTooManyReconfigRequests)
	require.Nil(t, reply)
	require.Len(t, a.reconfigRequests, maxReconfigRequests)
	require.NotContains(t, a.reconfigRequests, req.reconfigRequestSequenceNumber)
}
