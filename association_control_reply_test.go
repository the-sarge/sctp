// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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

func requireBundledResetResponse(t *testing.T, c chunk) *paramReconfigResponse {
	t.Helper()
	reconfig, ok := c.(*chunkReconfig)
	require.True(t, ok)
	result, ok := reconfig.paramA.(*paramReconfigResponse)
	require.True(t, ok)

	return result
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

func TestBundledDeferredResetRespectsPendingLimit(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 1, false)
	a.mtu = packetHeaderSize // a bundle leaves no space for a reset result
	req := &paramOutgoingResetRequest{reconfigRequestSequenceNumber: maxReconfigRequests}
	a.beginInboundPacket(a.createPacket([]chunk{&chunkReconfig{paramA: req}, &chunkCookieAck{}}))
	a.lock.Lock()
	defer a.lock.Unlock()
	for rsn := range uint32(maxReconfigRequests) {
		a.reconfigRequests[rsn] = &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn, senderLastTSN: 1}
	}
	reply, err := a.handleReconfigParam(req)
	require.ErrorIs(t, err, ErrTooManyReconfigRequests)
	require.Nil(t, reply)
	require.Len(t, a.reconfigRequests, maxReconfigRequests)
	require.NotContains(t, a.reconfigRequests, req.reconfigRequestSequenceNumber)
}

func TestBundledResetPublicationDuringNotification(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	stream, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{
		reconfigRequestSequenceNumber: 7, senderLastTSN: 1, streamIdentifiers: []uint16{0},
	}}
	data := inboundAdmissionData(1, inboundAdmissionReceiveCount, false)
	incoming := assoc.createPacket([]chunk{reset, data})
	assoc.beginInboundPacket(incoming)
	require.NoError(t, assoc.handleChunk(incoming, reset))
	stream.lock.Lock()
	var unlock sync.Once
	release := func() { unlock.Do(stream.lock.Unlock) }
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- assoc.handleChunk(incoming, data)
	}()
	t.Cleanup(func() { release(); <-done })
	require.Eventually(t, func() bool {
		assoc.lock.RLock()
		defer assoc.lock.RUnlock()

		return assoc.streams[0] == nil
	}, time.Second, time.Millisecond)
	replies, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Empty(t, replies)
	release()
	require.NoError(t, <-done)
	assoc.handleChunksEnd()
	replies, running = assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, replies, 2)
	control := &packet{}
	require.NoError(t, control.unmarshal(true, replies[0]))
	require.Len(t, control.chunks, 2)
	require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, control.chunks[0]).result)
	require.IsType(t, &chunkError{}, control.chunks[1])
	requireInboundAdmissionSACK(t, replies[1], 1)
}

func TestBundledResetReservesRecognizedReplay(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 2, false)
	assoc.mtu = 40 // one reset result plus one invalid-stream diagnostic
	replayed := &chunkReconfig{paramA: &paramOutgoingResetRequest{
		reconfigRequestSequenceNumber: 10, streamIdentifiers: []uint16{0},
	}}
	deferred := &chunkReconfig{paramA: &paramOutgoingResetRequest{
		reconfigRequestSequenceNumber: 11, streamIdentifiers: []uint16{1}, senderLastTSN: 1,
	}}
	expectReset := func(req *chunkReconfig, rsn uint32, result reconfigResult) {
		t.Helper()
		replies := receiveInboundAdmissionChunks(t, assoc, req)
		require.Len(t, replies, 1)
		requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[0])}, rsn, result)
	}
	expectReset(replayed, 10, reconfigResultSuccessPerformed)
	reopened, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	waiting, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	expectReset(deferred, 11, reconfigResultInProgress)

	replies := receiveInboundAdmissionChunks(t, assoc, replayed, inboundAdmissionData(1, inboundAdmissionReceiveCount, false))
	require.Len(t, replies, 2)
	control := &packet{}
	require.NoError(t, control.unmarshal(true, replies[0]))
	require.Len(t, control.chunks, 2)
	result := requireBundledResetResponse(t, control.chunks[0])
	require.EqualValues(t, 10, result.reconfigResponseSequenceNumber)
	require.Equal(t, reconfigResultSuccessPerformed, result.result)
	require.IsType(t, &chunkError{}, control.chunks[1])
	requireInboundAdmissionSACK(t, replies[1], 1)
	require.Same(t, waiting, assoc.streams[1])

	expectReset(replayed, 10, reconfigResultSuccessPerformed)
	require.Same(t, reopened, assoc.streams[0])
	expectReset(deferred, 11, reconfigResultSuccessPerformed)
	require.NotContains(t, assoc.streams, uint16(1))
	require.Same(t, reopened, assoc.streams[0])
}

func TestDeferredResetRespondsOnForward(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interleaved bool
		last        uint32
	}{
		{"FORWARD-TSN reaches threshold", false, 2},
		{"I-FORWARD-TSN passes threshold", true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, tc.interleaved)
			assoc.useForwardTSN = !tc.interleaved
			assoc.useIForwardTSN = tc.interleaved
			forward := func(tsn uint32) chunk {
				if tc.interleaved {
					return &chunkIForwardTSN{newCumulativeTSN: tsn}
				}
				return &chunkForwardTSN{newCumulativeTSN: tsn}
			}

			stream, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			const rsn = 1
			request := &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: rsn,
				senderLastTSN:                 2,
				streamIdentifiers:             []uint16{0},
			}
			replies := receiveInboundAdmissionChunks(t, assoc, &chunkReconfig{paramA: request})
			require.Len(t, replies, 1)
			requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[0])}, rsn, reconfigResultInProgress)

			replies = receiveInboundAdmissionChunks(t, assoc, forward(1))
			require.Len(t, replies, 1)
			requireInboundAdmissionSACK(t, replies[0], 1)
			require.Same(t, stream, assoc.streams[0])

			replies = receiveInboundAdmissionChunks(t, assoc, forward(tc.last))
			require.Len(t, replies, 2)
			requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, replies[0])}, rsn, reconfigResultSuccessPerformed)
			requireInboundAdmissionSACK(t, replies[1], tc.last)
			require.NotContains(t, assoc.streams, uint16(0))
		})
	}
}
