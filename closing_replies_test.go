// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClosingHeartbeatCapacity(t *testing.T) {
	for _, trial := range []struct {
		name    string
		mtu     uint32
		packets int
		local   bool
	}{
		{"peer shutdown exact fit", 44, 1, false},
		{"peer shutdown overflow", 40, 2, false},
		{"local shutdown exact fit", 48, 1, true},
		{"local shutdown overflow", 40, 2, true},
	} {
		for _, order := range []string{"heartbeat first", "trigger first"} {
			t.Run(trial.name+"/"+order, func(t *testing.T) {
				assoc := newInboundAdmissionAssociation(t, 1, false)
				assoc.mtu = trial.mtu
				info := &paramHeartbeatInfo{heartbeatInformation: make([]byte, 20)}
				heartbeat := &chunkHeartbeat{params: []param{info}}
				_, err := heartbeat.Marshal()
				require.NoError(t, err)
				var trigger chunk = &chunkShutdown{cumulativeTSNAck: assoc.outboundTSNLedger.cumulativeTSN()}
				var want chunk = &chunkShutdownAck{}
				if trial.local {
					assoc.setState(shutdownPending)
					assoc.outboundTSNLedger.reset(100)
					assoc.outboundTSNLedger.assign(mkChunk(100, time.Now()))
					trigger = &chunkSelectiveAck{cumulativeTSNAck: 100}
					want = &chunkShutdown{}
				}
				chunksIn := []chunk{heartbeat, trigger}
				if order == "trigger first" {
					chunksIn[0], chunksIn[1] = trigger, heartbeat
				}
				replies := receiveInboundAdmissionChunks(t, assoc, chunksIn...)
				require.Len(t, replies, trial.packets)
				if len(replies) == 1 {
					// The receiver is assoc's counterpart: its own tag is the one
					// assoc's replies carry, and assoc is its peer.
					counterpart := defaultTestPeer()
					counterpart.initiateTag = assoc.myVerificationTag
					peer := newEstablishedTestAssociation(t, testAssociationSetup{
						localTag: assoc.peerVerificationTag, hasLocalTag: true,
					}, counterpart)
					peer.ackMode = ackModeNoDelay
					peer.outboundTSNLedger.reset(1)
					before := peer.stats.getNumPacketsReceived()
					require.NoError(t, peer.handleInbound(replies[0]))
					require.Equal(t, before+1, peer.stats.getNumPacketsReceived())
					if trial.local {
						require.Equal(t, shutdownAckSent, peer.getState())
					} else {
						// An unsolicited SHUTDOWN ACK is ignored in ESTABLISHED.
						require.Equal(t, established, peer.getState())
					}
				}

				var chunks []chunk
				for _, raw := range replies {
					require.LessOrEqual(t, len(raw), int(trial.mtu))
					var pkt packet
					// An established peer must accept an initial SHUTDOWN with its heartbeat echo.
					if trial.local && len(replies) == 1 {
						require.NoError(t, pkt.unmarshal(true, raw))
					} else {
						require.NoError(t, pkt.decode(true, raw, true))
					}
					chunks = append(chunks, pkt.chunks...)
				}
				require.Len(t, chunks, 2)
				require.IsType(t, want, chunks[0])
				ack, ok := chunks[1].(*chunkHeartbeatAck)
				require.True(t, ok)
				require.Len(t, ack.params, 1)
				echo, ok := ack.params[0].(*paramHeartbeatInfo)
				require.True(t, ok)
				require.Equal(t, info.heartbeatInformation, echo.heartbeatInformation)
			})
		}
	}
}

func TestClosingRestartBundle(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	assoc.myVerificationTag = 0x11111111
	assoc.peerVerificationTag = 0x22222222
	initAck, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
	assoc.setState(shutdownAckSent)
	assoc.sendZeroChecksum = true
	p := peerPacket(assoc, []chunk{&chunkCookieEcho{cookie: cookie}, &chunkCookieAck{}})
	p.verificationTag = initAck.initiateTag
	raw, err := p.marshal(true)
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
	out, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, out, 1)
	var reply packet
	require.NoError(t, reply.unmarshal(true, out[0]))
	require.Equal(t, assoc.peerVerificationTag, reply.verificationTag)
	require.Len(t, reply.chunks, 2)
	require.IsType(t, &chunkShutdownAck{}, reply.chunks[0])
	requireSingleErrorCause(t, []*packet{{verificationTag: reply.verificationTag, chunks: reply.chunks[1:]}}, assoc.peerVerificationTag, cookieReceivedWhileShuttingDown)
	complete := &chunkShutdownComplete{}
	complete.flags = 1
	reflected := peerPacket(assoc, []chunk{complete})
	reflected.verificationTag = reply.verificationTag
	require.True(t, assoc.validPacketForAssociation(reflected, complete))
	raw, err = reflected.marshal(true)
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
	require.Equal(t, closed, assoc.getState())
}

func TestClosingMixedInputOrder(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	assoc.setState(shutdownSent)
	for tsn := uint32(1); tsn <= 2; tsn++ {
		chunks := []chunk{inboundAdmissionData(tsn, inboundAdmissionReceiveCount, false)}
		if tsn == 1 {
			chunks = append(chunks, &chunkCookieAck{})
		}
		raw, err := peerPacket(assoc, chunks).marshal(true)
		require.NoError(t, err)
		require.NoError(t, assoc.handleInbound(raw))
	}
	out, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, out, 4)
	for i := range 2 {
		tsn := uint32(i + 1)
		requireInboundAdmissionSACK(t, out[2*i], tsn)
		var control packet
		require.NoError(t, control.unmarshal(true, out[2*i+1]))
		require.Len(t, control.chunks, 2)
		shutdown, ok := control.chunks[0].(*chunkShutdown)
		require.True(t, ok)
		require.Equal(t, tsn, shutdown.cumulativeTSNAck)
	}
}

func TestLocalShutdownWaitsForActiveInput(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	assoc.mtu = packetHeaderSize + resetResponseSize
	reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
	data := inboundAdmissionData(1, inboundAdmissionReceiveCount, false)
	pkt := peerPacket(assoc, []chunk{reset, data})
	assoc.beginInboundPacket(pkt)
	require.NoError(t, assoc.handleChunk(pkt, reset))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, assoc.Shutdown(ctx), context.Canceled)
	require.Equal(t, shutdownPending, assoc.getState())
	raw, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Empty(t, raw)
	require.NoError(t, assoc.handleChunk(pkt, data))
	assoc.handleChunksEnd()
	require.Equal(t, shutdownSent, assoc.getState())
	raw, running = assoc.gatherOutbound()
	require.True(t, running)
	var resets, shutdowns int
	for _, wire := range raw {
		require.LessOrEqual(t, len(wire), int(assoc.mtu))
		var reply packet
		require.NoError(t, reply.unmarshal(true, wire))
		for _, c := range reply.chunks {
			switch c.(type) {
			case *chunkShutdown:
				shutdowns++
			case *chunkReconfig:
				resets++
			}
		}
	}
	require.Equal(t, 1, resets)
	require.Equal(t, 1, shutdowns)
}

func TestClosingCrossedShutdownRetiresOldReply(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	assoc.setState(shutdownSent)
	data := peerPacket(assoc, []chunk{inboundAdmissionData(1, inboundAdmissionReceiveCount, false)})
	raw, err := data.marshal(true)
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
	require.True(t, assoc.t2Shutdown.start(60000))
	cross := &chunkShutdown{}
	p := peerPacket(assoc, []chunk{cross, &chunkCookieAck{}})
	assoc.beginInboundPacket(p)
	require.NoError(t, assoc.handleChunk(p, cross))
	require.False(t, assoc.t2Shutdown.isRunning())
	assoc.handleChunksEnd()
	out, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, out, 3)
	requireInboundAdmissionSACK(t, out[0], 1)
	requireInboundAdmissionError(t, out[1], inboundAdmissionReceiveCount)
	require.IsType(t, &chunkShutdownAck{}, decodeInboundAdmissionReply(t, out[2]).chunks[0])
	require.True(t, assoc.t2Shutdown.isRunning())
}

func TestClosingStaleRestartDiscardsTrailingData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.myVerificationTag = 0x11111111
		assoc.peerVerificationTag = 0x22222222
		peer := restartTestInit(0x33333333)
		ack, cookie := issueRestartCookie(t, assoc, peer)
		assoc.setState(shutdownSent)
		assoc.sendZeroChecksum = true
		time.Sleep(restartCookieLifetime + time.Second)
		pkt := peerPacket(assoc, []chunk{&chunkCookieEcho{cookie: cookie}, inboundAdmissionData(1, 0, false)})
		pkt.verificationTag = ack.initiateTag
		raw, err := pkt.marshal(true)
		require.NoError(t, err)
		require.NoError(t, assoc.handleInbound(raw))
		out, running := assoc.gatherOutbound()
		require.True(t, running)
		require.Len(t, out, 1)
		var reply packet
		require.NoError(t, reply.unmarshal(true, out[0]))
		requireSingleErrorCause(t, []*packet{&reply}, peer.initiateTag, staleCookieError)
		require.Zero(t, assoc.peerLastTSN())
	})
}

func TestClosingStaleRestartDiscardsTrailingReflectedAbort(t *testing.T) {
	const (
		localTag   = uint32(0x11111111)
		newPeerTag = uint32(0x33333333)
	)
	peer := inboundAdmissionPeer(1)
	peer.zeroChecksum = true
	assoc := newEstablishedTestAssociation(t, testAssociationSetup{
		localTag:    localTag,
		hasLocalTag: true,
	}, peer)
	assoc.ackMode = ackModeNoDelay
	require.True(t, assoc.sendZeroChecksum)
	require.NotZero(t, assoc.peerVerificationTag)
	require.True(t, assoc.hasPeerVerificationTag)
	require.NotEqual(t, assoc.myVerificationTag, assoc.peerVerificationTag)
	require.NotEqual(t, newPeerTag, assoc.peerVerificationTag)

	newPeerInit := restartTestInit(newPeerTag)
	cookie, err := assoc.restartCookies.seal(restartCandidate{
		localTieTag: assoc.myVerificationTag,
		peerTieTag:  assoc.peerVerificationTag,
		localTag:    assoc.peerVerificationTag,
		localTSN:    assoc.outboundTSNLedger.nextTSN(),
	}, &newPeerInit.chunkInitCommon, time.Now().Add(-(restartCookieLifetime + time.Second)))
	require.NoError(t, err)

	assoc.setState(shutdownSent)

	pkt := peerPacket(assoc, []chunk{
		&chunkCookieEcho{cookie: cookie},
		&chunkAbort{chunkHeader: chunkHeader{flags: 1}}, // T bit set
	})
	pkt.verificationTag = assoc.peerVerificationTag
	raw, err := pkt.marshal(true)
	require.NoError(t, err)

	var decoded packet
	require.NoError(t, decoded.unmarshal(true, raw))
	require.Len(t, decoded.chunks, 2)
	decodedAbort, ok := decoded.chunks[1].(*chunkAbort)
	require.True(t, ok)
	require.Equal(t, uint8(1), decodedAbort.flags)
	require.True(t, assoc.validPacketForAssociation(&decoded, decodedAbort))

	require.NoError(t, assoc.handleInbound(raw))
	require.Equal(t, shutdownSent, assoc.getState())

	out, running := assoc.gatherOutbound()
	require.True(t, running)
	require.Len(t, out, 1)
	var reply packet
	require.NoError(t, reply.unmarshal(true, out[0]))
	requireSingleErrorCause(t, []*packet{&reply}, newPeerInit.initiateTag, staleCookieError)
}

func TestClosingHeartbeatPreservesDelayedAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.ackMode = ackModeNormal
		assoc.setState(shutdownPending)
		assoc.outboundTSNLedger.reset(100)
		assoc.outboundTSNLedger.assign(mkChunk(100, time.Now()))
		heartbeat := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: []byte("test")}}}
		_, err := heartbeat.Marshal()
		require.NoError(t, err)
		out := receiveInboundAdmissionChunks(t, assoc, heartbeat, inboundAdmissionData(1, 0, false))
		require.Len(t, out, 1)
		require.True(t, assoc.ackTimer.isRunning())
		time.Sleep(time.Second)
		synctest.Wait()
		out, running := assoc.gatherOutbound()
		require.True(t, running)
		require.Len(t, out, 1)
		requireInboundAdmissionSACK(t, out[0], 1)
	})
}

func TestClosingWriterDrainAfterResetResults(t *testing.T) {
	for _, state := range []uint32{shutdownPending, shutdownReceived} {
		assoc := newInboundAdmissionAssociation(t, 3, false)
		assoc.mtu = packetHeaderSize + 2*resetResponseSize
		stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.NoError(t, assoc.sendResetRequest(stream))
		assoc.setState(state)
		reset := func(rsn uint32) chunk {
			return &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn, streamIdentifiers: []uint16{2}}}
		}
		duplicateAck := &chunkSelectiveAck{cumulativeTSNAck: assoc.outboundTSNLedger.cumulativeTSN()}
		input := peerPacket(assoc, []chunk{reset(4), reset(5), duplicateAck})
		assoc.beginInboundPacket(input)
		for _, c := range input.chunks[:2] {
			require.NoError(t, assoc.handleChunk(input, c))
		}
		require.False(t, assoc.hasCompletedPeerRSN)
		out, running := assoc.gatherOutbound()
		require.True(t, running)
		require.Len(t, out, 1)
		require.IsType(t, &chunkReconfig{}, decodeInboundAdmissionReply(t, out[0]).chunks[0])
		require.Equal(t, state, assoc.getState())
		require.NoError(t, assoc.handleChunk(input, duplicateAck))
		require.Equal(t, state, assoc.getState())
		assoc.handleChunksEnd()
		out, running = assoc.gatherOutbound()
		require.True(t, running)
		require.Len(t, out, 2)
		require.Len(t, out[0], int(assoc.mtu))
		var resultPacket packet
		require.NoError(t, resultPacket.unmarshal(true, out[0]))
		results := resultPacket.chunks
		require.Len(t, results, 2)
		for i, c := range results {
			require.EqualValues(t, 4+i, requireBundledResetResponse(t, c).reconfigResponseSequenceNumber)
		}
		closing := decodeInboundAdmissionReply(t, out[1]).chunks
		require.Len(t, closing, 1)
		if state == shutdownPending {
			require.IsType(t, &chunkShutdown{}, closing[0])
		} else {
			require.IsType(t, &chunkShutdownAck{}, closing[0])
		}
	}
}

func TestClosingResetCapacityAtCompletion(t *testing.T) {
	for _, state := range []uint32{shutdownPending, shutdownReceived} {
		assoc := newInboundAdmissionAssociation(t, 3, false)
		assoc.setState(state)
		assoc.outboundTSNLedger.reset(100)
		assoc.outboundTSNLedger.assign(mkChunk(100, time.Now()))
		assoc.mtu = packetHeaderSize + 2*resetResponseSize
		reset := func(rsn uint32) chunk {
			return &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn}}
		}
		out := receiveInboundAdmissionChunks(t, assoc, reset(1), &chunkSelectiveAck{cumulativeTSNAck: 99}, reset(2))
		require.Len(t, out, 1)
		require.Len(t, out[0], int(assoc.mtu))
		require.EqualValues(t, 2, assoc.completedPeerRSN)
		assoc.mtu = packetHeaderSize + resetResponseSize
		out = receiveInboundAdmissionChunks(t, assoc, reset(2))
		require.Len(t, out, 1)
		requireInboundResetResult(t, []*packet{decodeInboundAdmissionReply(t, out[0])}, 2, reconfigResultSuccessPerformed)
	}
}

func TestClosingResetSelectsStreamBeforeTrailingData(t *testing.T) {
	for _, fits := range []bool{true, false} {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		old, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		assoc.setState(shutdownPending)
		assoc.mtu = packetHeaderSize + resetResponseSize
		if !fits {
			assoc.mtu -= 4
		}
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1, streamIdentifiers: []uint16{0}}}
		receiveInboundAdmissionChunks(t, assoc, reset, inboundAdmissionData(1, 0, false))
		current := assoc.streams[0]
		require.NotNil(t, current)
		if fits {
			require.NotSame(t, old, current)
		} else {
			require.Same(t, old, current)
		}
		require.EqualValues(t, 1, assoc.peerLastTSN())
		require.True(t, current.reassemblyQueue.isReadable())
	}
}

func TestClosingForwardAfterStagedData(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		setup := testAssociationSetup{localTSN: 100, hasLocalTSN: true}
		assoc := newRecoveryAssociation(t, setup, inboundAdmissionPeer(2), interleaved)
		assoc.outboundTSNLedger.assign(mkChunk(100, time.Now()))
		assoc.setState(shutdownPending)
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1, streamIdentifiers: []uint16{1}}}
		var forward chunk = &chunkForwardTSN{newCumulativeTSN: 2}
		if interleaved {
			forward = &chunkIForwardTSN{newCumulativeTSN: 2}
		}
		out := receiveInboundAdmissionChunks(t, assoc, reset, inboundAdmissionData(1, 0, interleaved), forward)
		require.Len(t, out, 2)
		requireInboundAdmissionSACK(t, out[0], 2)
		require.NotNil(t, assoc.streams[0])
		require.True(t, assoc.streams[0].reassemblyQueue.isReadable())
	}
}

func TestClosingFinalSackWriterCallback(t *testing.T) {
	assoc := newInboundAdmissionAssociation(t, 1, false)
	stream, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	assoc.outboundTSNLedger.reset(100)
	last := mkChunk(100, time.Now())
	last.stream = stream
	stream.bufferedAmount = uint64(len(last.userData))
	assoc.outboundTSNLedger.assign(last)
	assoc.setState(shutdownPending)
	assoc.mtu = 48
	called := false
	stream.OnBufferedAmountLow(func() {
		called = true
		partial, _ := assoc.gatherOutbound()
		require.Empty(t, partial)
	})
	heartbeat := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: make([]byte, 20)}}}
	_, err = heartbeat.Marshal()
	require.NoError(t, err)
	out := receiveInboundAdmissionChunks(t, assoc, heartbeat, &chunkSelectiveAck{cumulativeTSNAck: 100})
	require.True(t, called)
	require.Len(t, out, 1)
	require.Len(t, out[0], 48)
	var reply packet
	require.NoError(t, reply.unmarshal(true, out[0]))
	require.Len(t, reply.chunks, 2)
	require.IsType(t, &chunkShutdown{}, reply.chunks[0])
	require.IsType(t, &chunkHeartbeatAck{}, reply.chunks[1])
}

func TestClosingLocalRequestBeforeFinalSack(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 1, false)
	a.mtu = 48
	a.outboundTSNLedger.reset(100)
	a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
	heartbeat := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: make([]byte, 20)}}}
	_, err := heartbeat.Marshal()
	require.NoError(t, err)
	p := peerPacket(a, []chunk{heartbeat, &chunkSelectiveAck{cumulativeTSNAck: 100}})
	a.beginInboundPacket(p)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, a.Shutdown(ctx), context.Canceled)
	for _, c := range p.chunks {
		require.NoError(t, a.handleChunk(p, c))
	}
	a.handleChunksEnd()
	out, running := a.gatherOutbound()
	require.True(t, running)
	require.Len(t, out, 1)
	require.Len(t, out[0], int(a.mtu))
	var reply packet
	require.NoError(t, reply.unmarshal(true, out[0]))
	require.Len(t, reply.chunks, 2)
	require.IsType(t, &chunkShutdown{}, reply.chunks[0])
	require.IsType(t, &chunkHeartbeatAck{}, reply.chunks[1])
}

func TestClosingDelayedSackExpiresBeforeWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newInboundAdmissionAssociation(t, 1, false)
		a.ackMode = ackModeNormal
		a.setState(shutdownPending)
		a.outboundTSNLedger.reset(100)
		a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
		for _, c := range []chunk{inboundAdmissionData(1, 0, false), &chunkSelectiveAck{cumulativeTSNAck: 100}} {
			raw, err := peerPacket(a, []chunk{c}).marshal(true)
			require.NoError(t, err)
			require.NoError(t, a.handleInbound(raw))
		}
		require.Equal(t, shutdownSent, a.getState())
		time.Sleep(time.Second)
		synctest.Wait()
		out, running := a.gatherOutbound()
		require.True(t, running)
		require.Len(t, out, 2)
		requireInboundAdmissionSACK(t, out[0], 1)
		require.IsType(t, &chunkShutdown{}, decodeInboundAdmissionReply(t, out[1]).chunks[0])
	})
}

func TestClosingCommittedResetAndMandatoryEcho(t *testing.T) {
	for _, trial := range []struct {
		name      string
		infoBytes int
		want      [][]chunk
	}{
		{"all fit", 1156, [][]chunk{{&chunkShutdown{}, &chunkHeartbeatAck{}, &chunkReconfig{}}}},
		{"reset precedes exact fit pair", 1172, [][]chunk{{&chunkReconfig{}}, {&chunkShutdown{}, &chunkHeartbeatAck{}}}},
		{"echo fills separate packet", 1180, [][]chunk{{&chunkShutdown{}, &chunkReconfig{}}, {&chunkHeartbeatAck{}}}},
	} {
		t.Run(trial.name, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 1, false)
			a.mtu = 1200
			a.outboundTSNLedger.reset(100)
			a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
			reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
			hb := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: make([]byte, trial.infoBytes)}}}
			_, err := hb.Marshal()
			require.NoError(t, err)
			sack := &chunkSelectiveAck{cumulativeTSNAck: 100}
			p := peerPacket(a, []chunk{reset, hb, sack})
			a.beginInboundPacket(p)
			require.NoError(t, a.handleChunk(p, reset))
			require.True(t, a.hasCompletedPeerRSN)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			require.ErrorIs(t, a.Shutdown(ctx), context.Canceled)
			require.NoError(t, a.handleChunk(p, hb))
			require.NoError(t, a.handleChunk(p, sack))
			a.handleChunksEnd()
			out, running := a.gatherOutbound()
			require.True(t, running)
			require.Len(t, out, len(trial.want))
			for i, raw := range out {
				require.LessOrEqual(t, len(raw), int(a.mtu))
				var reply packet
				require.NoError(t, reply.decode(true, raw, true))
				require.Len(t, reply.chunks, len(trial.want[i]))
				for j, c := range reply.chunks {
					require.IsType(t, trial.want[i][j], c)
				}
			}
		})
	}
}

func TestClosingDueSackWithNextInputOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newInboundAdmissionAssociation(t, 1, false)
		a.ackMode = ackModeNormal
		a.setState(shutdownPending)
		a.outboundTSNLedger.reset(100)
		a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
		for _, c := range []chunk{inboundAdmissionData(1, 0, false), &chunkSelectiveAck{cumulativeTSNAck: 100}} {
			raw, err := peerPacket(a, []chunk{c}).marshal(true)
			require.NoError(t, err)
			require.NoError(t, a.handleInbound(raw))
		}
		time.Sleep(time.Second)
		synctest.Wait()
		hb := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: []byte("later")}}}
		p := peerPacket(a, []chunk{hb})
		a.beginInboundPacket(p)
		out, running := a.gatherOutbound()
		require.True(t, running)
		require.Len(t, out, 2)
		requireInboundAdmissionSACK(t, out[0], 1)
		require.IsType(t, &chunkShutdown{}, decodeInboundAdmissionReply(t, out[1]).chunks[0])
		require.NoError(t, a.handleChunk(p, hb))
		a.handleChunksEnd()
	})
}

func TestClosingResetPublicationOrder(t *testing.T) {
	for _, beforeShutdown := range []bool{true, false} {
		a := newInboundAdmissionAssociation(t, 1, false)
		a.outboundTSNLedger.reset(100)
		a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
		if !beforeShutdown {
			a.setState(shutdownPending)
		}
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1, senderLastTSN: 1}}
		for i, c := range []chunk{reset, inboundAdmissionData(1, 0, false)} {
			if i == 1 && beforeShutdown {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				require.ErrorIs(t, a.Shutdown(ctx), context.Canceled)
			}
			wire, err := peerPacket(a, []chunk{c}).marshal(true)
			require.NoError(t, err)
			require.NoError(t, a.handleInbound(wire))
		}
		out, running := a.gatherOutbound()
		require.True(t, running)
		var results []reconfigResult
		for _, raw := range out {
			var p packet
			require.NoError(t, p.unmarshal(true, raw))
			for _, c := range p.chunks {
				if _, ok := c.(*chunkReconfig); ok {
					response := requireBundledResetResponse(t, c)
					require.EqualValues(t, 1, response.reconfigResponseSequenceNumber)
					results = append(results, response.result)
				}
			}
		}
		require.Equal(t, []reconfigResult{reconfigResultInProgress, reconfigResultSuccessPerformed}, results)
	}
}

func TestClosingRequestBetweenHeartbeatAndSack(t *testing.T) {
	a := newInboundAdmissionAssociation(t, 1, false)
	a.outboundTSNLedger.reset(100)
	a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
	hb := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: []byte("ping")}}}
	_, err := hb.Marshal()
	require.NoError(t, err)
	sack := &chunkSelectiveAck{cumulativeTSNAck: 100}
	p := peerPacket(a, []chunk{hb, sack})
	a.beginInboundPacket(p)
	require.NoError(t, a.handleChunk(p, hb))
	out, _ := a.gatherOutbound()
	require.Empty(t, out)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, a.Shutdown(ctx), context.Canceled)
	require.NoError(t, a.handleChunk(p, sack))
	a.handleChunksEnd()
	out, _ = a.gatherOutbound()
	require.Len(t, out, 1)
	var reply packet
	require.NoError(t, reply.unmarshal(true, out[0]))
	require.Len(t, reply.chunks, 2)
	require.IsType(t, &chunkShutdown{}, reply.chunks[0])
	ack, ok := reply.chunks[1].(*chunkHeartbeatAck)
	require.True(t, ok)
	require.Len(t, ack.params, 1)
	info, ok := ack.params[0].(*paramHeartbeatInfo)
	require.True(t, ok)
	require.Equal(t, []byte("ping"), info.heartbeatInformation)
}

func TestEstablishedHeartbeatAckDoesNotAdmitData(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 1, interleaved)
		ack := &chunkHeartbeatAck{params: []param{&paramHeartbeatInfo{heartbeatInformation: []byte("ping")}}}
		raw, err := peerPacket(a, []chunk{ack, inboundAdmissionData(1, 0, interleaved)}).marshal(true)
		require.NoError(t, err)
		require.NoError(t, a.handleInbound(raw))
		require.Zero(t, a.peerLastTSN())
		require.Empty(t, a.streams)
	}
}
