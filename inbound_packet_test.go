// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"context"
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// TestInboundPacketPublicationPoints pins where each packet obligation of a
// received packet is published: during its chunk, at packet completion, or
// through a will-send flag or the closing-reply queue.
func TestInboundPacketPublicationPoints(t *testing.T) {
	const invalidSID = inboundAdmissionReceiveCount

	for _, row := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"established single invalid-stream DATA", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			data := inboundAdmissionData(1, invalidSID, false)
			pkt := peerPacket(assoc, []chunk{data})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, data))
			requireGatheredChunkTypes(t, assoc, []chunkType{ctError})
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
		}},
		{"established invalid-stream DATA then HEARTBEAT", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			data := inboundAdmissionData(1, invalidSID, false)
			heartbeat := publicationHeartbeat(t)
			pkt := peerPacket(assoc, []chunk{data, heartbeat})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, data))
			requireGatheredChunkTypes(t, assoc)
			require.NoError(t, assoc.handleChunk(pkt, heartbeat))
			requireGatheredChunkTypes(t, assoc, []chunkType{ctHeartbeatAck})
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctError}, []chunkType{ctSack})
		}},
		{"established HEARTBEAT then SACK", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			heartbeat := publicationHeartbeat(t)
			sack := &chunkSelectiveAck{
				cumulativeTSNAck:               assoc.outboundTSNLedger.cumulativeTSN(),
				advertisedReceiverWindowCredit: 4096,
			}
			pkt := peerPacket(assoc, []chunk{heartbeat, sack})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, heartbeat))
			requireGatheredChunkTypes(t, assoc)
			require.NoError(t, assoc.handleChunk(pkt, sack))
			requireGatheredChunkTypes(t, assoc)
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctHeartbeatAck})
		}},
		{"established lone and bundled SHUTDOWN", func(t *testing.T) {
			lone := newInboundAdmissionAssociation(t, 1, false)
			receivePublicationPacket(t, lone,
				&chunkShutdown{cumulativeTSNAck: lone.outboundTSNLedger.cumulativeTSN()})
			lone.lock.Lock()
			require.True(t, lone.willSendShutdownAck)
			require.Empty(t, lone.closingReplies)
			lone.lock.Unlock()
			requireGatheredChunkTypes(t, lone, []chunkType{ctShutdownAck})

			bundled := newInboundAdmissionAssociation(t, 1, false)
			receivePublicationPacket(t, bundled,
				&chunkShutdown{cumulativeTSNAck: bundled.outboundTSNLedger.cumulativeTSN()}, &chunkCookieAck{})
			bundled.lock.Lock()
			require.False(t, bundled.willSendShutdownAck)
			require.Len(t, bundled.closingReplies, 1)
			bundled.lock.Unlock()
			requireGatheredChunkTypes(t, bundled, []chunkType{ctShutdownAck})
		}},
		{"established accepted restart then invalid-stream DATA", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.myVerificationTag = 0x11111111
			assoc.peerVerificationTag = 0x22222222
			peerInit := restartTestInit(0x33333333)
			ack, cookie := issueRestartCookie(t, assoc, peerInit)
			echo := &chunkCookieEcho{cookie: cookie}
			data := inboundAdmissionData(peerInit.initialTSN, invalidSID, false)
			pkt := peerPacket(assoc, []chunk{echo, data})
			pkt.verificationTag = ack.initiateTag
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, echo))
			require.Equal(t, uint64(1), assoc.restartGeneration)
			require.True(t, inboundPacketOpen(assoc))
			requireGatheredChunkTypes(t, assoc, []chunkType{ctCookieAck})
			require.NoError(t, assoc.handleChunk(pkt, data))
			requireGatheredChunkTypes(t, assoc, []chunkType{ctError})
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
		}},
		{"shutdown-ack-sent single restart COOKIE ECHO", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.myVerificationTag = 0x11111111
			assoc.peerVerificationTag = 0x22222222
			peerInit := restartTestInit(0x33333333)
			ack, cookie := issueRestartCookie(t, assoc, peerInit)
			assoc.setState(shutdownAckSent)
			echo := &chunkCookieEcho{cookie: cookie}
			pkt := peerPacket(assoc, []chunk{echo})
			pkt.verificationTag = ack.initiateTag
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, echo))
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctError})
			require.Equal(t, peerInit.initiateTag, binary.BigEndian.Uint32(raw[0][4:]),
				"the ERROR carries the restart tag")
			assoc.handleChunksEnd()
			assoc.lock.Lock()
			require.Len(t, assoc.closingReplies, 1)
			assoc.lock.Unlock()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctShutdownAck})
		}},
		{"shutdown-sent DATA with no packet open", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownSent)
			assoc.handleChunksStart()
			require.False(t, inboundPacketOpen(assoc))
			assoc.lock.Lock()
			require.Nil(t, assoc.handleData(inboundAdmissionData(1, 0, false)))
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			assoc.lock.Lock()
			require.True(t, assoc.willSendShutdown)
			assoc.lock.Unlock()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctSack}, []chunkType{ctShutdown})
		}},
		{"established single SACK with local shutdown requested", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			sack := &chunkSelectiveAck{
				cumulativeTSNAck:               assoc.outboundTSNLedger.cumulativeTSN(),
				advertisedReceiverWindowCredit: 4096,
			}
			pkt := peerPacket(assoc, []chunk{sack})
			assoc.beginInboundPacket(pkt)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			require.ErrorIs(t, assoc.Shutdown(ctx), context.Canceled)
			require.Equal(t, shutdownPending, assoc.getState())
			require.NoError(t, assoc.handleChunk(pkt, sack))
			require.Equal(t, shutdownPending, assoc.getState())
			requireGatheredChunkTypes(t, assoc)
			assoc.handleChunksEnd()
			require.Equal(t, shutdownSent, assoc.getState())
			requireGatheredChunkTypes(t, assoc, []chunkType{ctShutdown})
		}},
		{"local abort pending at packet completion", func(t *testing.T) {
			bundle := newInboundAdmissionAssociation(t, 1, false)
			data := inboundAdmissionData(1, invalidSID, false)
			pkt := peerPacket(bundle, []chunk{data, &chunkCookieAck{}})
			bundle.beginInboundPacket(pkt)
			for _, c := range pkt.chunks {
				require.NoError(t, bundle.handleChunk(pkt, c))
			}
			bundle.lock.Lock()
			bundle.abortProtocolViolation("test")
			bundle.lock.Unlock()
			bundle.handleChunksEnd()
			bundle.lock.Lock()
			require.Equal(t, ackStateIdle, bundle.ackState)
			require.Zero(t, bundle.controlQueue.size(), "the held ERROR is dropped")
			bundle.lock.Unlock()

			single := newInboundAdmissionAssociation(t, 1, false)
			pkt = peerPacket(single, []chunk{data})
			single.beginInboundPacket(pkt)
			require.NoError(t, single.handleChunk(pkt, data))
			single.lock.Lock()
			require.Equal(t, 1, single.controlQueue.size(), "the ERROR is already queued")
			single.abortProtocolViolation("test")
			single.lock.Unlock()
			single.handleChunksEnd()
			single.lock.Lock()
			require.Equal(t, ackStateImmediate, single.ackState)
			single.lock.Unlock()

			requireGatheredChunkTypes(t, bundle, []chunkType{ctAbort})
			requireGatheredChunkTypes(t, single, []chunkType{ctAbort})
		}},
		{"peer ABORT after invalid-stream DATA", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			raw, err := assoc.marshalPacket(peerPacket(assoc, []chunk{
				inboundAdmissionData(1, invalidSID, false), &chunkAbort{},
			}))
			require.NoError(t, err)
			require.Error(t, assoc.handleInbound(raw))
			require.Equal(t, closed, assoc.getState())
			require.False(t, inboundPacketOpen(assoc))
			assoc.lock.Lock()
			defer assoc.lock.Unlock()
			require.Zero(t, assoc.controlQueue.size())
			require.Empty(t, assoc.closingReplies)
			require.Equal(t, ackStateIdle, assoc.ackState)
		}},
		{"shutdown-sent DATA with T2 expiry during the packet", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownSent)
			data := inboundAdmissionData(1, 0, false)
			pkt := peerPacket(assoc, []chunk{data, &chunkCookieAck{}})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, data))
			assoc.lock.Lock()
			assoc.onShutdownTimeout(1)
			assoc.lock.Unlock()
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctShutdown})
			require.Equal(t, uint32(0), requirePublishedShutdown(t, raw[0]).cumulativeTSNAck,
				"a SHUTDOWN sent during the packet carries the cumulative TSN from before it")
			require.NoError(t, assoc.handleChunk(pkt, pkt.chunks[1]))
			assoc.handleChunksEnd()
			raw = requireGatheredChunkTypes(t, assoc, []chunkType{ctSack}, []chunkType{ctShutdown})
			require.Equal(t, uint32(1), requirePublishedShutdown(t, raw[1]).cumulativeTSNAck)
		}},
		{"closed COOKIE ECHO then invalid-stream DATA", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(closed)
			assoc.handshakeCompletedCh = make(chan error, 1)
			init := &chunkInit{chunkInitCommon: chunkInitCommon{
				initiateTag: 0x44444444, advertisedReceiverWindowCredit: 4096,
				numOutboundStreams: 10, numInboundStreams: 10, initialTSN: 1,
			}}
			replies, err := assoc.handleInit(&packet{
				sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
			}, init)
			require.NoError(t, err)
			require.Len(t, replies, 1)
			initAck, ok := replies[0].chunks[0].(*chunkInitAck)
			require.True(t, ok)
			cookie, ok := initAck.params[0].(*paramStateCookie)
			require.True(t, ok)

			echo := &chunkCookieEcho{cookie: cookie.cookie}
			data := inboundAdmissionData(1, invalidSID, false)
			pkt := peerPacket(assoc, []chunk{echo, data})
			pkt.verificationTag = initAck.initiateTag
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, echo))
			require.Equal(t, established, assoc.getState())
			requireGatheredChunkTypes(t, assoc, []chunkType{ctCookieAck})
			require.NoError(t, assoc.handleChunk(pkt, data))
			requireGatheredChunkTypes(t, assoc, []chunkType{ctError})
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
		}},
	} {
		t.Run(row.name, row.run)
	}
}

// inboundPacketOpen reports whether the association is processing a received packet.
func inboundPacketOpen(a *Association) bool {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.inbound.isOpen()
}

func publicationHeartbeat(t *testing.T) *chunkHeartbeat {
	t.Helper()

	heartbeat := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: []byte("test")}}}
	_, err := heartbeat.Marshal()
	require.NoError(t, err)

	return heartbeat
}

func receivePublicationPacket(t *testing.T, assoc *Association, chunks ...chunk) {
	t.Helper()

	raw, err := assoc.marshalPacket(peerPacket(assoc, chunks))
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))
}

// requireGatheredChunkTypes runs the writer once and requires one gathered
// packet per want entry, each with exactly those chunk types in order.
func requireGatheredChunkTypes(t *testing.T, assoc *Association, want ...[]chunkType) [][]byte {
	t.Helper()

	raw, _ := assoc.gatherOutbound()
	got := make([][]chunkType, 0, len(raw))
	for _, wire := range raw {
		require.GreaterOrEqual(t, len(wire), packetHeaderSize)
		var types []chunkType
		for offset := packetHeaderSize; offset < len(wire); {
			require.GreaterOrEqual(t, len(wire)-offset, chunkHeaderSize)
			length := int(binary.BigEndian.Uint16(wire[offset+2:]))
			require.GreaterOrEqual(t, length, chunkHeaderSize)
			types = append(types, chunkType(wire[offset]))
			offset += length + getPadding(length)
		}
		got = append(got, types)
	}
	if want == nil {
		want = [][]chunkType{}
	}
	require.Equal(t, want, got)

	return raw
}

func requirePublishedShutdown(t *testing.T, raw []byte) *chunkShutdown {
	t.Helper()

	var pkt packet
	require.NoError(t, pkt.unmarshal(true, raw))
	require.Len(t, pkt.chunks, 1)
	shutdown, ok := pkt.chunks[0].(*chunkShutdown)
	require.True(t, ok)

	return shutdown
}

// TestInboundPacketPolicy pins the hold-or-release decision made once, at
// begin, from the packet, the association state and the MTU, and the states
// the lifecycle leaves the owner in.
func TestInboundPacketPolicy(t *testing.T) {
	const mtu = 1200
	remaining := int64(mtu - packetHeaderSize)
	data := &chunkPayloadData{}
	sack := &chunkSelectiveAck{}
	shutdown := &chunkShutdown{}
	cookieAck := &chunkCookieAck{}
	echo := &chunkCookieEcho{}

	for _, row := range []struct {
		name   string
		chunks []chunk // nil: no packet
		state  uint32
		want   inboundPacket
	}{
		{"no packet", nil, established, inboundPacket{}},
		{"established single chunk", []chunk{data}, established, inboundPacket{mode: inboundReleasing}},
		{"established lone SHUTDOWN", []chunk{shutdown}, established, inboundPacket{mode: inboundReleasing}},
		{"established bundle", []chunk{data, cookieAck}, established, inboundPacket{
			mode: inboundHolding, remaining: remaining, bundled: true,
		}},
		{"established bundle with SACK", []chunk{data, sack}, established, inboundPacket{
			mode: inboundHolding, remaining: remaining, bundled: true, containsSACK: true,
		}},
		{"established bundle with SHUTDOWN", []chunk{shutdown, cookieAck}, established, inboundPacket{
			mode: inboundHolding, remaining: remaining, bundled: true, closing: true,
		}},
		{"closed bundle that establishes", []chunk{echo, data}, closed, inboundPacket{mode: inboundReleasing}},
		{"cookie-echoed bundle", []chunk{cookieAck, data}, cookieEchoed, inboundPacket{mode: inboundReleasing}},
		{"shutdown-pending single chunk", []chunk{sack}, shutdownPending, inboundPacket{
			mode: inboundHolding, remaining: remaining, closing: true, containsSACK: true,
		}},
		{"shutdown-sent single chunk", []chunk{data}, shutdownSent, inboundPacket{
			mode: inboundHolding, remaining: remaining, closing: true,
		}},
		{"shutdown-received single chunk", []chunk{data}, shutdownReceived, inboundPacket{
			mode: inboundHolding, remaining: remaining, closing: true,
		}},
		{"shutdown-ack-sent single chunk", []chunk{echo}, shutdownAckSent, inboundPacket{
			mode: inboundHolding, remaining: remaining, closing: true,
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var pkt *packet
			if row.chunks != nil {
				pkt = &packet{chunks: row.chunks}
			}
			got := newInboundPacket(pkt, row.state, mtu)
			require.Equal(t, row.want, got)
			require.Equal(t, row.want.mode != inboundDetached, got.isOpen())
			require.Equal(t, row.want.mode == inboundHolding, got.holds())
		})
	}

	t.Run("restart keeps the packet open and releasing", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		heartbeat := publicationHeartbeat(t)
		pkt := peerPacket(assoc, []chunk{heartbeat, inboundAdmissionData(1, inboundAdmissionReceiveCount, false)})
		assoc.beginInboundPacket(pkt)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, assoc.Shutdown(ctx), context.Canceled)
		for _, c := range pkt.chunks {
			require.NoError(t, assoc.handleChunk(pkt, c))
		}
		assoc.lock.Lock()
		defer assoc.lock.Unlock()
		require.True(t, assoc.inbound.shutdownAfterInput)
		require.Len(t, assoc.inbound.heartbeats, 1)
		require.Len(t, assoc.inbound.diagnostics, 1)
		assoc.inbound.restart()
		require.Equal(t, inboundPacket{mode: inboundReleasing}, assoc.inbound)
	})

	t.Run("restart with no packet open stays detached", func(t *testing.T) {
		var owner inboundPacket
		owner.restart()
		require.Equal(t, inboundPacket{}, owner)

		assoc := newRestartCookieTestAssociation(t)
		ack, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
		require.Len(t, echoRestartCookiePacket(assoc, ack.initiateTag, cookie), 1)
		require.Equal(t, uint64(1), assoc.restartGeneration)
		require.Equal(t, inboundPacket{}, assoc.inbound)
	})

	t.Run("local shutdown during an open packet", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		releasing := newInboundAdmissionAssociation(t, 1, false)
		releasing.beginInboundPacket(peerPacket(releasing, []chunk{cookieAck}))
		require.ErrorIs(t, releasing.Shutdown(ctx), context.Canceled)
		releasing.lock.Lock()
		require.Equal(t, inboundPacket{mode: inboundReleasing, shutdownAfterInput: true}, releasing.inbound)
		releasing.lock.Unlock()

		// Nothing is outstanding, so a holding packet postpones too, and is marked closing.
		holding := newInboundAdmissionAssociation(t, 1, false)
		holding.beginInboundPacket(peerPacket(holding, []chunk{cookieAck, cookieAck}))
		require.ErrorIs(t, holding.Shutdown(ctx), context.Canceled)
		holding.lock.Lock()
		require.True(t, holding.inbound.holds())
		require.True(t, holding.inbound.closing)
		require.True(t, holding.inbound.shutdownAfterInput)
		holding.lock.Unlock()
	})

	t.Run("abandon leaves the zero value", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		pkt := peerPacket(assoc, []chunk{inboundAdmissionData(1, inboundAdmissionReceiveCount, false), cookieAck})
		assoc.beginInboundPacket(pkt)
		require.NoError(t, assoc.handleChunk(pkt, pkt.chunks[0]))
		assoc.lock.Lock()
		require.Len(t, assoc.inbound.diagnostics, 1)
		assoc.abandonInboundPacket()
		require.Equal(t, inboundPacket{}, assoc.inbound)
		require.Zero(t, assoc.controlQueue.size())
		assoc.lock.Unlock()
	})

	t.Run("packet completion leaves the zero value", func(t *testing.T) {
		assoc := newInboundAdmissionAssociation(t, 1, false)
		assoc.setState(shutdownSent)
		heartbeat := publicationHeartbeat(t)
		pkt := peerPacket(assoc, []chunk{inboundAdmissionData(1, 0, false), heartbeat})
		assoc.beginInboundPacket(pkt)
		require.True(t, inboundPacketOpen(assoc))
		for _, c := range pkt.chunks {
			require.NoError(t, assoc.handleChunk(pkt, c))
		}
		assoc.handleChunksEnd()
		assoc.lock.Lock()
		require.Equal(t, inboundPacket{}, assoc.inbound)
		assoc.lock.Unlock()
		requireGatheredChunkTypes(t, assoc, []chunkType{ctSack}, []chunkType{ctShutdown, ctHeartbeatAck})
	})
}

// TestInboundPacketObligations pins the destination of each producer's
// obligation that no publication row covers: the control queue, a will-send
// flag, the closing-reply queue, and whether T2 keeps running.
func TestInboundPacketObligations(t *testing.T) {
	for _, row := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"established lone RECONFIG with a performable reset", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: 7,
				streamIdentifiers:             []uint16{0},
			}}
			pkt := peerPacket(assoc, []chunk{reset})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, reset))
			assoc.lock.Lock()
			require.Equal(t, 1, assoc.controlQueue.size(), "the result is queued during its chunk")
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctReconfig})
		}},
		{"established lone HEARTBEAT", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			heartbeat := publicationHeartbeat(t)
			pkt := peerPacket(assoc, []chunk{heartbeat})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, heartbeat))
			assoc.lock.Lock()
			require.Equal(t, 1, assoc.controlQueue.size(), "the HEARTBEAT ACK is queued during its chunk")
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctHeartbeatAck})
		}},
		{"shutdown-sent lone SHUTDOWN ACK", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownSent)
			shutdownAck := &chunkShutdownAck{}
			pkt := peerPacket(assoc, []chunk{shutdownAck})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, shutdownAck))
			assoc.lock.Lock()
			require.True(t, assoc.shutdownCompletePending)
			require.False(t, assoc.willSendShutdownComplete, "SHUTDOWN COMPLETE waits for packet completion")
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			assoc.lock.Lock()
			require.True(t, assoc.willSendShutdownComplete)
			require.Empty(t, assoc.closingReplies)
			assoc.lock.Unlock()
		}},
		{"shutdown-ack-sent lone SHUTDOWN with T2 running", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownAckSent)
			assoc.lock.Lock()
			assoc.t2Shutdown.start(assoc.rtoMgr.getRTO())
			assoc.lock.Unlock()
			shutdown := &chunkShutdown{cumulativeTSNAck: assoc.outboundTSNLedger.cumulativeTSN()}
			pkt := peerPacket(assoc, []chunk{shutdown})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, shutdown))
			assoc.lock.Lock()
			require.True(t, assoc.t2Shutdown.isRunning(), "a held SHUTDOWN ACK leaves T2 running")
			require.False(t, assoc.willSendShutdownAck)
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			assoc.lock.Lock()
			require.Len(t, assoc.closingReplies, 1)
			require.False(t, assoc.willSendShutdownAck)
			assoc.lock.Unlock()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctShutdownAck})
		}},
		{"shutdown-sent lone DATA with T2 running", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownSent)
			assoc.lock.Lock()
			assoc.t2Shutdown.start(assoc.rtoMgr.getRTO())
			assoc.lock.Unlock()
			data := inboundAdmissionData(1, 0, false)
			pkt := peerPacket(assoc, []chunk{data})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, data))
			assoc.lock.Lock()
			require.True(t, assoc.t2Shutdown.isRunning(), "a held shutdown response leaves T2 running")
			require.False(t, assoc.willSendShutdown)
			require.False(t, assoc.willSendShutdownAck)
			require.Zero(t, assoc.controlQueue.size())
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			assoc.lock.Lock()
			require.Len(t, assoc.closingReplies, 1)
			require.False(t, assoc.willSendShutdown)
			assoc.lock.Unlock()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctSack}, []chunkType{ctShutdown})
		}},
		{"shutdown-received drain with no packet open", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownReceived)
			require.False(t, inboundPacketOpen(assoc))
			requireGatheredChunkTypes(t, assoc, []chunkType{ctShutdownAck})
			require.Equal(t, shutdownAckSent, assoc.getState())
			assoc.lock.Lock()
			require.Empty(t, assoc.closingReplies)
			require.False(t, assoc.willSendShutdownAck, "the will-send flag was consumed by the writer")
			assoc.lock.Unlock()
		}},
	} {
		t.Run(row.name, row.run)
	}
}

// TestInboundPacketAckPublication pins the acknowledgement state that packet
// completion publishes: ackState, the acknowledgement timer and the packets
// the writer then emits. Every row runs on the synctest clock, so a delayed
// SACK's timer expires only when a row advances time.
func TestInboundPacketAckPublication(t *testing.T) {
	gap := inboundAdmissionData(2, 0, false)
	gap.streamSequenceNumber = 1
	flagged := inboundAdmissionData(1, 0, false)
	flagged.immediateSack = true
	next := inboundAdmissionData(2, 0, false)
	next.streamSequenceNumber = 1
	// immediateAckRow receives before, if any, and runs the writer; then a
	// packet carrying c must publish an immediate SACK.
	immediateAckRow := func(before []chunk, c chunk, wantCum uint32) func(t *testing.T) {
		return func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.ackMode = ackModeNormal
			if before != nil {
				receivePublicationPacket(t, assoc, before...)
				assoc.gatherOutbound()
			}
			requireImmediateAckPublication(t, assoc, c)
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
			requireInboundAdmissionSACK(t, raw[0], wantCum)
		}
	}

	for _, row := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"established in-order DATA delays the SACK", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.ackMode = ackModeNormal
			receivePublicationPacket(t, assoc, inboundAdmissionData(1, 0, false))
			requireAckPublication(t, assoc, ackStateDelay, true)
			requireGatheredChunkTypes(t, assoc)
			time.Sleep(ackInterval)
			synctest.Wait()
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
			requireInboundAdmissionSACK(t, raw[0], 1)
			requireAckPublication(t, assoc, ackStateIdle, false)
		}},
		{"established DATA with a gap", immediateAckRow(nil, gap, 0)},
		{"established DATA with the immediate flag", immediateAckRow(nil, flagged, 1)},
		{"established duplicate DATA", immediateAckRow([]chunk{flagged}, inboundAdmissionData(1, 0, false), 1)},
		{"established in-order DATA while a SACK is delayed", immediateAckRow([]chunk{inboundAdmissionData(1, 0, false)}, next, 2)},
		{"established stale FORWARD TSN", func(t *testing.T) {
			assoc := newRecoveryAssociation(t, testAssociationSetup{}, inboundAdmissionPeer(1), false)
			assoc.ackMode = ackModeNormal
			requireImmediateAckPublication(t, assoc, &chunkForwardTSN{newCumulativeTSN: 0})
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
			requireInboundAdmissionSACK(t, raw[0], 0)
		}},
		{"shutdown-sent DATA with no packet open", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownSent)
			assoc.lock.Lock()
			assoc.t2Shutdown.start(assoc.rtoMgr.getRTO())
			assoc.lock.Unlock()
			assoc.handleChunksStart()
			assoc.lock.Lock()
			require.Nil(t, assoc.handleData(inboundAdmissionData(1, 0, false)))
			require.False(t, assoc.t2Shutdown.isRunning(), "T2 stops for the SHUTDOWN response")
			require.Equal(t, ackStateIdle, assoc.ackState, "nothing is published before packet completion")
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			requireAckPublication(t, assoc, ackStateImmediate, false)
			assoc.lock.Lock()
			require.True(t, assoc.willSendShutdown)
			require.False(t, assoc.t2Shutdown.isRunning())
			assoc.lock.Unlock()
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctSack}, []chunkType{ctShutdown})
			requireInboundAdmissionSACK(t, raw[0], 1)
			require.Equal(t, uint32(1), requirePublishedShutdown(t, raw[1]).cumulativeTSNAck)
			requireAckPublication(t, assoc, ackStateIdle, false)
			assoc.lock.Lock()
			require.True(t, assoc.t2Shutdown.isRunning(), "sending the SHUTDOWN re-arms T2")
			assoc.lock.Unlock()
		}},
		{"shutdown-sent DATA in a holding packet", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.setState(shutdownSent)
			assoc.lock.Lock()
			assoc.t2Shutdown.start(assoc.rtoMgr.getRTO())
			assoc.lock.Unlock()
			data := inboundAdmissionData(1, 0, false)
			pkt := peerPacket(assoc, []chunk{data})
			assoc.beginInboundPacket(pkt)
			require.NoError(t, assoc.handleChunk(pkt, data))
			requireAckPublication(t, assoc, ackStateIdle, false)
			assoc.handleChunksEnd()
			// The closing reply takes the SACK, so ackState returns to idle.
			requireAckPublication(t, assoc, ackStateIdle, false)
			assoc.lock.Lock()
			require.Len(t, assoc.closingReplies, 1)
			require.False(t, assoc.willSendShutdown)
			assoc.lock.Unlock()
			raw := requireGatheredChunkTypes(t, assoc, []chunkType{ctSack}, []chunkType{ctShutdown})
			requireInboundAdmissionSACK(t, raw[0], 1)
			require.Equal(t, uint32(1), requirePublishedShutdown(t, raw[1]).cumulativeTSNAck)
			assoc.lock.Lock()
			require.True(t, assoc.t2Shutdown.isRunning(), "sending the SHUTDOWN re-arms T2")
			assoc.lock.Unlock()
		}},
		{"established DATA handled with no packet open", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.ackMode = ackModeNormal
			assoc.handleChunksStart()
			require.False(t, inboundPacketOpen(assoc))
			assoc.lock.Lock()
			require.Nil(t, assoc.handleData(inboundAdmissionData(1, 0, false)))
			require.Equal(t, ackStateIdle, assoc.ackState, "nothing is published before packet completion")
			assoc.lock.Unlock()
			assoc.handleChunksEnd()
			requireAckPublication(t, assoc, ackStateDelay, true)
		}},
		{"acknowledgement timer expires during the packet", func(t *testing.T) {
			// Releasing: the tail leaves ackState immediate and the writer sends one SACK.
			releasing := newInboundAdmissionAssociation(t, 1, false)
			releasing.ackMode = ackModeNormal
			receivePublicationPacket(t, releasing, inboundAdmissionData(1, 0, false))
			requireAckPublication(t, releasing, ackStateDelay, true)
			heartbeat := publicationHeartbeat(t)
			pkt := peerPacket(releasing, []chunk{heartbeat})
			releasing.beginInboundPacket(pkt)
			releasing.lock.Lock()
			releasing.onAckTimeout()
			releasing.lock.Unlock()
			require.NoError(t, releasing.handleChunk(pkt, heartbeat))
			releasing.handleChunksEnd()
			releasing.lock.Lock()
			require.Equal(t, ackStateImmediate, releasing.ackState)
			releasing.lock.Unlock()
			raw := requireGatheredChunkTypes(t, releasing, []chunkType{ctHeartbeatAck}, []chunkType{ctSack})
			requireInboundAdmissionSACK(t, raw[1], 1)

			// Closing: the published closing reply takes the SACK and leaves ackState idle.
			closing := newInboundAdmissionAssociation(t, 1, false)
			closing.ackMode = ackModeNormal
			receivePublicationPacket(t, closing, inboundAdmissionData(1, 0, false))
			requireAckPublication(t, closing, ackStateDelay, true)
			closing.setState(shutdownSent)
			pkt = peerPacket(closing, []chunk{heartbeat})
			closing.beginInboundPacket(pkt)
			closing.lock.Lock()
			closing.onAckTimeout()
			closing.lock.Unlock()
			require.NoError(t, closing.handleChunk(pkt, heartbeat))
			closing.handleChunksEnd()
			closing.lock.Lock()
			require.Equal(t, ackStateIdle, closing.ackState)
			closing.lock.Unlock()
			raw = requireGatheredChunkTypes(t, closing, []chunkType{ctSack}, []chunkType{ctHeartbeatAck})
			requireInboundAdmissionSACK(t, raw[0], 1)
		}},
		{"established restart mid-packet", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.ackMode = ackModeNormal
			assoc.myVerificationTag = 0x11111111
			assoc.peerVerificationTag = 0x22222222
			peerInit := restartTestInit(0x33333333)
			ack, cookie := issueRestartCookie(t, assoc, peerInit)
			echo := &chunkCookieEcho{cookie: cookie}
			after := inboundAdmissionData(peerInit.initialTSN, 0, false)
			pkt := peerPacket(assoc, []chunk{echo, after})
			pkt.verificationTag = ack.initiateTag
			assoc.beginInboundPacket(pkt)
			// A packet carries one tag, so no chunk the old generation accepts
			// can share a packet with the restart's COOKIE ECHO. State the
			// immediate SACK such a chunk would have requested directly.
			assoc.lock.Lock()
			assoc.immediateAckDue()
			require.True(t, assoc.inbound.immediateAckTriggered)
			assoc.lock.Unlock()
			require.NoError(t, assoc.handleChunk(pkt, echo))
			require.Equal(t, uint64(1), assoc.restartGeneration)
			assoc.lock.Lock()
			require.False(t, assoc.inbound.immediateAckTriggered, "the restart drops the old generation's immediate SACK")
			assoc.lock.Unlock()
			requireGatheredChunkTypes(t, assoc, []chunkType{ctCookieAck})
			require.NoError(t, assoc.handleChunk(pkt, after))
			assoc.handleChunksEnd()
			// The DATA after the restart requests a delayed SACK.
			requireAckPublication(t, assoc, ackStateDelay, true)
			requireGatheredChunkTypes(t, assoc)
		}},
		{"terminal outcomes at packet completion", func(t *testing.T) {
			// Local abort pending, holding: no acknowledgement state is published.
			holding := newInboundAdmissionAssociation(t, 1, false)
			holding.ackMode = ackModeNormal
			pkt := peerPacket(holding, []chunk{inboundAdmissionData(1, 0, false), &chunkCookieAck{}})
			holding.beginInboundPacket(pkt)
			for _, c := range pkt.chunks {
				require.NoError(t, holding.handleChunk(pkt, c))
			}
			holding.lock.Lock()
			holding.abortProtocolViolation("test")
			holding.lock.Unlock()
			holding.handleChunksEnd()
			requireAckPublication(t, holding, ackStateIdle, false)
			requireGatheredChunkTypes(t, holding, []chunkType{ctAbort})

			// Local abort pending, releasing: acknowledgement state is published.
			releasing := newInboundAdmissionAssociation(t, 1, false)
			releasing.ackMode = ackModeNormal
			data := inboundAdmissionData(1, 0, false)
			pkt = peerPacket(releasing, []chunk{data})
			releasing.beginInboundPacket(pkt)
			require.NoError(t, releasing.handleChunk(pkt, data))
			releasing.lock.Lock()
			releasing.abortProtocolViolation("test")
			releasing.lock.Unlock()
			releasing.handleChunksEnd()
			requireAckPublication(t, releasing, ackStateDelay, true)

			// Peer ABORT: the packet never completes.
			aborted := newInboundAdmissionAssociation(t, 1, false)
			raw, err := aborted.marshalPacket(peerPacket(aborted, []chunk{
				inboundAdmissionData(1, 0, false), &chunkAbort{},
			}))
			require.NoError(t, err)
			require.Error(t, aborted.handleInbound(raw))
			requireAckPublication(t, aborted, ackStateIdle, false)

			// SHUTDOWN COMPLETE pending: the DATA's SACK and SHUTDOWN are not published.
			complete := newInboundAdmissionAssociation(t, 1, false)
			complete.setState(shutdownSent)
			pkt = peerPacket(complete, []chunk{inboundAdmissionData(1, 0, false), &chunkShutdownAck{}})
			complete.beginInboundPacket(pkt)
			for _, c := range pkt.chunks {
				require.NoError(t, complete.handleChunk(pkt, c))
			}
			complete.handleChunksEnd()
			requireAckPublication(t, complete, ackStateIdle, false)
			complete.lock.Lock()
			require.True(t, complete.willSendShutdownComplete)
			require.False(t, complete.willSendShutdown)
			complete.lock.Unlock()
			requireGatheredChunkTypes(t, complete, []chunkType{ctShutdownComplete})
		}},
		{"consecutive packets", func(t *testing.T) {
			assoc := newInboundAdmissionAssociation(t, 1, false)
			assoc.ackMode = ackModeNormal
			gap := inboundAdmissionData(2, 0, false)
			gap.streamSequenceNumber = 1
			requireImmediateAckPublication(t, assoc, gap)
			requireGatheredChunkTypes(t, assoc, []chunkType{ctSack})
			requireAckPublication(t, assoc, ackStateIdle, false)

			receivePublicationPacket(t, assoc, publicationHeartbeat(t))
			requireAckPublication(t, assoc, ackStateIdle, false)
			requireGatheredChunkTypes(t, assoc, []chunkType{ctHeartbeatAck})
		}},
	} {
		t.Run(row.name, func(t *testing.T) { synctest.Test(t, row.run) })
	}
}

// requireAckPublication requires the published acknowledgement state and
// whether the acknowledgement timer runs.
func requireAckPublication(t *testing.T, assoc *Association, state int, timerRunning bool) {
	t.Helper()

	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	require.Equal(t, state, assoc.ackState, "ackState")
	require.Equal(t, timerRunning, assoc.ackTimer.isRunning(), "acknowledgement timer running")
}

// requireImmediateAckPublication receives one single-chunk packet and requires
// packet completion to publish an immediate SACK: ackState immediate, the
// acknowledgement timer stopped and the writer woken.
func requireImmediateAckPublication(t *testing.T, assoc *Association, c chunk) {
	t.Helper()

	pkt := peerPacket(assoc, []chunk{c})
	assoc.beginInboundPacket(pkt)
	require.NoError(t, assoc.handleChunk(pkt, c))
	assoc.lock.Lock()
	require.NotEqual(t, ackStateImmediate, assoc.ackState, "nothing is published before packet completion")
	assoc.lock.Unlock()
	for len(assoc.awakeWriteLoopCh) > 0 {
		<-assoc.awakeWriteLoopCh
	}
	assoc.handleChunksEnd()
	require.Len(t, assoc.awakeWriteLoopCh, 1, "the writer is woken")
	requireAckPublication(t, assoc, ackStateImmediate, false)
}
