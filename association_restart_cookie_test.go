// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRestartCookieTestAssociation(t *testing.T, opts ...AssociationOption) *Association {
	t.Helper()

	assoc := newUnestablishedTestAssociation(t, testAssociationSetup{options: opts})
	assoc.myVerificationTag = 0x11111111

	peer := defaultTestPeer()
	peer.receiveCredit = 4096
	peer.numOutboundStreams = 10
	peer.numInboundStreams = 10
	establishTestAssociation(t, assoc, peer)

	// Cleanups run last-in first-out, so the lock is released before the
	// driver's cleanup runs.
	assoc.lock.Lock()
	t.Cleanup(assoc.lock.Unlock)

	return assoc
}

func restartTestInit(initiateTag uint32, params ...param) *chunkInit {
	return &chunkInit{chunkInitCommon: chunkInitCommon{
		initiateTag:                    initiateTag,
		advertisedReceiverWindowCredit: 4096,
		numOutboundStreams:             10,
		numInboundStreams:              10,
		initialTSN:                     500,
		params:                         params,
	}}
}

func issueRestartCookie(t *testing.T, assoc *Association, init *chunkInit) (*chunkInitAck, []byte) {
	t.Helper()

	replies, err := assoc.handleInit(&packet{
		sourcePort:      assoc.destinationPort,
		destinationPort: assoc.sourcePort,
	}, init)
	require.NoError(t, err)
	require.Len(t, replies, 1)
	require.Len(t, replies[0].chunks, 1)

	ack, ok := replies[0].chunks[0].(*chunkInitAck)
	require.True(t, ok)
	require.NotEmpty(t, ack.params)

	cookie, ok := ack.params[0].(*paramStateCookie)
	require.True(t, ok)

	return ack, cookie.cookie
}

func echoRestartCookiePacket(assoc *Association, tag uint32, cookie []byte) []*packet {
	return assoc.handleCookieEcho(&packet{
		sourcePort:      assoc.destinationPort,
		destinationPort: assoc.sourcePort,
		verificationTag: tag,
	}, &chunkCookieEcho{cookie: cookie})
}

func requireSingleErrorCause(t *testing.T, replies []*packet, wantTag uint32, wantCode errorCauseCode) *errorCauseHeader {
	t.Helper()

	require.Len(t, replies, 1)
	assert.Equal(t, wantTag, replies[0].verificationTag)
	require.Len(t, replies[0].chunks, 1)

	errChunk, ok := replies[0].chunks[0].(*chunkError)
	require.True(t, ok)
	require.Len(t, errChunk.errorCauses, 1)

	cause, ok := errChunk.errorCauses[0].(*errorCauseHeader)
	require.True(t, ok)
	assert.Equal(t, wantCode, cause.code)

	return cause
}

func TestAssociationRestartCookieEcho(t *testing.T) {
	t.Run("outside closing state gate", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		ack, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag

		assoc.setState(closed)
		replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)

		assert.Nil(t, replies)
		assert.Equal(t, closed, assoc.getState())
		assert.Equal(t, wantLocal, assoc.myVerificationTag)
		assert.Equal(t, wantPeer, assoc.peerVerificationTag)
		assert.Zero(t, assoc.restartGeneration)
	})

	t.Run("MAC mismatch", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		ack, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag

		tampered := append([]byte(nil), cookie...)
		tampered[0] ^= 0xff

		replies := echoRestartCookiePacket(assoc, ack.initiateTag, tampered)

		assert.Nil(t, replies)
		assert.Equal(t, wantLocal, assoc.myVerificationTag)
		assert.Equal(t, wantPeer, assoc.peerVerificationTag)
		assert.Zero(t, assoc.restartGeneration)
	})

	t.Run("packet tag or ports differ from candidate", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		ack, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag

		// Echo with current verification tag instead of the candidate's proposed tag.
		replies := echoRestartCookiePacket(assoc, assoc.myVerificationTag, cookie)
		assert.Nil(t, replies)

		// Echo with candidate tag but mismatched ports.
		replies = assoc.handleCookieEcho(&packet{
			sourcePort:      assoc.destinationPort + 1,
			destinationPort: assoc.sourcePort,
			verificationTag: ack.initiateTag,
		}, &chunkCookieEcho{cookie: cookie})
		assert.Nil(t, replies)

		replies = assoc.handleCookieEcho(&packet{
			sourcePort:      assoc.destinationPort,
			destinationPort: assoc.sourcePort + 1,
			verificationTag: ack.initiateTag,
		}, &chunkCookieEcho{cookie: cookie})
		assert.Nil(t, replies)

		assert.Equal(t, wantLocal, assoc.myVerificationTag)
		assert.Equal(t, wantPeer, assoc.peerVerificationTag)
		assert.Zero(t, assoc.restartGeneration)
	})

	t.Run("competing cookie after another restart", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		ackA, cookieA := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
		ackB, cookieB := issueRestartCookie(t, assoc, restartTestInit(0x44444444))

		repliesB := echoRestartCookiePacket(assoc, ackB.initiateTag, cookieB)
		require.Len(t, repliesB, 1)
		require.Len(t, repliesB[0].chunks, 1)
		require.IsType(t, &chunkCookieAck{}, repliesB[0].chunks[0])
		require.Equal(t, ackB.initiateTag, assoc.myVerificationTag)
		require.Equal(t, uint32(0x44444444), assoc.peerVerificationTag)
		require.Equal(t, uint64(1), assoc.restartGeneration)

		repliesA := echoRestartCookiePacket(assoc, ackA.initiateTag, cookieA)
		assert.Nil(t, repliesA)
		assert.Equal(t, ackB.initiateTag, assoc.myVerificationTag)
		assert.Equal(t, uint32(0x44444444), assoc.peerVerificationTag)
		assert.Equal(t, uint64(1), assoc.restartGeneration)
	})

	t.Run("expired cookie", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRestartCookieTestAssociation(t)
			synctest.Wait()

			peerInit := restartTestInit(0x33333333)
			ack, cookie := issueRestartCookie(t, assoc, peerInit)
			wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag

			time.Sleep(restartCookieLifetime + 1500*time.Millisecond)

			replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)

			cause := requireSingleErrorCause(t, replies, peerInit.initiateTag, staleCookieError)
			require.Len(t, cause.raw, 4)
			assert.Equal(t, uint32(1_500_000), binary.BigEndian.Uint32(cause.raw))
			assert.Equal(t, wantLocal, assoc.myVerificationTag)
			assert.Equal(t, wantPeer, assoc.peerVerificationTag)
			assert.Zero(t, assoc.restartGeneration)
		})
	})

	t.Run("future-dated cookie", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag
		peerInit := restartTestInit(0x33333333)

		const proposedTag = uint32(0x55555555)
		cookie, err := assoc.restartCookies.seal(restartCandidate{
			localTieTag: assoc.myVerificationTag,
			peerTieTag:  assoc.peerVerificationTag,
			localTag:    proposedTag,
			localTSN:    assoc.outboundTSNLedger.nextTSN(),
		}, &peerInit.chunkInitCommon, time.Now().Add(10*time.Second))
		require.NoError(t, err)

		replies := echoRestartCookiePacket(assoc, proposedTag, cookie)

		cause := requireSingleErrorCause(t, replies, peerInit.initiateTag, staleCookieError)
		require.Len(t, cause.raw, 4)
		assert.Zero(t, binary.BigEndian.Uint32(cause.raw))
		assert.Equal(t, wantLocal, assoc.myVerificationTag)
		assert.Equal(t, wantPeer, assoc.peerVerificationTag)
		assert.Zero(t, assoc.restartGeneration)
	})

	t.Run("fresh cookie in SHUTDOWN-ACK-SENT", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		peerInit := restartTestInit(0x33333333)
		ack, cookie := issueRestartCookie(t, assoc, peerInit)
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag

		assoc.setState(shutdownAckSent)
		assoc.willSendShutdownAck = false

		replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)

		requireSingleErrorCause(t, replies, peerInit.initiateTag, cookieReceivedWhileShuttingDown)
		assert.True(t, assoc.willSendShutdownAck)
		assert.Equal(t, shutdownAckSent, assoc.getState())
		assert.Equal(t, wantLocal, assoc.myVerificationTag)
		assert.Equal(t, wantPeer, assoc.peerVerificationTag)
		assert.Zero(t, assoc.restartGeneration)
	})

	t.Run("restartAssociation fails", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(
			t,
			WithEnableInterleaving(true),
			WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler {
				return nil
			})),
		)
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag
		require.False(t, assoc.useInterleaving)

		peerInit := restartTestInit(0x33333333, &paramSupportedExtensions{
			ChunkTypes: []chunkType{ctIData},
		})
		ack, cookie := issueRestartCookie(t, assoc, peerInit)

		replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)

		assert.Nil(t, replies)
		assert.Equal(t, wantLocal, assoc.myVerificationTag)
		assert.Equal(t, wantPeer, assoc.peerVerificationTag)
		assert.Zero(t, assoc.restartGeneration)
		assert.False(t, assoc.useInterleaving)
	})

	t.Run("post-restart replay with superseded tag", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		oldLocalTag := assoc.myVerificationTag

		peerInit := restartTestInit(0x33333333)
		ack, cookie := issueRestartCookie(t, assoc, peerInit)

		// Complete the restart.
		replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)
		require.Len(t, replies, 1)
		require.Len(t, replies[0].chunks, 1)
		require.IsType(t, &chunkCookieAck{}, replies[0].chunks[0])
		require.Equal(t, ack.initiateTag, assoc.myVerificationTag)
		require.Equal(t, peerInit.initiateTag, assoc.peerVerificationTag)
		require.Equal(t, uint64(1), assoc.restartGeneration)

		// Replay with superseded tag is silently discarded by equality-first dispatch.
		assert.Nil(t, echoRestartCookiePacket(assoc, oldLocalTag, cookie))
		assert.Equal(t, ack.initiateTag, assoc.myVerificationTag)
		assert.Equal(t, peerInit.initiateTag, assoc.peerVerificationTag)
		assert.Equal(t, uint64(1), assoc.restartGeneration)

		// Replay with the new tag returns COOKIE ACK.
		replayReplies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)
		require.Len(t, replayReplies, 1)
		require.Len(t, replayReplies[0].chunks, 1)
		assert.IsType(t, &chunkCookieAck{}, replayReplies[0].chunks[0])
		assert.Equal(t, uint64(1), assoc.restartGeneration)
	})
}

// TestAcceptedRestartKeepsCreationRTOInitial pins that an accepted restart
// restores the RTO.Initial recorded when the association was created, whether
// it came from the package default or from WithRTOInitial, even after the
// package default changes.
func TestAcceptedRestartKeepsCreationRTOInitial(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []AssociationOption
		want float64
	}{
		{name: "package default", want: 2500},
		{name: "WithRTOInitial", opts: []AssociationOption{WithRTOInitial(2000)}, want: 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() {
				require.NoError(t, SetDefaultRTOInitial(time.Second))
			})
			require.NoError(t, SetDefaultRTOInitial(2500*time.Millisecond))

			assoc := newRestartCookieTestAssociation(t, tc.opts...)
			require.InDelta(t, tc.want, assoc.rtoMgr.getRTO(), 1e-9)

			require.NoError(t, SetDefaultRTOInitial(5*time.Second))
			assoc.rtoMgr.setNewRTT(200)
			require.InDelta(t, float64(1000), assoc.rtoMgr.getRTO(), 1e-9)

			ack, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
			replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)
			require.Len(t, replies, 1)
			require.Len(t, replies[0].chunks, 1)
			require.IsType(t, &chunkCookieAck{}, replies[0].chunks[0])
			require.Equal(t, uint64(1), assoc.restartGeneration)

			assert.InDelta(t, tc.want, assoc.rtoMgr.getRTO(), 1e-9)
		})
	}
}

// TestAcceptedRestartBeginsFreshGenerationState pins that an accepted restart
// starts every field of the generation state afresh, as the constructor does.
// shutdownCompletePending stays clear because handleCookieEcho refuses every
// COOKIE ECHO while it is set.
func TestAcceptedRestartBeginsFreshGenerationState(t *testing.T) {
	fresh := newUnestablishedTestAssociation(t, testAssociationSetup{})
	assoc := newRestartCookieTestAssociation(t)
	peerInit := restartTestInit(0x33333333)
	ack, cookie := issueRestartCookie(t, assoc, peerInit)

	oldPending := assoc.pendingQueue
	oldControl := assoc.controlQueue

	assoc.initialTSN = ack.initialTSN + 100
	assoc.minTSN2MeasureRTT = ack.initialTSN + 50
	require.True(t, assoc.inboundTSNLedger.record(assoc.inboundTSNLedger.cumulative()+2))
	assoc.outboundTSNLedger.assign(&chunkPayloadData{streamIdentifier: 1, beginningFragment: true, endingFragment: true})
	assoc.outgoingResets.admitMarker(1)
	assoc.controlQueue.push(&packet{})
	assoc.reconfigRequests[7] = &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 7}
	assoc.completedPeerRSN, assoc.hasCompletedPeerRSN = 7, true
	assoc.dormantInbound.suppress(3)
	assoc.inbound.containsSACK = true
	assoc.closingReplies = append(assoc.closingReplies, closingReply{})
	assoc.willSendForwardTSN, assoc.willRetransmitFast = true, true
	assoc.willSendShutdown, assoc.willSendShutdownAck, assoc.willSendShutdownComplete = true, true, true
	assoc.immediateForwardTarget = 123
	assoc.publishedForward = forwardPublication{serial: 2, point: 122, queued: true}
	assoc.deferredForward = forwardRequest{target: 124, deadline: time.Now().Add(time.Second)}
	assoc.ackState = ackStateDelay
	assoc.srtt.Store(assoc.rtoMgr.setNewRTT(200))
	assoc.rackDetector.currentReorderingWindow = 50 * time.Millisecond
	assoc.burstMitigation.active = true

	replies := echoRestartCookiePacket(assoc, ack.initiateTag, cookie)
	require.Len(t, replies, 1)
	require.Len(t, replies[0].chunks, 1)
	require.IsType(t, &chunkCookieAck{}, replies[0].chunks[0])
	require.Equal(t, uint64(1), assoc.restartGeneration)

	assert.Equal(t, ack.initiateTag, assoc.myVerificationTag)
	assert.Equal(t, ack.initialTSN, assoc.initialTSN)
	assert.Equal(t, ack.initialTSN, assoc.minTSN2MeasureRTT)

	fresh.inboundTSNLedger.reset(peerInit.initialTSN - 1)
	assert.Equal(t, fresh.inboundTSNLedger, assoc.inboundTSNLedger)
	assert.Equal(t, newOutboundTSNLedger(ack.initialTSN), assoc.outboundTSNLedger)
	assert.Equal(t, newOutgoingResetOwner(ack.initialTSN), assoc.outgoingResets)

	assert.NotSame(t, oldPending, assoc.pendingQueue)
	assert.Zero(t, assoc.pendingQueue.size())
	assert.NotSame(t, oldControl, assoc.controlQueue)
	assert.Equal(t, newControlQueue(), assoc.controlQueue)
	assert.Empty(t, assoc.reconfigRequests)
	assert.Zero(t, assoc.completedPeerRSN)
	assert.False(t, assoc.hasCompletedPeerRSN)

	assert.Equal(t, fresh.dormantInbound, assoc.dormantInbound)
	assert.Equal(t, fresh.inbound, assoc.inbound)
	assert.Equal(t, fresh.rtoMgr, assoc.rtoMgr)
	assert.Equal(t, fresh.rackDetector, assoc.rackDetector)
	assert.Equal(t, fresh.burstMitigation, assoc.burstMitigation)
	assert.Nil(t, assoc.closingReplies)

	assert.Zero(t, assoc.immediateForwardTarget)
	assert.Zero(t, assoc.publishedForward)
	assert.Zero(t, assoc.deferredForward)
	assert.False(t, assoc.willSendForwardTSN)
	assert.False(t, assoc.willRetransmitFast)
	assert.False(t, assoc.willSendShutdown)
	assert.False(t, assoc.willSendShutdownAck)
	assert.False(t, assoc.willSendShutdownComplete)
	assert.False(t, assoc.shutdownCompletePending)
	assert.Equal(t, ackStateIdle, assoc.ackState)
	assert.Zero(t, assoc.SRTT())
}
