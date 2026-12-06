// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRestartCookieTestAssociation(t *testing.T, opts ...AssociationOption) *Association {
	t.Helper()

	serverOpts := make([]ServerOption, 0, len(opts)+1)
	serverOpts = append(serverOpts, Config{
		NetConn:       struct{ net.Conn }{},
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	for _, opt := range opts {
		serverOpts = append(serverOpts, opt)
	}

	assoc, err := createServerAssociation(serverOpts...)
	require.NoError(t, err)
	t.Cleanup(assoc.closeAllTimers)
	close(assoc.closeWriteLoopCh)

	assoc.lock.Lock()
	t.Cleanup(assoc.lock.Unlock)
	assoc.sourcePort = defaultSCTPSrcDstPort
	assoc.destinationPort = defaultSCTPSrcDstPort
	assoc.myVerificationTag = 0x11111111
	assoc.peerVerificationTag = 0x22222222
	assoc.myMaxNumOutboundStreams = 10
	assoc.myMaxNumInboundStreams = 10
	assoc.payloadQueue.init(0)
	assoc.setRWND(4096)
	assoc.setState(established)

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

// forgeBaselineRestartCookie seals raw peer-INIT bytes using Association's raw key
// to exercise baseline paths that handleRestartInit cannot emit.
func forgeBaselineRestartCookie(t *testing.T, assoc *Association, header restartCookie, peerInitRaw []byte) []byte {
	t.Helper()

	if assoc.restartCookieKey == nil {
		assoc.restartCookieKey = make([]byte, sha256.Size)
		_, err := rand.Read(assoc.restartCookieKey)
		require.NoError(t, err)
	}

	raw, err := binary.Append(nil, binary.BigEndian, header)
	require.NoError(t, err)
	raw = append(raw, peerInitRaw...)

	mac := hmac.New(sha256.New, assoc.restartCookieKey)
	_, _ = mac.Write(raw)

	return mac.Sum(raw)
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

	t.Run("authentic MAC with undecodable peer INIT", func(t *testing.T) {
		assoc := newRestartCookieTestAssociation(t)
		wantLocal, wantPeer := assoc.myVerificationTag, assoc.peerVerificationTag

		// Valid 16-byte INIT header followed by a 1-byte non-zero trailing fragment
		// fails chunkInitCommon.unmarshal with ErrInitParamHeaderTooShort.
		badPeerInit, err := restartTestInit(0x33333333).chunkInitCommon.marshal()
		require.NoError(t, err)
		badPeerInit = append(badPeerInit, 0x01)

		const proposedTag = uint32(0x44444444)
		cookie := forgeBaselineRestartCookie(t, assoc, restartCookie{
			IssuedAt:    time.Now().UnixNano(),
			LocalTieTag: assoc.myVerificationTag,
			PeerTieTag:  assoc.peerVerificationTag,
			LocalTag:    proposedTag,
			LocalTSN:    assoc.myNextTSN,
		}, badPeerInit)

		replies := echoRestartCookiePacket(assoc, proposedTag, cookie)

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
		peerInitRaw, err := peerInit.chunkInitCommon.marshal()
		require.NoError(t, err)

		const proposedTag = uint32(0x55555555)
		cookie := forgeBaselineRestartCookie(t, assoc, restartCookie{
			IssuedAt:    time.Now().Add(10 * time.Second).UnixNano(),
			LocalTieTag: assoc.myVerificationTag,
			PeerTieTag:  assoc.peerVerificationTag,
			LocalTag:    proposedTag,
			LocalTSN:    assoc.myNextTSN,
		}, peerInitRaw)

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
