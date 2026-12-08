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

func newStreamCountAssociation(t *testing.T, outbound, inbound uint16) *Association {
	t.Helper()

	assoc := newUnestablishedTestAssociation(t, testAssociationSetup{})
	assoc.lock.Lock()
	t.Cleanup(assoc.lock.Unlock)
	assoc.handshakeCompletedCh = make(chan error, 1)
	// The constructor offers 65535 streams each way. SNAP's local token and a
	// restart are the real sources of other offers; the wire-handshake rows pin
	// the offer and the ports here instead.
	assoc.sourcePort, assoc.destinationPort = defaultSCTPSrcDstPort, defaultSCTPSrcDstPort
	assoc.myMaxNumOutboundStreams = outbound
	assoc.myMaxNumInboundStreams = inbound

	return assoc
}

func streamCountInit(outbound, inbound uint16, tag uint32) *chunkInit {
	return &chunkInit{
		numOutboundStreams: outbound, numInboundStreams: inbound,
		initialTSN: 100, initiateTag: tag, advertisedReceiverWindowCredit: 4096,
	}
}

func exchangeStreamCountInit(t *testing.T, assoc *Association, init *chunkInit) (*chunkInitAck, *paramStateCookie) {
	t.Helper()

	replies, err := assoc.handleInit(&packet{sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort}, init)
	require.NoError(t, err)
	require.Len(t, replies, 1)

	wire, err := replies[0].marshal(true)
	require.NoError(t, err)
	var received packet
	require.NoError(t, received.unmarshal(true, wire))
	require.Len(t, received.chunks, 1)
	ack, ok := received.chunks[0].(*chunkInitAck)
	require.True(t, ok)
	require.NotEmpty(t, ack.params)
	cookie, ok := ack.params[0].(*paramStateCookie)
	require.True(t, ok)

	return ack, cookie
}

func TestDirectionalStreamLimitsNegotiation(t *testing.T) {
	t.Run("active and passive establishment", func(t *testing.T) {
		active := newStreamCountAssociation(t, 9, 3)
		responder := newStreamCountAssociation(t, 7, 5)
		active.setState(cookieWait)
		ack, _ := exchangeStreamCountInit(t, responder, streamCountInit(9, 3, active.myVerificationTag))
		assert.Equal(t, uint16(3), ack.numOutboundStreams)
		assert.Equal(t, uint16(5), ack.numInboundStreams)

		require.NoError(t, active.handleInitAck(&packet{
			sourcePort: active.destinationPort, destinationPort: active.sourcePort,
		}, ack))
		require.Equal(t, cookieEchoed, active.getState())
		outbound := active.controlQueue.popAll()
		require.Len(t, outbound, 1)
		echo, ok := outbound[0].chunks[0].(*chunkCookieEcho)
		require.True(t, ok)
		requireCookieAck(t, responder.handleCookieEcho(outbound[0], echo))
		active.handleCookieAck()

		requireHandshakeCompleted(t, active)
		requireHandshakeCompleted(t, responder)
		assertStreamCounts(t, active, 5, 3)
		assertStreamCounts(t, responder, 3, 5)
	})

	t.Run("crossed handshake", testStreamCountsCrossedHandshake)
	t.Run("discarded INIT ACK", testStreamCountsDiscardedInitAck)
	t.Run("SNAP", testStreamCountsSNAP)
	t.Run("confirmed restart", testStreamCountsRestart)
}

func assertStreamCounts(t *testing.T, assoc *Association, outbound, inbound uint16) {
	t.Helper()

	assert.Equal(t, outbound, assoc.myMaxNumOutboundStreams, "outbound count")
	assert.Equal(t, inbound, assoc.myMaxNumInboundStreams, "inbound count")
}

func requireHandshakeCompleted(t *testing.T, assoc *Association) {
	t.Helper()

	require.Len(t, assoc.handshakeCompletedCh, 1)
	require.NoError(t, <-assoc.handshakeCompletedCh)
	require.Equal(t, established, assoc.getState())
}

func requireCookieAck(t *testing.T, replies []*packet) {
	t.Helper()

	require.Len(t, replies, 1)
	require.Len(t, replies[0].chunks, 1)
	require.IsType(t, &chunkCookieAck{}, replies[0].chunks[0])
}

func echoStreamCountCookie(assoc *Association, ack *chunkInitAck, cookie *paramStateCookie) []*packet {
	return assoc.handleCookieEcho(&packet{
		sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort, verificationTag: ack.initiateTag,
	}, &chunkCookieEcho{cookie: cookie.cookie})
}

func testStreamCountsCrossedHandshake(t *testing.T) {
	for _, completion := range []string{"active first", "responder first"} {
		t.Run(completion, func(t *testing.T) {
			assoc := newStreamCountAssociation(t, 9, 8)
			assoc.setState(cookieWait)
			peerInit := streamCountInit(7, 6, 123)
			ack, cookie := exchangeStreamCountInit(t, assoc, peerInit)
			assert.Equal(t, uint16(6), ack.numOutboundStreams)
			assert.Equal(t, uint16(8), ack.numInboundStreams)

			activeAck := &chunkInitAck{chunkInitCommon: streamCountInit(4, 5, 123).chunkInitCommon}
			activeAck.params = []param{&paramStateCookie{cookie: []byte("peer's cookie")}}
			require.NoError(t, assoc.handleInitAck(&packet{
				sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
			}, activeAck))
			require.Equal(t, cookieEchoed, assoc.getState())
			assertStreamCounts(t, assoc, 9, 8)

			duplicate, sameCookie := exchangeStreamCountInit(t, assoc, peerInit)
			assert.Equal(t, uint16(6), duplicate.numOutboundStreams)
			assert.Equal(t, uint16(8), duplicate.numInboundStreams)
			require.Equal(t, cookie.cookie, sameCookie.cookie)

			if completion == "active first" {
				assoc.handleCookieAck()
				requireHandshakeCompleted(t, assoc)
				assertStreamCounts(t, assoc, 5, 4)
				requireCookieAck(t, echoStreamCountCookie(assoc, ack, cookie))
				assertStreamCounts(t, assoc, 5, 4)

				return
			}

			replacement, newestCookie := exchangeStreamCountInit(t, assoc, streamCountInit(3, 7, 123))
			assert.Equal(t, uint16(7), replacement.numOutboundStreams)
			assert.Equal(t, uint16(8), replacement.numInboundStreams)
			require.NotEqual(t, cookie.cookie, newestCookie.cookie)
			assert.Empty(t, echoStreamCountCookie(assoc, ack, cookie))
			assert.Equal(t, cookieEchoed, assoc.getState())
			assertStreamCounts(t, assoc, 9, 8)
			requireCookieAck(t, echoStreamCountCookie(assoc, replacement, newestCookie))
			requireHandshakeCompleted(t, assoc)
			assertStreamCounts(t, assoc, 7, 3)
			assoc.handleCookieAck()
			assertStreamCounts(t, assoc, 7, 3)
		})
	}
}

func testStreamCountsDiscardedInitAck(t *testing.T) {
	assoc := newStreamCountAssociation(t, 9, 8)
	assoc.setState(cookieWait)
	_, responderCookie := exchangeStreamCountInit(t, assoc, streamCountInit(7, 6, 123))
	assertProposalsPreserved := func() {
		t.Helper()

		assert.Zero(t, assoc.activeStreamCounts)
		assert.Equal(t, streamCounts{outbound: 6, inbound: 7}, assoc.responderStreams.counts)
		require.NotNil(t, assoc.responderStreams.cookie)
		assert.Equal(t, responderCookie.cookie, assoc.responderStreams.cookie.cookie)
	}
	ignored := &chunkInitAck{chunkInitCommon: streamCountInit(1, 1, 123).chunkInitCommon}
	validPorts := &packet{sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort}

	require.ErrorIs(t, assoc.handleInitAck(validPorts, ignored), ErrInitAckNoCookie)
	assert.Equal(t, cookieWait, assoc.getState())
	assertStreamCounts(t, assoc, 9, 8)
	assertProposalsPreserved()

	ignored.params = []param{&paramStateCookie{cookie: []byte("ignored cookie")}}
	require.NoError(t, assoc.handleInitAck(&packet{
		sourcePort: assoc.destinationPort + 1, destinationPort: assoc.sourcePort,
	}, ignored))
	assert.Equal(t, cookieWait, assoc.getState())
	assertStreamCounts(t, assoc, 9, 8)
	assertProposalsPreserved()

	valid := &chunkInitAck{chunkInitCommon: streamCountInit(4, 5, 123).chunkInitCommon}
	valid.params = []param{&paramStateCookie{cookie: []byte("accepted cookie")}}
	require.NoError(t, assoc.handleInitAck(validPorts, valid))
	assert.Equal(t, cookieEchoed, assoc.getState())
	assertStreamCounts(t, assoc, 9, 8)
	assoc.handleCookieAck()
	requireHandshakeCompleted(t, assoc)
	assertStreamCounts(t, assoc, 5, 4)
}

func testStreamCountsSNAP(t *testing.T) {
	local, err := streamCountInit(9, 3, 123).marshal()
	require.NoError(t, err)
	remote, err := streamCountInit(7, 5, 345).marshal()
	require.NoError(t, err)

	t.Run("reciprocal stream counts", func(t *testing.T) {
		connA, connB := net.Pipe()
		first, err := ClientWithOptions(WithNetConn(connA), WithSNAP(local, remote))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, first.Close()) })
		second, err := ClientWithOptions(WithNetConn(connB), WithSNAP(remote, local))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, second.Close()) })
		assertStreamCounts(t, first, 5, 3)
		assertStreamCounts(t, second, 3, 5)
	})

	for _, invalid := range []struct {
		name     string
		local    bool
		outbound uint16
		inbound  uint16
		wantErr  error
	}{
		{"local outbound", true, 0, 3, ErrInitOutboundStreamRequestZero},
		{"local inbound", true, 9, 0, ErrInitInboundStreamRequestZero},
		{"remote outbound", false, 0, 5, ErrInitOutboundStreamRequestZero},
		{"remote inbound", false, 7, 0, ErrInitInboundStreamRequestZero},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			zero, err := streamCountInit(invalid.outbound, invalid.inbound, 567).marshal()
			require.NoError(t, err)
			first, second := local, remote
			if invalid.local {
				first = zero
			} else {
				second = zero
			}

			conn, peer := net.Pipe()
			t.Cleanup(func() { require.NoError(t, peer.Close()) })
			assoc, err := ClientWithOptions(WithNetConn(conn), WithSNAP(first, second))
			if assoc != nil {
				t.Cleanup(func() { require.NoError(t, assoc.Close()) })
			} else {
				t.Cleanup(func() { require.NoError(t, conn.Close()) })
			}
			require.ErrorIs(t, err, invalid.wantErr)
			assert.Nil(t, assoc)
		})
	}
}

func testStreamCountsRestart(t *testing.T) {
	assoc := newStreamCountAssociation(t, 7, 5)
	peer := defaultTestPeer()
	peer.initiateTag = 123
	establishTestAssociationLocked(t, assoc, peer)

	ack, cookie := exchangeStreamCountInit(t, assoc, streamCountInit(3, 9, 345))
	assert.Equal(t, uint16(7), ack.numOutboundStreams)
	assert.Equal(t, uint16(5), ack.numInboundStreams)
	assertStreamCounts(t, assoc, 7, 5)
	requireCookieAck(t, echoStreamCountCookie(assoc, ack, cookie))
	assertStreamCounts(t, assoc, 7, 3)
}
