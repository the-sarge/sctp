// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestInboundPacketVerificationTag checks RFC 9260 Section 8.5 on an
// association that has not restarted, and its INIT row once more after a
// restart: a packet whose verification tag or port pair is not the
// association's own is silently discarded, except for the Section 8.5.1 cases.
func TestInboundPacketVerificationTag(t *testing.T) {
	const wrongPort = 1234

	data := func() chunk { return inboundAdmissionData(1, 0, false) }
	abort := func(reflected bool) chunk {
		abort := &chunkAbort{}
		if reflected {
			abort.flags = 1 // T bit
		}

		return abort
	}

	for _, row := range []struct {
		name  string
		build func(assoc *Association) *packet
		want  func(t *testing.T, got observedInbound)
	}{
		{
			name:  "DATA with the association's own tag and ports is accepted",
			build: func(assoc *Association) *packet { return peerPacket(assoc, []chunk{data()}) },
			want: func(t *testing.T, got observedInbound) {
				t.Helper()
				require.NoError(t, got.err)
				assert.Equal(t, uint32(1), got.advance)
				assert.Equal(t, 1, got.replies, "the SACK")
			},
		},
		{
			name: "DATA with a wrong tag is discarded",
			build: func(assoc *Association) *packet {
				pkt := peerPacket(assoc, []chunk{data()})
				pkt.verificationTag = ^assoc.myVerificationTag

				return pkt
			},
			want: requireDiscarded,
		},
		{
			name: "DATA on the wrong port pair is discarded",
			build: func(assoc *Association) *packet {
				pkt := peerPacket(assoc, []chunk{data()})
				pkt.sourcePort = wrongPort

				return pkt
			},
			want: requireDiscarded,
		},
		{
			name: "ABORT with a wrong tag is discarded",
			build: func(assoc *Association) *packet {
				pkt := peerPacket(assoc, []chunk{abort(false)})
				pkt.verificationTag = ^assoc.myVerificationTag

				return pkt
			},
			want: requireDiscarded,
		},
		{
			name: "reflected ABORT with the peer's tag is accepted",
			build: func(assoc *Association) *packet {
				pkt := peerPacket(assoc, []chunk{abort(true)})
				pkt.verificationTag = assoc.peerVerificationTag

				return pkt
			},
			want: func(t *testing.T, got observedInbound) {
				t.Helper()
				require.ErrorIs(t, got.err, ErrChunk)
			},
		},
		{
			name: "reflected ABORT with the association's own tag is discarded",
			build: func(assoc *Association) *packet {
				return peerPacket(assoc, []chunk{abort(true)})
			},
			want: requireDiscarded,
		},
		{
			name: "INIT on the wrong port pair is discarded",
			build: func(assoc *Association) *packet {
				pkt := peerPacket(assoc, []chunk{restartTestInit(0x33333333)})
				pkt.verificationTag = 0 // A packet carrying INIT has tag 0.
				pkt.sourcePort = wrongPort

				return pkt
			},
			want: requireDiscarded,
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			assoc := newVerificationTagAssociation(t)
			row.want(t, receiveObserved(t, assoc, row.build(assoc)))
		})
	}

	// After an accepted restart the check already ran; the INIT row must hold
	// in both generations.
	t.Run("INIT on the wrong port pair is discarded after a restart", func(t *testing.T) {
		assoc := newVerificationTagAssociation(t)
		assoc.lock.Lock()
		ack, cookie := issueRestartCookie(t, assoc, restartTestInit(0x33333333))
		echoRestartCookiePacket(assoc, ack.initiateTag, cookie)
		require.Equal(t, uint64(1), assoc.restartGeneration)
		assoc.lock.Unlock()
		_, _ = assoc.gatherOutbound()

		pkt := peerPacket(assoc, []chunk{restartTestInit(0x44444444)})
		pkt.verificationTag = 0
		pkt.sourcePort = wrongPort
		requireDiscarded(t, receiveObserved(t, assoc, pkt))
	})
}

// observedInbound is what one received packet left behind.
type observedInbound struct {
	err     error
	state   uint32
	advance uint32 // how far the cumulative TSN moved
	replies int
}

// receiveObserved feeds pkt to assoc and runs the writer once.
func receiveObserved(t *testing.T, assoc *Association, pkt *packet) observedInbound {
	t.Helper()

	assoc.lock.RLock()
	before := assoc.inboundTSNLedger.cumulative()
	assoc.lock.RUnlock()
	raw, err := assoc.marshalPacket(pkt)
	require.NoError(t, err)
	got := observedInbound{err: assoc.handleInbound(raw)}
	replies, _ := assoc.gatherOutbound()
	got.replies = len(replies)
	got.state = assoc.getState()
	assoc.lock.RLock()
	got.advance = assoc.inboundTSNLedger.cumulative() - before
	assoc.lock.RUnlock()

	return got
}

// requireDiscarded requires that a received packet left no trace: no error, the
// association still ESTABLISHED, no DATA accepted and nothing to send.
func requireDiscarded(t *testing.T, got observedInbound) {
	t.Helper()

	requireDiscardedIn(t, got, established)
}

// requireDiscardedIn is requireDiscarded for an association expected to stay
// in state.
func requireDiscardedIn(t *testing.T, got observedInbound, state uint32) {
	t.Helper()

	require.NoError(t, got.err)
	assert.Equal(t, state, got.state)
	assert.Zero(t, got.advance)
	assert.Zero(t, got.replies)
}

// newVerificationTagAssociation establishes an association whose own tag is
// pinned apart from the default peer's, so a reflected tag never equals it.
func newVerificationTagAssociation(t *testing.T) *Association {
	t.Helper()

	peer := defaultTestPeer()
	peer.numInboundStreams = 1
	peer.numOutboundStreams = inboundAdmissionReceiveCount
	assoc := newEstablishedTestAssociation(t, testAssociationSetup{localTag: 0x11111111, hasLocalTag: true}, peer)
	require.NotEqual(t, assoc.myVerificationTag, assoc.peerVerificationTag)
	assoc.ackMode = ackModeNoDelay

	return assoc
}

// TestReflectedChunkBeforePeerTagKnown checks RFC 9260 Section 8.5.1 rule B
// before the peer's verification tag is known: there is no tag for a reflected
// ABORT or SHUTDOWN COMPLETE to match, so it is discarded whatever its tag.
// Whether the tag is known, not its value, decides.
func TestReflectedChunkBeforePeerTagKnown(t *testing.T) {
	const peerTag = 0x22222222

	reflectedAbort := func(assoc *Association, tag uint32) *packet {
		pkt := peerPacket(assoc, []chunk{&chunkAbort{chunkHeader: chunkHeader{flags: 1}}}) // T bit
		pkt.verificationTag = tag

		return pkt
	}

	t.Run("COOKIE-WAIT discards a reflected ABORT with tag 0 and still completes", func(t *testing.T) {
		assoc := newCookieWaitAssociation(t)
		requireDiscardedIn(t, receiveObserved(t, assoc, reflectedAbort(assoc, 0)), cookieWait)

		ack := &chunkInitAck{chunkInitCommon: chunkInitCommon{
			initiateTag: peerTag, initialTSN: 1, advertisedReceiverWindowCredit: 65536,
			numOutboundStreams: 1, numInboundStreams: 1,
			params: []param{&paramStateCookie{cookie: []byte("peer's cookie")}},
		}}
		got := receiveObserved(t, assoc, peerPacket(assoc, []chunk{ack}))
		require.NoError(t, got.err)
		require.Equal(t, cookieEchoed, got.state)
		assert.Equal(t, 1, got.replies, "the COOKIE ECHO")

		got = receiveObserved(t, assoc, peerPacket(assoc, []chunk{&chunkCookieAck{}}))
		require.NoError(t, got.err)
		requireHandshakeCompleted(t, assoc)
	})

	t.Run("COOKIE-WAIT discards a reflected ABORT with a nonzero tag", func(t *testing.T) {
		assoc := newCookieWaitAssociation(t)
		requireDiscardedIn(t, receiveObserved(t, assoc, reflectedAbort(assoc, 0xdeadbeef)), cookieWait)
	})

	t.Run("COOKIE-WAIT accepts an ABORT without the T bit carrying its own tag", func(t *testing.T) {
		assoc := newCookieWaitAssociation(t)
		got := receiveObserved(t, assoc, peerPacket(assoc, []chunk{&chunkAbort{}}))
		require.ErrorIs(t, got.err, ErrChunk)
	})

	t.Run("a server that answered INIT discards a reflected ABORT with tag 0", func(t *testing.T) {
		assoc := newUnestablishedTestAssociation(t, testAssociationSetup{localTag: 0x11111111, hasLocalTag: true})
		init := &packet{
			sourcePort: defaultSCTPSrcDstPort, destinationPort: defaultSCTPSrcDstPort,
			chunks: []chunk{defaultTestPeer().init()},
		}
		raw, err := init.marshal(true)
		require.NoError(t, err)
		require.NoError(t, assoc.handleInbound(raw))
		wire := requireGatheredChunkTypes(t, assoc, []chunkType{ctInitAck})
		var reply packet
		require.NoError(t, reply.unmarshal(true, wire[0]))
		ack, ok := reply.chunks[0].(*chunkInitAck)
		require.True(t, ok)
		cookie, ok := ack.params[0].(*paramStateCookie)
		require.True(t, ok)

		requireDiscardedIn(t, receiveObserved(t, assoc, reflectedAbort(assoc, 0)), closed)

		got := receiveObserved(t, assoc, peerPacket(assoc, []chunk{&chunkCookieEcho{cookie: cookie.cookie}}))
		require.NoError(t, got.err)
		assert.Equal(t, established, got.state)
		assert.Equal(t, 1, got.replies, "the COOKIE ACK")
	})

	t.Run("a SNAP association whose peer tag is 0 accepts a reflected ABORT with tag 0", func(t *testing.T) {
		peer := defaultTestPeer()
		peer.initiateTag = 0
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{localTag: 0x11111111, hasLocalTag: true}, peer)
		got := receiveObserved(t, assoc, reflectedAbort(assoc, 0))
		require.ErrorIs(t, got.err, ErrChunk)
	})

	t.Run("a reflected SHUTDOWN COMPLETE follows the reflected ABORT rule", func(t *testing.T) {
		reflected := &chunkShutdownComplete{chunkHeader: chunkHeader{flags: 1}} // T bit

		waiting := newCookieWaitAssociation(t)
		waiting.lock.Lock()
		pkt := peerPacket(waiting, []chunk{reflected})
		pkt.verificationTag = 0
		assert.False(t, waiting.validPacketForAssociation(pkt, reflected), "peer tag not yet known")
		waiting.lock.Unlock()

		known := newVerificationTagAssociation(t)
		known.lock.Lock()
		pkt = peerPacket(known, []chunk{reflected})
		pkt.verificationTag = known.peerVerificationTag
		assert.True(t, known.validPacketForAssociation(pkt, reflected), "peer tag known")
		known.lock.Unlock()
	})
}

// newCookieWaitAssociation is an active association that has sent its INIT and
// waits in COOKIE-WAIT, so it has not learned the peer's verification tag.
func newCookieWaitAssociation(t *testing.T) *Association {
	t.Helper()

	assoc := newUnestablishedTestAssociation(t, testAssociationSetup{localTag: 0x11111111, hasLocalTag: true})
	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	assoc.handshakeCompletedCh = make(chan error, 1)
	assoc.sourcePort, assoc.destinationPort = defaultSCTPSrcDstPort, defaultSCTPSrcDstPort
	assoc.setState(cookieWait)

	return assoc
}
