// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"math"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newOutboundLimitAssociation(t *testing.T, send, receive uint16, blockWrite bool) *Association {
	t.Helper()

	conn, peer := net.Pipe()
	t.Cleanup(func() { require.NoError(t, peer.Close()) })
	assoc := createTestAssociation(t, Config{NetConn: conn, BlockWrite: blockWrite})
	t.Cleanup(func() { require.NoError(t, assoc.close()) })

	assoc.lock.Lock()
	assoc.sourcePort, assoc.destinationPort = defaultSCTPSrcDstPort, defaultSCTPSrcDstPort
	assoc.myMaxNumOutboundStreams = send
	assoc.myMaxNumInboundStreams = receive
	assoc.setState(established)
	assoc.lock.Unlock()

	return assoc
}

func TestDirectionalStreamLimitsOutbound(t *testing.T) {
	t.Run("local handles", testOutboundLimitOpen)
	t.Run("readable streams", testOutboundLimitReadOnly)
	t.Run("retained stream after restart", testOutboundLimitRestart)
}

func testOutboundLimitOpen(t *testing.T) {
	for _, tc := range []struct {
		name          string
		send, receive uint16
	}{
		{"send only", math.MaxUint16, 3},
		{"receive only", 3, math.MaxUint16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newOutboundLimitAssociation(t, tc.send, tc.receive, false)
			s, err := a.OpenStream(math.MaxUint16-1, PayloadTypeWebRTCString)
			require.NoError(t, err)
			require.Equal(t, uint16(math.MaxUint16-1), s.StreamIdentifier())

			existing, err := a.OpenStream(s.StreamIdentifier(), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assert.Same(t, s, existing)
			assert.Equal(t, PayloadTypeWebRTCBinary, existing.defaultPayloadType)

			a.lock.Lock()
			a.useForwardTSN = true
			a.handleForwardTSN(&chunkForwardTSN{
				newCumulativeTSN: a.peerLastTSN() + 1,
				streams: []chunkForwardTSNStream{
					{identifier: math.MaxUint16, sequence: 4},
				},
			})
			a.lock.Unlock()

			invalid, err := a.OpenStream(math.MaxUint16, PayloadTypeWebRTCBinary)
			assert.ErrorIs(t, err, ErrStreamIdentifierOutOfRange)
			assert.Nil(t, invalid)
			assert.Len(t, a.streams, 1)

			a.setState(cookieWait)
			preopened, err := a.OpenStream(math.MaxUint16, PayloadTypeWebRTCString)
			require.NoError(t, err)
			assert.Equal(t, uint16(5), preopened.reassemblyQueue.nextSSN)

			a.setState(established)
			retained, err := a.OpenStream(math.MaxUint16, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assert.Same(t, preopened, retained)
			assert.Equal(t, PayloadTypeWebRTCBinary, retained.defaultPayloadType)

			a.setState(shutdownPending)
			refused, err := a.OpenStream(math.MaxUint16, PayloadTypeWebRTCBinary)
			assert.ErrorIs(t, err, ErrAssociationClosed)
			assert.Nil(t, refused)
		})
	}
}

func testOutboundLimitReadOnly(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interleaved bool
	}{
		{"DATA", false},
		{"I-DATA", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const receiveSID = 3
			a := newOutboundLimitAssociation(t, 3, 5, true)
			a.lock.Lock()
			a.useInterleaving = tc.interleaved
			modeErr := a.pendingQueue.setInterleaving(tc.interleaved)
			a.handleData(&chunkPayloadData{
				tsn: a.peerLastTSN() + 1, streamIdentifier: receiveSID,
				beginningFragment: true, endingFragment: true,
				userData: []byte("still readable"), payloadType: PayloadTypeWebRTCString, iData: tc.interleaved,
			})
			a.lock.Unlock()
			require.NoError(t, modeErr)
			require.Len(t, a.acceptCh, 1)
			stream, err := a.AcceptStream()
			require.NoError(t, err)
			require.Equal(t, uint16(receiveSID), stream.StreamIdentifier())
			require.NoError(t, stream.SetWriteDeadline(time.Now().Add(time.Second)))
			require.NoError(t, stream.SetReadDeadline(time.Now().Add(time.Second)))

			n, err := stream.Write(nil)
			require.ErrorIs(t, err, ErrStreamIdentifierOutOfRange)
			require.Zero(t, n)
			n, err = stream.WriteSCTP([]byte("outbound"), PayloadTypeWebRTCString)
			require.ErrorIs(t, err, ErrStreamIdentifierOutOfRange)
			require.Zero(t, n)
			assert.Zero(t, stream.sequenceNumber)
			assert.Zero(t, stream.nextOrderedMID)
			assert.Zero(t, stream.nextUnorderedMID)
			assert.Zero(t, stream.BufferedAmount())
			assert.False(t, a.writePending)
			assert.Zero(t, a.pendingQueue.size())

			require.NoError(t, stream.Close())
			assert.Equal(t, StreamStateClosing, stream.State())
			assert.Zero(t, a.pendingQueue.size(), "closing the receive-only stream must not queue an outgoing reset")
			n, err = stream.Write(nil)
			assert.ErrorIs(t, err, ErrStreamClosed)
			assert.Zero(t, n)
			buf := make([]byte, 32)
			n, ppi, err := stream.ReadSCTP(buf)
			require.NoError(t, err)
			assert.Equal(t, "still readable", string(buf[:n]))
			assert.Equal(t, PayloadTypeWebRTCString, ppi)

			outbound, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			n, err = outbound.Write(nil)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Zero(t, a.pendingQueue.size())
			if tc.interleaved {
				assert.Equal(t, uint32(1), outbound.nextOrderedMID)
			} else {
				assert.Equal(t, uint16(1), outbound.sequenceNumber)
			}
			require.NoError(t, outbound.Close())
			require.Equal(t, 1, a.pendingQueue.size())
			marker := a.pendingQueue.peek()
			require.NotNil(t, marker)
			assert.Equal(t, uint16(2), marker.streamIdentifier)
			assert.Empty(t, marker.userData)
		})
	}
}

func testOutboundLimitRestart(t *testing.T) {
	a := newOutboundLimitAssociation(t, 5, 5, true)
	const sid = 3
	retained, err := a.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	legal, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, retained.SetWriteDeadline(time.Now().Add(5*time.Second)))

	a.lock.Lock()
	a.peerVerificationTag = 123
	a.writePending = true
	a.lock.Unlock()

	type writeResult struct {
		n   int
		err error
	}
	result := make(chan writeResult, 1)
	go func() {
		n, err := retained.Write([]byte("old"))
		result <- writeResult{n: n, err: err}
	}()
	require.Eventually(t, func() bool {
		return retained.BufferedAmount() == 3
	}, time.Second, time.Millisecond)

	func() {
		a.lock.Lock()
		defer a.lock.Unlock()
		ack, cookie := exchangeStreamCountInit(t, a, streamCountInit(5, 3, 345))
		requireCookieAck(t, echoStreamCountCookie(a, ack, cookie))
		assertStreamCounts(t, a, 3, 5)
	}()

	select {
	case write := <-result:
		assert.Zero(t, write.n)
		assert.ErrorIs(t, write.err, ErrAssociationRestarted)
	case <-time.After(time.Second):
		require.FailNow(t, "old write did not unblock on restart")
	}

	reopened, err := a.OpenStream(sid, PayloadTypeWebRTCString)
	require.NoError(t, err)
	assert.Same(t, retained, reopened)
	n, err := reopened.Write([]byte("new"))
	assert.Zero(t, n)
	assert.ErrorIs(t, err, ErrStreamIdentifierOutOfRange)
	assert.Zero(t, reopened.BufferedAmount())
	assert.Zero(t, reopened.sequenceNumber)
	assert.False(t, a.writePending)
	assert.Zero(t, a.pendingQueue.size())

	reopenedLegal, err := a.OpenStream(2, PayloadTypeWebRTCString)
	require.NoError(t, err)
	assert.Same(t, legal, reopenedLegal)
	n, err = reopenedLegal.Write([]byte("allowed"))
	require.NoError(t, err)
	assert.Equal(t, 7, n)
	require.Equal(t, 1, a.pendingQueue.size())
	assert.Equal(t, uint16(2), a.pendingQueue.peek().streamIdentifier)
}
