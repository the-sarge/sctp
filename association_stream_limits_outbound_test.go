// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"context"
	"math"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newOutboundLimitAssociation(t *testing.T, send, receive uint16, blocking bool) *Association {
	t.Helper()

	conn, peer := net.Pipe()
	t.Cleanup(func() { require.NoError(t, peer.Close()) })
	assoc := createTestAssociation(t, Config{NetConn: conn, BlockWrite: blocking})
	t.Cleanup(func() { require.NoError(t, assoc.close()) })

	assoc.lock.Lock()
	assoc.sourcePort, assoc.destinationPort = defaultSCTPSrcDstPort, defaultSCTPSrcDstPort
	assoc.myMaxNumOutboundStreams = send
	assoc.myMaxNumInboundStreams = receive
	assoc.setState(established)
	assoc.lock.Unlock()

	return assoc
}

func TestEmptyWriteAllowsAnotherStreamToWrite(t *testing.T) {
	assoc := newOutboundLimitAssociation(t, 2, 2, true)
	empty, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	sender, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	n, err := empty.Write(nil)
	require.NoError(t, err)
	require.Zero(t, n)

	require.NoError(t, sender.SetWriteDeadline(time.Now().Add(100*time.Millisecond)))
	n, err = sender.Write([]byte("data"))
	require.NoError(t, err)
	require.Equal(t, 4, n)
}

func TestEmptyWritePreservesPendingData(t *testing.T) {
	assoc := newOutboundLimitAssociation(t, 2, 2, true)
	sender, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	other, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	n, err := sender.Write([]byte("pending"))
	require.NoError(t, err)
	require.Equal(t, 7, n)
	pending := assoc.pendingQueue.peek()
	require.NotNil(t, pending)

	require.NoError(t, other.SetWriteDeadline(time.Now().Add(-time.Second)))
	n, err = other.WriteSCTP([]byte{}, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.Zero(t, n)
	n, err = other.Write([]byte("blocked"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, n)
	n, err = other.Write([]byte("still blocked"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, n)
	assert.Equal(t, 1, assoc.pendingQueue.size())
	assert.Same(t, pending, assoc.pendingQueue.peek())
	assert.Equal(t, uint64(7), sender.BufferedAmount())
	assert.Zero(t, other.BufferedAmount())
}

func TestEmptyWritePreservesMessageNumber(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interleaved bool
		unordered   bool
	}{
		{name: "classic ordered"},
		{name: "interleaved ordered", interleaved: true},
		{name: "interleaved unordered", interleaved: true, unordered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newOutboundLimitAssociation(t, 1, 1, false)
			assoc.useInterleaving = tc.interleaved
			require.NoError(t, assoc.pendingQueue.setInterleaving(tc.interleaved))
			stream, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			stream.SetReliabilityParams(tc.unordered, ReliabilityTypeReliable, 0)

			n, err := stream.Write(nil)
			require.NoError(t, err)
			require.Zero(t, n)
			n, err = stream.WriteSCTP([]byte{}, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.Zero(t, n)
			require.Zero(t, stream.BufferedAmount())
			require.Zero(t, assoc.pendingQueue.size())

			n, err = stream.Write([]byte("data"))
			require.NoError(t, err)
			require.Equal(t, 4, n)
			chunk := assoc.pendingQueue.peek()
			require.NotNil(t, chunk)
			assert.Equal(t, tc.interleaved, chunk.iData)
			assert.Equal(t, tc.unordered, chunk.unordered)
			assert.Zero(t, chunk.streamSequenceNumber)
			assert.Zero(t, chunk.messageIdentifier)
		})
	}
}

func TestEmptyWriteRequiresLiveAssociation(t *testing.T) {
	assoc := newOutboundLimitAssociation(t, 1, 1, true)
	stream, err := assoc.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	assoc.lock.Lock()
	assoc.restartGeneration++
	assoc.lock.Unlock()

	n, err := stream.Write(nil)
	require.ErrorIs(t, err, ErrAssociationRestarted)
	require.Zero(t, n)

	assoc.lock.Lock()
	assoc.setState(shutdownPending)
	assoc.lock.Unlock()

	n, err = stream.Write(nil)
	require.ErrorIs(t, err, ErrPayloadDataStateNotExist)
	require.Zero(t, n)
	assert.Zero(t, assoc.pendingQueue.size())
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
			assoc := newOutboundLimitAssociation(t, tc.send, tc.receive, false)
			s, err := assoc.OpenStream(math.MaxUint16-1, PayloadTypeWebRTCString)
			require.NoError(t, err)
			require.Equal(t, uint16(math.MaxUint16-1), s.StreamIdentifier())

			existing, err := assoc.OpenStream(s.StreamIdentifier(), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assert.Same(t, s, existing)
			assert.Equal(t, PayloadTypeWebRTCBinary, existing.defaultPayloadType)

			assoc.lock.Lock()
			assoc.useForwardTSN = true
			assoc.handleForwardTSN(&chunkForwardTSN{
				newCumulativeTSN: assoc.peerLastTSN() + 1,
				streams: []chunkForwardTSNStream{
					{identifier: math.MaxUint16, sequence: 4},
				},
			})
			assoc.lock.Unlock()

			invalid, err := assoc.OpenStream(math.MaxUint16, PayloadTypeWebRTCBinary)
			require.ErrorIs(t, err, ErrStreamIdentifierOutOfRange)
			assert.Nil(t, invalid)
			assert.Len(t, assoc.streams, 1)

			assoc.lock.Lock()
			assoc.setState(cookieWait)
			assoc.lock.Unlock()
			preopened, err := assoc.OpenStream(math.MaxUint16, PayloadTypeWebRTCString)
			require.NoError(t, err)
			assert.Equal(t, uint16(5), preopened.reassemblyQueue.nextSSN)

			assoc.lock.Lock()
			assoc.setState(established)
			assoc.lock.Unlock()
			retained, err := assoc.OpenStream(math.MaxUint16, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assert.Same(t, preopened, retained)
			assert.Equal(t, PayloadTypeWebRTCBinary, retained.defaultPayloadType)

			assoc.lock.Lock()
			assoc.setState(shutdownPending)
			assoc.lock.Unlock()
			refused, err := assoc.OpenStream(math.MaxUint16, PayloadTypeWebRTCBinary)
			require.ErrorIs(t, err, ErrAssociationClosed)
			assert.Nil(t, refused)
		})
	}
}

func testOutboundLimitReadOnly(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interleaved bool
	}{
		{"classic DATA", false},
		{"interleaved DATA", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const receiveSID = 3
			assoc := newOutboundLimitAssociation(t, 3, 5, true)
			assoc.lock.Lock()
			assoc.useInterleaving = tc.interleaved
			modeErr := assoc.pendingQueue.setInterleaving(tc.interleaved)
			assoc.handleData(&chunkPayloadData{
				tsn: assoc.peerLastTSN() + 1, streamIdentifier: receiveSID,
				beginningFragment: true, endingFragment: true,
				userData: []byte("still readable"), payloadType: PayloadTypeWebRTCString, iData: tc.interleaved,
			})
			assoc.lock.Unlock()
			require.NoError(t, modeErr)
			require.Len(t, assoc.acceptCh, 1)
			stream, err := assoc.AcceptStream()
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
			assert.Zero(t, assoc.pendingQueue.size())

			require.NoError(t, stream.Close())
			assert.Equal(t, StreamStateClosing, stream.State())
			assert.Zero(t, assoc.pendingQueue.size(), "closing the receive-only stream must not queue an outgoing reset")
			n, err = stream.Write(nil)
			require.ErrorIs(t, err, ErrStreamClosed)
			assert.Zero(t, n)
			buf := make([]byte, 32)
			n, ppi, err := stream.ReadSCTP(buf)
			require.NoError(t, err)
			assert.Equal(t, "still readable", string(buf[:n]))
			assert.Equal(t, PayloadTypeWebRTCString, ppi)

			outbound, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			n, err = outbound.Write(nil)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Zero(t, assoc.pendingQueue.size())
			assert.Zero(t, outbound.nextOrderedMID)
			assert.Zero(t, outbound.sequenceNumber)
			require.NoError(t, outbound.Close())
			require.Equal(t, 1, assoc.pendingQueue.size())
			marker := assoc.pendingQueue.peek()
			require.NotNil(t, marker)
			assert.Equal(t, uint16(2), marker.streamIdentifier)
			assert.Empty(t, marker.userData)

			// No earlier step took the blocking-write reservation, so a write
			// whose deadline has passed is admitted instead of waiting.
			admitted, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.NoError(t, admitted.SetWriteDeadline(time.Now().Add(-time.Second)))
			n, err = admitted.Write([]byte("admitted"))
			require.NoError(t, err)
			assert.Equal(t, len("admitted"), n)
		})
	}
}

func testOutboundLimitRestart(t *testing.T) {
	assoc := newOutboundLimitAssociation(t, 5, 5, true)
	const sid = 3
	retained, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	legal, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NoError(t, retained.SetWriteDeadline(time.Now().Add(5*time.Second)))
	// A held reservation fails the final write at its deadline instead of hanging.
	require.NoError(t, legal.SetWriteDeadline(time.Now().Add(5*time.Second)))

	assoc.lock.Lock()
	assoc.peerVerificationTag = 123
	assoc.lock.Unlock()

	// Nothing gathers, so this write holds the blocking-write reservation until the restart.
	n, err := legal.Write([]byte("holder"))
	require.NoError(t, err)
	require.Equal(t, len("holder"), n)

	type writeResult struct {
		n   int
		err error
	}
	result := make(chan writeResult, 1)
	go func() {
		n, writeErr := retained.Write([]byte("old"))
		result <- writeResult{n: n, err: writeErr}
	}()
	require.Eventually(t, func() bool {
		return retained.BufferedAmount() == 3
	}, time.Second, time.Millisecond)

	func() {
		assoc.lock.Lock()
		defer assoc.lock.Unlock()
		ack, cookie := exchangeStreamCountInit(t, assoc, streamCountInit(5, 3, 345))
		requireCookieAck(t, echoStreamCountCookie(assoc, ack, cookie))
		assertStreamCounts(t, assoc, 3, 5)
	}()

	select {
	case write := <-result:
		assert.Zero(t, write.n)
		require.ErrorIs(t, write.err, ErrAssociationRestarted)
	case <-time.After(time.Second):
		require.FailNow(t, "old write did not unblock on restart")
	}

	reopened, err := assoc.OpenStream(sid, PayloadTypeWebRTCString)
	require.NoError(t, err)
	assert.Same(t, retained, reopened)
	n, err = reopened.Write([]byte("new"))
	assert.Zero(t, n)
	require.ErrorIs(t, err, ErrStreamIdentifierOutOfRange)
	assert.Zero(t, reopened.BufferedAmount())
	assert.Zero(t, reopened.sequenceNumber)
	assert.Zero(t, assoc.pendingQueue.size())

	reopenedLegal, err := assoc.OpenStream(2, PayloadTypeWebRTCString)
	require.NoError(t, err)
	assert.Same(t, legal, reopenedLegal)
	n, err = reopenedLegal.Write([]byte("allowed"))
	require.NoError(t, err)
	assert.Equal(t, 7, n)
	require.Equal(t, 1, assoc.pendingQueue.size())
	assert.Equal(t, uint16(2), assoc.pendingQueue.peek().streamIdentifier)
}
