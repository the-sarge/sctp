// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

package sctp

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlockWriteWokenWriterFailsValidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
		closing, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		eligible, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = closing.Write([]byte("seed"))
		require.NoError(t, err)

		type result struct {
			n   int
			err error
		}
		start := func(stream *Stream, payload string) <-chan result {
			done := make(chan result, 1)
			require.NoError(t, stream.SetWriteDeadline(time.Now().Add(time.Minute)))
			go func() {
				n, err := stream.Write([]byte(payload))
				done <- result{n, err}
			}()
			synctest.Wait()
			select {
			case got := <-done:
				t.Fatalf("write returned before the drain: %+v", got)
			default:
			}
			return done
		}

		rejected := start(closing, "reject")
		waiting := start(eligible, "eligible")
		require.NoError(t, closing.Close())
		data, resets := gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, data, 1)
		require.Equal(t, []byte("seed"), data[0].userData)
		require.Len(t, resets, 1)
		synctest.Wait()

		select {
		case got := <-rejected:
			require.Zero(t, got.n)
			require.ErrorIs(t, got.err, ErrStreamClosed)
		default:
			t.Fatal("closed stream did not consume the drain notification")
		}
		got := <-waiting
		require.NoError(t, got.err)
		require.Equal(t, len("eligible"), got.n)
		require.Equal(t, 1, assoc.pendingQueue.size())
		require.Equal(t, []byte("eligible"), assoc.pendingQueue.peek().userData)
		require.Equal(t, uint64(len("seed")), closing.BufferedAmount())
	})
}

type blockedWriteResult struct {
	n   int
	err error
}

// startBlockedWrite starts a Stream.Write and requires it to still be waiting
// once every goroutine in the bubble is durably blocked.
func startBlockedWrite(t *testing.T, stream *Stream, payload string) <-chan blockedWriteResult {
	t.Helper()

	require.NoError(t, stream.SetWriteDeadline(time.Now().Add(time.Minute)))
	done := make(chan blockedWriteResult, 1)
	go func() {
		n, err := stream.Write([]byte(payload))
		done <- blockedWriteResult{n: n, err: err}
	}()
	requireWriteWaiting(t, done)

	return done
}

func requireWriteWaiting(t *testing.T, done <-chan blockedWriteResult) {
	t.Helper()

	synctest.Wait()
	select {
	case got := <-done:
		t.Fatalf("blocked write returned: %+v", got)
	default:
	}
}

func requireWriteReturned(t *testing.T, done <-chan blockedWriteResult) blockedWriteResult {
	t.Helper()

	synctest.Wait()
	select {
	case got := <-done:
		return got
	default:
		t.Fatal("blocked write is still waiting")

		return blockedWriteResult{}
	}
}

func TestBlockWriteDeadlineChangeWakesWaitingWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
		holder, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		waiter, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = holder.Write([]byte("holder"))
		require.NoError(t, err)

		// Release the reservation during cleanup even if the writer ignores its deadline.
		t.Cleanup(func() { assoc.gatherOutbound() })

		// The backlog stays queued while the writer parks and the deadline changes.
		done := startBlockedWrite(t, waiter, "waiting")
		require.NoError(t, waiter.SetWriteDeadline(time.Now().Add(-time.Second)))
		got := requireWriteReturned(t, done)
		require.Zero(t, got.n)
		require.ErrorIs(t, got.err, context.DeadlineExceeded)
		require.Zero(t, waiter.BufferedAmount())
	})
}

func TestAssociation_BlockWriteUnblocksOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		t.Cleanup(func() {
			assert.NoError(t, local.Close())
			assert.NoError(t, peer.Close())
		})
		assoc := newEstablishedResetTestAssociation(t, Config{NetConn: local, BlockWrite: true}, false)
		// Run the read loop that invalidates reservations and completes public Close.
		go assoc.readLoop()

		holder, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		first, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		second, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = holder.Write([]byte("holder"))
		require.NoError(t, err)

		// Give both writers a way out if a failing Close path leaves them parked.
		t.Cleanup(func() {
			assert.NoError(t, first.SetWriteDeadline(time.Now()))
			assert.NoError(t, second.SetWriteDeadline(time.Now()))
		})

		// Separate streams let both writers park on the association reservation.
		firstDone := startBlockedWrite(t, first, "first")
		secondDone := startBlockedWrite(t, second, "second")
		closed := make(chan error, 1)
		go func() { closed <- assoc.Close() }()
		synctest.Wait()
		select {
		case err := <-closed:
			require.NoError(t, err)
		default:
			t.Fatal("association Close did not return")
		}

		for _, done := range []<-chan blockedWriteResult{firstDone, secondDone} {
			got := requireWriteReturned(t, done)
			require.Zero(t, got.n)
			require.ErrorIs(t, got.err, ErrPayloadDataStateNotExist)
		}
		require.Zero(t, first.BufferedAmount())
		require.Zero(t, second.BufferedAmount())
	})
}

// requireReservationHeld issues a write whose deadline has passed. On an open,
// in-range stream it fails with context.DeadlineExceeded exactly when the
// blocking-write reservation is held; when the reservation is free the write is
// admitted and takes it, so use it only where the reservation must be held.
func requireReservationHeld(t *testing.T, stream *Stream) {
	t.Helper()

	require.NoError(t, stream.SetWriteDeadline(time.Now().Add(-time.Second)))
	n, err := stream.Write([]byte("expired"))
	require.ErrorIs(t, err, context.DeadlineExceeded, "the reservation is not held")
	require.Zero(t, n)
}

// suspendIdentifierWithReplacement leaves an outstanding outgoing reset on sid
// and opens a replacement instance on it. The reservation is free on return.
func suspendIdentifierWithReplacement(t *testing.T, assoc *Association, sid uint16) (*Stream, uint32) {
	t.Helper()

	closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = closing.Write([]byte("closing"))
	require.NoError(t, err)
	require.NoError(t, closing.Close())
	data, resets := gatherTestDataAndResetRequests(t, assoc)
	require.Len(t, data, 1)
	require.Len(t, resets, 1)
	detachStreamsViaInboundReset(t, assoc, 1, sid)
	replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NotSame(t, closing, replacement)

	return replacement, resets[0].reconfigRequestSequenceNumber
}

func TestBlockWriteEventsFailBlockedWriters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event func(*testing.T, *Association)
		want  error
	}{
		{
			name: "local shutdown",
			event: func(t *testing.T, assoc *Association) {
				t.Helper()
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				require.ErrorIs(t, assoc.Shutdown(ctx), context.Canceled)
				require.Equal(t, shutdownPending, assoc.getState())
			},
			want: ErrPayloadDataStateNotExist,
		},
		{
			name: "valid SHUTDOWN",
			event: func(t *testing.T, assoc *Association) {
				t.Helper()
				assoc.lock.Lock()
				defer assoc.lock.Unlock()
				require.NoError(t, assoc.handleShutdown(&chunkShutdown{
					cumulativeTSNAck: assoc.outboundTSNLedger.cumulativeTSN(),
				}))
				require.Equal(t, shutdownReceived, assoc.getState())
			},
			want: ErrPayloadDataStateNotExist,
		},
		{
			name:  "accepted restart",
			event: restartInboundResetTestPeer,
			want:  ErrAssociationRestarted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
				assoc.sourcePort = 5000
				assoc.destinationPort = 5000
				assoc.peerVerificationTag = 1234
				assoc.myVerificationTag = 5678
				assoc.myMaxNumOutboundStreams = 10
				assoc.myMaxNumInboundStreams = 10
				holder, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				first, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				second, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				_, err = holder.Write([]byte("holder"))
				require.NoError(t, err)
				firstDone := startBlockedWrite(t, first, "first")
				secondDone := startBlockedWrite(t, second, "second")

				tc.event(t, assoc)

				for _, done := range []<-chan blockedWriteResult{firstDone, secondDone} {
					got := requireWriteReturned(t, done)
					require.Zero(t, got.n)
					require.ErrorIs(t, got.err, tc.want)
				}
				require.Zero(t, first.BufferedAmount())
				require.Zero(t, second.BufferedAmount())
			})
		})
	}
}

func TestBlockWriteInvalidShutdownKeepsWriterBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
		inflight, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		holder, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		waiting, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = inflight.Write([]byte("in flight"))
		require.NoError(t, err)
		sent, _ := gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, sent, 1)
		_, err = holder.Write([]byte("holder"))
		require.NoError(t, err)
		done := startBlockedWrite(t, waiting, "waiting")

		assoc.lock.Lock()
		cumulativeTSN := assoc.outboundTSNLedger.cumulativeTSN()
		// The Cumulative TSN Ack points past the last TSN sent.
		err = assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: sent[0].tsn + 1})
		state := assoc.getState()
		cumulativeTSNAfter := assoc.outboundTSNLedger.cumulativeTSN()
		assoc.lock.Unlock()
		require.ErrorIs(t, err, ErrInflightQueueTSNPop)
		require.Equal(t, cumulativeTSN, cumulativeTSNAfter, "a rejected SHUTDOWN must not move the cumulative TSN ack point")
		require.Equal(t, established, state)
		requireWriteWaiting(t, done)

		sent, _ = gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, sent, 1)
		require.Equal(t, []byte("holder"), sent[0].userData)
		got := requireWriteReturned(t, done)
		require.NoError(t, got.err)
		require.Equal(t, len("waiting"), got.n)
	})
}

func TestBlockWriteMarkerOnlyDrainReleasesWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
		closing, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		waiting, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = closing.Write([]byte("first"))
		require.NoError(t, err)
		require.NoError(t, closing.Close())
		assoc.setRWND(0)
		done := startBlockedWrite(t, waiting, "second")

		data, resets := gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, data, 1)
		require.Equal(t, []byte("first"), data[0].userData)
		require.Empty(t, resets)
		requireWriteWaiting(t, done)

		data, resets = gatherTestDataAndResetRequests(t, assoc)
		require.Empty(t, data)
		require.Len(t, resets, 1)
		require.Equal(t, []uint16{1}, resets[0].streamIdentifiers)
		got := requireWriteReturned(t, done)
		require.NoError(t, got.err)
		require.Equal(t, len("second"), got.n)
	})
}

func TestBlockWriteSuspendedWriterParksAndPassesTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
		suspended, rsn := suspendIdentifierWithReplacement(t, assoc, 1)
		holder, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		eligible, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = holder.Write([]byte("holder"))
		require.NoError(t, err)
		// The runtime wakes the earlier receiver first, so the drain reaches
		// the suspended writer and the eligible writer needs its turn.
		suspendedDone := startBlockedWrite(t, suspended, "suspended")
		eligibleDone := startBlockedWrite(t, eligible, "eligible")

		data, _ := gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, data, 1)
		require.Equal(t, []byte("holder"), data[0].userData)
		for _, tc := range []struct {
			done    <-chan blockedWriteResult
			payload string
		}{{suspendedDone, "suspended"}, {eligibleDone, "eligible"}} {
			got := requireWriteReturned(t, tc.done)
			require.NoError(t, got.err)
			require.Equal(t, len(tc.payload), got.n)
		}

		assertStreamOutboundCursors(t, suspended, 0, 0, 0)
		assoc.lock.RLock()
		pending := assoc.pendingQueue.size()
		head := assoc.pendingQueue.peek()
		assoc.lock.RUnlock()
		require.Equal(t, 1, pending)
		require.Equal(t, []byte("eligible"), head.userData)
		requireReservationHeld(t, holder)

		// The awakened suspended write was parked, not dropped: once the
		// eligible DATA has drained, Success Performed releases it at SSN 0.
		data, _ = gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, data, 1)
		require.Equal(t, []byte("eligible"), data[0].userData)
		deliverOutgoingResetResponse(t, assoc, rsn, reconfigResultSuccessPerformed)
		data, _ = gatherTestDataAndResetRequests(t, assoc)
		require.Len(t, data, 1)
		require.Equal(t, uint16(1), data[0].streamIdentifier)
		require.Equal(t, []byte("suspended"), data[0].userData)
		require.Equal(t, uint16(0), data[0].streamSequenceNumber)
	})
}

func TestBlockWriteReleaseHoldsReservationWithoutWriter(t *testing.T) {
	t.Run("release takes a free reservation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
			replacement, rsn := suspendIdentifierWithReplacement(t, assoc, 1)
			other, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = replacement.Write([]byte("parked"))
			require.NoError(t, err)

			deliverOutgoingResetResponse(t, assoc, rsn, reconfigResultSuccessPerformed)
			requireReservationHeld(t, other)
			done := startBlockedWrite(t, other, "after release")

			data, _ := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, data, 1)
			require.Equal(t, []byte("parked"), data[0].userData)
			got := requireWriteReturned(t, done)
			require.NoError(t, got.err)
			require.Equal(t, len("after release"), got.n)
		})
	})

	t.Run("release leaves a blocked writer blocked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
			replacement, rsn := suspendIdentifierWithReplacement(t, assoc, 1)
			holder, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			waiting, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = replacement.Write([]byte("parked"))
			require.NoError(t, err)
			_, err = holder.Write([]byte("holder"))
			require.NoError(t, err)
			done := startBlockedWrite(t, waiting, "waiting")

			deliverOutgoingResetResponse(t, assoc, rsn, reconfigResultSuccessPerformed)
			requireWriteWaiting(t, done)

			data, _ := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, data, 2)
			require.Equal(t, []byte("holder"), data[0].userData)
			require.Equal(t, []byte("parked"), data[1].userData)
			got := requireWriteReturned(t, done)
			require.NoError(t, got.err)
			require.Equal(t, len("waiting"), got.n)
		})
	})
}

func TestStreamWriteSCTPRollsBackInterleavingMIDsOnSendError(t *testing.T) {
	testCases := []struct {
		name      string
		ppi       PayloadProtocolIdentifier
		unordered bool
		payload   []byte
	}{
		{name: "ordered", ppi: PayloadTypeWebRTCDCEP, payload: []byte("test")},
		{name: "unordered", ppi: PayloadTypeWebRTCBinary, unordered: true, payload: []byte("test")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, true)
			holder, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			// Nothing gathers, so this write holds the blocking-write reservation.
			_, err = holder.Write([]byte("holder"))
			require.NoError(t, err)
			s, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s.SetReliabilityParams(tc.unordered, ReliabilityTypeReliable, 0)
			require.NoError(t, s.SetWriteDeadline(time.Now().Add(-time.Second)))

			n, err := s.WriteSCTP(tc.payload, tc.ppi)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, 0, n, "failed write should not report sent bytes")
			assertStreamOutboundCursors(t, s, 0, 0, 0)
			assert.Equal(t, uint64(0), s.BufferedAmount())
		})
	}
}
