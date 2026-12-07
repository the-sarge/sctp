// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

package sctp

import (
	"testing"
	"testing/synctest"
	"time"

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

func TestBlockWriteValidationRelayGuards(t *testing.T) {
	t.Run("before waiting", func(t *testing.T) {
		assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
		stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		chunks, generation, err := stream.packetize([]byte("reject"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.NoError(t, stream.Close())
		notify := assoc.writeNotify
		err = assoc.sendPayloadData(t.Context(), stream, generation, chunks)
		require.ErrorIs(t, err, ErrStreamClosed)
		require.False(t, assoc.writePending)
		require.Equal(t, notify, assoc.writeNotify)
		select {
		case <-notify:
			t.Fatal("initial validation error signaled writable")
		default:
		}
	})

	for _, tc := range []struct {
		name          string
		sendToken     bool
		retireChannel bool
		reserved      bool
	}{
		{name: "broadcast", retireChannel: true},
		{name: "retired token", sendToken: true, retireChannel: true},
		{name: "reservation taken", sendToken: true, reserved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newEstablishedResetTestAssociation(t, Config{BlockWrite: true}, false)
			stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			assoc.writePending = true
			done := startBlockedSend(t, assoc, stream, []byte("reject"))
			require.NoError(t, stream.Close())

			assoc.lock.Lock()
			if tc.sendToken {
				assoc.notifyBlockWritable()
			}
			if tc.retireChannel {
				assoc.unblockPendingWrites()
			}
			assoc.writePending = tc.reserved
			assoc.lock.Unlock()

			require.ErrorIs(t, <-done, ErrStreamClosed)
			require.Equal(t, tc.reserved, assoc.writePending)
			require.Empty(t, assoc.writeNotify)
		})
	}
}
