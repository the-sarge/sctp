//go:build go1.25

// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT
package sctp

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type onAckTO func()

type testAckTimerObserver struct {
	onAckTO onAckTO
}

func (o *testAckTimerObserver) onAckTimeout() {
	o.onAckTO()
}

// isRunning tests if the timer is running.
func (t *ackTimer) isRunning() bool {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return t.state == ackTimerStarted
}

func TestAckTimer(t *testing.T) {
	t.Run("start and close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var nCbs uint32
			rt := newAckTimer(&testAckTimerObserver{
				onAckTO: func() {
					t.Log("ack timed out")
					atomic.AddUint32(&nCbs, 1)
				},
			}, &sync.Mutex{})

			for range 2 {
				// should start ok
				ok := rt.start()
				assert.True(t, ok, "start() should succeed")
				assert.True(t, rt.isRunning(), "should be running")

				// subsequent start is a noop
				ok = rt.start()
				assert.False(t, ok, "start() should NOT succeed once closed")
				assert.True(t, rt.isRunning(), "should be running")

				time.Sleep(ackInterval*2 + 50*time.Millisecond)
				synctest.Wait()

				assert.Equalf(t, uint32(1), atomic.LoadUint32(&nCbs), "should be called once (actual: %d)", atomic.LoadUint32(&nCbs))
				atomic.StoreUint32(&nCbs, 0)
			}

			// should close ok
			rt.close()
			assert.False(t, rt.isRunning(), "should not be running")

			// once closed, it cannot start
			ok := rt.start()
			assert.False(t, ok, "start() should NOT succeed once closed")
			assert.False(t, rt.isRunning(), "should not be running")
		})
	})

	t.Run("start and stop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var nCbs uint32
			rt := newAckTimer(&testAckTimerObserver{
				onAckTO: func() {
					t.Log("ack timed out")
					atomic.AddUint32(&nCbs, 1)
				},
			}, &sync.Mutex{})

			for range 2 {
				// should start ok
				ok := rt.start()
				assert.True(t, ok, "start() should succeed")
				assert.True(t, rt.isRunning(), "should be running")

				// stop immedidately
				rt.stop()
				assert.False(t, rt.isRunning(), "should not be running")
			}
			time.Sleep(ackInterval + 50*time.Millisecond)
			synctest.Wait()
			assert.Equalf(t, uint32(0), atomic.LoadUint32(&nCbs), "should not be timed out (actual: %d)", atomic.LoadUint32(&nCbs))

			// can start again
			ok := rt.start()
			assert.True(t, ok, "start() should succeed again")
			assert.True(t, rt.isRunning(), "should be running")

			// should close ok
			rt.close()
			assert.False(t, rt.isRunning(), "should not be running")
		})
	})
}

func TestAckTimerCancelledExpiryHasNoEffect(t *testing.T) {
	t.Run("stop and restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			locker := newChanLocker()
			var nCbs atomic.Int32
			var lockHeld atomic.Bool
			at := newAckTimer(&testAckTimerObserver{
				onAckTO: func() {
					lockHeld.Store(len(locker.sem) == 1)
					nCbs.Add(1)
				},
			}, locker)
			defer at.close()

			locker.Lock()
			require.True(t, at.start())

			// Let the initial delayed-ack arming fire while the lock is held.
			time.Sleep(ackInterval)
			synctest.Wait()

			// Stop and restart under the same lock hold.
			at.stop()
			require.True(t, at.start())
			locker.Unlock()
			synctest.Wait()

			assert.Equal(t, int32(0), nCbs.Load(), "superseded delayed-ack expiry must not invoke observer")
			assert.True(t, at.isRunning())

			// The replacement arming must keep its full ackInterval.
			time.Sleep(ackInterval - time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(0), nCbs.Load(), "replacement delayed-ack arming must not expire early")
			assert.True(t, at.isRunning())

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(1), nCbs.Load(), "replacement delayed-ack arming must expire at its deadline")
			assert.True(t, lockHeld.Load(), "observer must run with the timer lock held")
			assert.False(t, at.isRunning())
		})
	})

	t.Run("more than 255 canceled firings before restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			locker := newChanLocker()
			var nCbs atomic.Int32
			at := newAckTimer(&testAckTimerObserver{
				onAckTO: func() { nCbs.Add(1) },
			}, locker)
			defer at.close()

			locker.Lock()
			for range 256 {
				require.True(t, at.start())
				time.Sleep(ackInterval)
				synctest.Wait()
				at.stop()
			}

			require.True(t, at.start())
			locker.Unlock()
			synctest.Wait()

			assert.Equal(t, int32(0), nCbs.Load(), "256 canceled firings must not wrap pending and fire early")
			assert.True(t, at.isRunning())

			time.Sleep(ackInterval - time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(0), nCbs.Load(), "replacement arming must keep its full interval")
			assert.True(t, at.isRunning())

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(1), nCbs.Load(), "replacement arming must expire once when due")
			assert.False(t, at.isRunning())
		})
	})
}

func TestAssociationSACKDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newTimerTestAssociation(t, Config{})
		assoc.handleChunksStart()
		assoc.lock.Lock()
		assoc.handleData(&chunkPayloadData{
			tsn: 1, beginningFragment: true, endingFragment: true,
			payloadType: PayloadTypeWebRTCBinary, userData: []byte("data"),
		})
		assoc.lock.Unlock()
		assoc.handleChunksEnd()

		time.Sleep(200*time.Millisecond - time.Nanosecond)
		synctest.Wait()
		packets, _ := assoc.gatherOutbound()
		require.Empty(t, packets, "SACK must not be sent before its deadline")
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		packets, _ = assoc.gatherOutbound()
		require.Len(t, packets, 1)
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(false, packets[0]))
		require.Len(t, pkt.chunks, 1)
		sack, ok := pkt.chunks[0].(*chunkSelectiveAck)
		require.True(t, ok)
		assert.Equal(t, uint32(1), sack.cumulativeTSNAck)
		assert.Equal(t, uint64(1), assoc.stats.getNumAckTimeouts())
	})
}
