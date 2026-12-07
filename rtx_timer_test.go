// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"encoding/binary"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Path.Max.Retrans.
const pathMaxRetrans uint = 5

func TestRTOManager(t *testing.T) {
	t.Run("initial values", func(t *testing.T) {
		m := newRTOManager(0, 0)
		assert.InDelta(t, rtoInitial, m.rto, 1e-9, "should be rtoInitial")

		assert.InDelta(t, rtoInitial, m.getRTO(), 1e-9, "should be rtoInitial")

		assert.InDelta(t, float64(0), m.srtt, 1e-9, "should be 0")

		assert.InDelta(t, float64(0), m.rttvar, 1e-9, "should be 0")
	})

	t.Run("RTO calculation (small RTT)", func(t *testing.T) {
		var rto float64
		m := newRTOManager(0, 0)
		exp := []int32{
			1800,
			1500,
			1275,
			1106,
			1000, // capped at RTO.Min
		}

		for i := range 5 {
			m.setNewRTT(600)
			rto = m.getRTO()
			assert.Equal(t, exp[i], int32(math.Floor(rto)), "should be equal")
		}
	})

	t.Run("RTO calculation (custom RTO.Min)", func(t *testing.T) {
		var rto float64
		m := newRTOManager(400, 0)
		for range 10 {
			m.setNewRTT(70)
			rto = m.getRTO()
		}
		assert.InDelta(t, float64(400), rto, 1e-9, "should be capped at the custom RTO.Min")

		assert.InDelta(t, rtoInitial, newRTOManager(400, 0).getRTO(), 1e-9, "initial RTO is unchanged")
	})

	t.Run("RTO calculation (large RTT)", func(t *testing.T) {
		var rto float64
		m := newRTOManager(0, 0)
		exp := []int32{
			60000, // capped at RTO.Max
			60000, // capped at RTO.Max
			60000, // capped at RTO.Max
			55312,
			48984,
		}

		for i := range 5 {
			m.setNewRTT(30000)
			rto = m.getRTO()
			assert.Equal(t, exp[i], int32(math.Floor(rto)), "should be equal")
		}
	})

	t.Run("calculateNextTimeout", func(t *testing.T) {
		var rto float64
		rto = calculateNextTimeout(1.0, 0, defaultRTOMax)
		assert.InDelta(t, float64(1), rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 1, defaultRTOMax)
		assert.InDelta(t, float64(2), rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 2, defaultRTOMax)
		assert.InDelta(t, float64(4), rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 30, defaultRTOMax)
		assert.InDelta(t, float64(60000), rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 63, defaultRTOMax)
		assert.InDelta(t, float64(60000), rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 64, defaultRTOMax)
		assert.InDelta(t, float64(60000), rto, 1e-9, "should match")
	})
	t.Run("calculateNextTimeout w/ RTOMax", func(t *testing.T) {
		var rto float64
		rto = calculateNextTimeout(1.0, 0, 2.0)
		assert.InDelta(t, 1.0, rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.5, 1, 2.0)
		assert.InDelta(t, 2.0, rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 10, 2.0)
		assert.InDelta(t, 2.0, rto, 1e-9, "should match")

		rto = calculateNextTimeout(1.0, 31, 1000.0)
		assert.InDelta(t, 1000.0, rto, 1e-9, "should match")
	})

	t.Run("reset", func(t *testing.T) {
		m := newRTOManager(0, 0)
		for range 10 {
			m.setNewRTT(200)
		}

		m.reset()
		assert.InDelta(t, rtoInitial, m.getRTO(), 1e-9, "should be rtoInitial")

		assert.InDelta(t, float64(0), m.srtt, 1e-9, "should be 0")

		assert.InDelta(t, float64(0), m.rttvar, 1e-9, "should be 0")
	})

	t.Run("RTO calculation (custom RTO.Min above default RTO.Max)", func(t *testing.T) {
		m := newRTOManager(100000, 0)
		assert.InDelta(t, float64(100000), m.rtoMin, 1e-9)

		assert.InDelta(t, float64(100000), m.rtoMax, 1e-9)

		m.setNewRTT(100)
		assert.InDelta(t, float64(100000), m.getRTO(), 1e-9, "resolved maximum should yield to explicit minimum")
	})
}

type (
	onRTO        func(id int, n uint)
	onRtxFailure func(id int)
)

type testTimerObserver struct {
	onRTO        onRTO
	onRtxFailure onRtxFailure
}

func (o *testTimerObserver) onRetransmissionTimeout(id int, n uint) {
	o.onRTO(id, n)
}

func (o *testTimerObserver) onRetransmissionFailure(id int) {
	o.onRtxFailure(id)
}

// chanLocker is a sync.Locker backed by a buffered channel so goroutines
// waiting on Lock are durably blocked inside a testing/synctest bubble.
type chanLocker struct {
	sem chan struct{}
}

func newChanLocker() *chanLocker {
	return &chanLocker{sem: make(chan struct{}, 1)}
}

func (l *chanLocker) Lock() {
	l.sem <- struct{}{}
}

func (l *chanLocker) Unlock() {
	<-l.sem
}

func (t *rtxTimer) retryCount() uint {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return t.nRtos
}

func TestRtxTimer(t *testing.T) {
	t.Run("callback interval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 0
			var nCbs int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					atomic.AddInt32(&nCbs, 1)
					// 30 : 1 30ms
					// 60 : 2 90ms
					// 120: 3 210ms
					// 240: 4 450ms
					assert.Equalf(t, timerID, id, "unexpted timer ID: %d", id)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			assert.False(t, rt.isRunning(), "should not be running")

			ok := rt.start(30)
			assert.True(t, ok, "should be true")
			assert.True(t, rt.isRunning(), "should be running")

			time.Sleep(650 * time.Millisecond)
			synctest.Wait()

			rt.stop()
			assert.False(t, rt.isRunning(), "should not be running")
			assert.Equal(t, int32(4), atomic.LoadInt32(&nCbs), "should be called 4 times")
		})
	})

	t.Run("last start wins", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 3
			var nCbs int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					atomic.AddInt32(&nCbs, 1)
					assert.Equalf(t, timerID, id, "unexpted timer ID: %d", id)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			interval := float64(30.0)
			ok := rt.start(interval)
			assert.True(t, ok, "should be accepted")
			ok = rt.start(interval * 99) // should ignored
			assert.False(t, ok, "should be ignored")
			ok = rt.start(interval * 99) // should ignored
			assert.False(t, ok, "should be ignored")

			time.Sleep(time.Duration(interval*1.5) * time.Millisecond)
			synctest.Wait()

			rt.stop()
			assert.False(t, rt.isRunning(), "should not be running")
			assert.Equal(t, int32(1), atomic.LoadInt32(&nCbs), "must be called once")
		})
	})

	t.Run("stop right afeter start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 3
			var nCbs int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					atomic.AddInt32(&nCbs, 1)
					assert.Equalf(t, timerID, id, "unexpted timer ID: %d", id)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			interval := float64(30.0)
			ok := rt.start(interval)
			assert.True(t, ok, "should be accepted")
			rt.stop()

			time.Sleep(time.Duration(interval*1.5) * time.Millisecond)
			synctest.Wait()

			rt.stop()

			assert.False(t, rt.isRunning(), "should not be running")
			assert.Equal(t, int32(0), atomic.LoadInt32(&nCbs), "no callback should be made")
		})
	})

	t.Run("start, stop then start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 1
			var nCbs int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					atomic.AddInt32(&nCbs, 1)
					assert.Equalf(t, timerID, id, "unexpted timer ID: %d", id)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			interval := float64(30.0)
			ok := rt.start(interval)
			assert.True(t, ok, "should be accepted")
			rt.stop()
			assert.False(t, rt.isRunning(), "should NOT be running")
			ok = rt.start(interval)
			assert.True(t, ok, "should be accepted")
			assert.True(t, rt.isRunning(), "should be running")

			time.Sleep(time.Duration(interval*1.5) * time.Millisecond)
			synctest.Wait()

			rt.stop()
			assert.False(t, rt.isRunning(), "should NOT be running")
			assert.Equal(t, int32(1), atomic.LoadInt32(&nCbs), "must be called once")
		})
	})

	t.Run("start and stop in a tight loop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 2
			var nCbs int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					atomic.AddInt32(&nCbs, 1)
					t.Log("onRTO() called")
					assert.Equalf(t, timerID, id, "unexpted timer ID: %d", id)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			for range 1000 {
				ok := rt.start(30)
				assert.True(t, ok, "should be accepted")
				assert.True(t, rt.isRunning(), "should be running")
				rt.stop()
				assert.False(t, rt.isRunning(), "should NOT be running")
			}

			synctest.Wait()
			assert.Equal(t, int32(0), atomic.LoadInt32(&nCbs), "no callback should be made")
		})
	})

	t.Run("timer should stop after rtx failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 4
			var nCbs int32
			doneCh := make(chan bool)

			since := time.Now()
			var elapsed float64 // in seconds
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, nRtos uint) {
					assert.Equal(t, timerID, id, "unexpted timer ID: %d", id)
					t.Logf("onRTO: n=%d elapsed=%.03f\n", nRtos, time.Since(since).Seconds())
					atomic.AddInt32(&nCbs, 1)
				},
				onRtxFailure: func(id int) {
					assert.Equal(t, timerID, id, "unexpted timer ID: %d", id)
					elapsed = time.Since(since).Seconds()
					t.Logf("onRtxFailure: elapsed=%.03f\n", elapsed)
					doneCh <- true
				},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			// RTO(msec) Total(msec)
			//  10          10    1st RTO
			//  20          30    2nd RTO
			//  40          70    3rd RTO
			//  80         150    4th RTO
			// 160         310    5th RTO (== Path.Max.Retrans)
			// 320         630    Failure

			interval := float64(10.0)
			ok := rt.start(interval)
			assert.True(t, ok, "should be accepted")
			assert.True(t, rt.isRunning(), "should be running")

			<-doneCh

			assert.False(t, rt.isRunning(), "should not be running")
			assert.Equal(t, int32(5), atomic.LoadInt32(&nCbs), "should be called 5 times")
			assert.Greater(t, elapsed, 0.600, "must have taken more than 600 msec")
			assert.Less(t, elapsed, 0.700, "must fail in less than 700 msec")
		})
	})

	t.Run("timer should not stop if maxRetrans is 0", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 4
			maxRtos := uint(6)
			var nCbs int32
			doneCh := make(chan bool)

			since := time.Now()
			var elapsed float64 // in seconds
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, nRtos uint) {
					assert.Equal(t, timerID, id, "unexpted timer ID: %d", id)
					elapsed = time.Since(since).Seconds()
					t.Logf("onRTO: n=%d elapsed=%.03f\n", nRtos, elapsed)
					atomic.AddInt32(&nCbs, 1)
					if nRtos == maxRtos {
						doneCh <- true
					}
				},
				onRtxFailure: func(_ int) {
					assert.Fail(t, "timer should not fail")
				},
			}, &sync.Mutex{}, 0, 0)

			// RTO(msec) Total(msec)
			//  10          10    1st RTO
			//  20          30    2nd RTO
			//  40          70    3rd RTO
			//  80         150    4th RTO
			// 160         310    5th RTO
			// 320         630    6th RTO => exit test (timer should still be running)

			interval := float64(10.0)
			ok := rt.start(interval)
			assert.True(t, ok, "should be accepted")
			assert.True(t, rt.isRunning(), "should be running")

			<-doneCh

			assert.True(t, rt.isRunning(), "should still be running")
			assert.Equal(t, int32(6), atomic.LoadInt32(&nCbs), "should be called 6 times")
			assert.Greater(t, elapsed, 0.600, "must have taken more than 600 msec")
			assert.Less(t, elapsed, 0.700, "must fail in less than 700 msec")

			rt.stop()
		})
	})

	t.Run("stop timer that is not running is noop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 5
			doneCh := make(chan bool)

			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					assert.Equal(t, timerID, id, "unexpted timer ID: %d", id)
					doneCh <- true
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			for range 10 {
				rt.stop()
			}

			ok := rt.start(20)
			assert.True(t, ok, "should be accepted")
			assert.True(t, rt.isRunning(), "must be running")

			<-doneCh
			rt.stop()
			assert.False(t, rt.isRunning(), "must be false")
		})
	})

	t.Run("closed timer won't start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var rtoCount int32
			timerID := 6
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(_ int, _ uint) {
					atomic.AddInt32(&rtoCount, 1)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)

			ok := rt.start(20)
			assert.True(t, ok, "should be accepted")
			assert.True(t, rt.isRunning(), "must be running")

			rt.close()
			assert.False(t, rt.isRunning(), "must be false")

			ok = rt.start(20)
			assert.False(t, ok, "should not start")
			assert.False(t, rt.isRunning(), "must not be running")

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			assert.Equal(t, int32(0), atomic.LoadInt32(&rtoCount), "RTO should not occur")
		})
	})

	t.Run("fractional millisecond timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var rtoCount atomic.Int32
			var elapsed atomic.Int64
			since := time.Now()
			rt := newRTXTimer(7, &testTimerObserver{
				onRTO: func(_ int, _ uint) {
					elapsed.Store(int64(time.Since(since)))
					rtoCount.Add(1)
				},
				onRtxFailure: func(_ int) {},
			}, &sync.Mutex{}, pathMaxRetrans, 0)
			defer rt.close()

			require.True(t, rt.start(0.5))

			time.Sleep(500*time.Microsecond - time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(0), rtoCount.Load(), "0.5 ms timer must not expire before 500 us")

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(1), rtoCount.Load(), "0.5 ms timer must expire at 500 us")
			assert.Equal(t, 500*time.Microsecond, time.Duration(elapsed.Load()))

			rt.stop()
		})
	})
}

func TestRtxTimerCancelledExpiryHasNoEffect(t *testing.T) {
	t.Run("stop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			locker := newChanLocker()
			rtoMgr := newRTOManager(0, 0)
			rtoMgr.setRTO(20, true)

			var rtoCount, failCount atomic.Int32
			rt := newRTXTimer(timerT3RTX, &testTimerObserver{
				onRTO:        func(_ int, _ uint) { rtoCount.Add(1) },
				onRtxFailure: func(_ int) { failCount.Add(1) },
			}, locker, pathMaxRetrans, 0)
			rt.rtoMgr = rtoMgr
			defer rt.close()

			locker.Lock()
			require.True(t, rt.start(20))

			// Let the timer fire while the lock is held; the callback blocks durably on locker.
			time.Sleep(20 * time.Millisecond)
			synctest.Wait()

			rt.stop()
			locker.Unlock()
			synctest.Wait()

			assert.Equal(t, int32(0), rtoCount.Load(), "canceled expiry must not invoke onRetransmissionTimeout")
			assert.Equal(t, int32(0), failCount.Load(), "canceled expiry must not invoke onRetransmissionFailure")
			assert.Equal(t, uint(0), rt.retryCount(), "canceled expiry must not increment retry count")
			assert.InDelta(t, float64(20), rtoMgr.getRTO(), 1e-9, "canceled expiry must not back off shared RTO")

			assert.False(t, rt.isRunning())
		})
	})

	t.Run("stop and restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			locker := newChanLocker()
			rtoMgr := newRTOManager(0, 0)
			rtoMgr.setRTO(20, true)

			var rtoCount, failCount atomic.Int32
			var lastNRtos atomic.Uint64
			var lockHeld atomic.Bool
			rt := newRTXTimer(timerT3RTX, &testTimerObserver{
				onRTO: func(_ int, n uint) {
					lockHeld.Store(len(locker.sem) == 1)
					lastNRtos.Store(uint64(n))
					rtoCount.Add(1)
				},
				onRtxFailure: func(_ int) { failCount.Add(1) },
			}, locker, pathMaxRetrans, 0)
			rt.rtoMgr = rtoMgr
			defer rt.close()

			locker.Lock()
			require.True(t, rt.start(20))

			// Let the initial arming fire while the lock is held.
			time.Sleep(20 * time.Millisecond)
			synctest.Wait()

			// Stop and restart with a longer RTO under the same lock hold.
			rt.stop()
			rtoMgr.setRTO(100, true)
			require.True(t, rt.start(100))
			locker.Unlock()
			synctest.Wait()

			assert.Equal(t, int32(0), rtoCount.Load(), "superseded expiry must not invoke observer")
			assert.Equal(t, int32(0), failCount.Load())
			assert.Equal(t, uint(0), rt.retryCount(), "superseded expiry must not increment retry count")
			assert.InDelta(t, float64(100), rtoMgr.getRTO(), 1e-9, "superseded expiry must not back off shared RTO")

			assert.True(t, rt.isRunning())

			// The replacement arming must keep its full 100 ms interval.
			time.Sleep(100*time.Millisecond - time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(0), rtoCount.Load(), "replacement arming must not expire early")
			assert.InDelta(t, float64(100), rtoMgr.getRTO(), 1e-9)

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(1), rtoCount.Load(), "replacement arming must expire at its deadline")
			assert.Equal(t, uint64(1), lastNRtos.Load())
			assert.True(t, lockHeld.Load(), "observer must run with the timer lock held")
			assert.InDelta(t, float64(200), rtoMgr.getRTO(), 1e-9, "valid expiry must back off shared RTO")

			locker.Lock()
			rt.stop()
			locker.Unlock()
		})
	})

	t.Run("exhaustion then stop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			locker := newChanLocker()

			var rtoCount, failCount atomic.Int32
			rt := newRTXTimer(timerT1Cookie, &testTimerObserver{
				onRTO:        func(_ int, _ uint) { rtoCount.Add(1) },
				onRtxFailure: func(_ int) { failCount.Add(1) },
			}, locker, 1, 0)
			defer rt.close()

			locker.Lock()
			require.True(t, rt.start(20))
			locker.Unlock()

			// First expiry is the single permitted retransmission (re-arms for 40 ms).
			time.Sleep(20 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(1), rtoCount.Load())
			require.Equal(t, int32(0), failCount.Load())

			// Hold the lock across the exhaustion expiry, then stop before releasing.
			locker.Lock()
			time.Sleep(40 * time.Millisecond)
			synctest.Wait()

			rt.stop()
			locker.Unlock()
			synctest.Wait()

			assert.Equal(t, int32(1), rtoCount.Load(), "canceled exhaustion must not invoke onRetransmissionTimeout")
			assert.Equal(t, int32(0), failCount.Load(), "canceled exhaustion must not invoke onRetransmissionFailure")
			assert.Equal(t, uint(1), rt.retryCount(), "canceled exhaustion must leave retry count unchanged")
			assert.False(t, rt.isRunning())
		})
	})

	t.Run("more than 255 canceled firings before restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			locker := newChanLocker()
			rtoMgr := newRTOManager(0, 0)
			rtoMgr.setRTO(10, true)

			var rtoCount, failCount atomic.Int32
			rt := newRTXTimer(timerT3RTX, &testTimerObserver{
				onRTO:        func(_ int, _ uint) { rtoCount.Add(1) },
				onRtxFailure: func(_ int) { failCount.Add(1) },
			}, locker, pathMaxRetrans, 0)
			rt.rtoMgr = rtoMgr
			defer rt.close()

			locker.Lock()
			for range 256 {
				require.True(t, rt.start(10))
				time.Sleep(10 * time.Millisecond)
				synctest.Wait()
				rt.stop()
			}

			rtoMgr.setRTO(100, true)
			require.True(t, rt.start(100))
			locker.Unlock()
			synctest.Wait()

			assert.Equal(t, int32(0), rtoCount.Load(), "256 canceled firings must not wrap pending and fire early")
			assert.Equal(t, int32(0), failCount.Load())
			assert.Equal(t, uint(0), rt.retryCount())
			assert.InDelta(t, float64(100), rtoMgr.getRTO(), 1e-9)

			assert.True(t, rt.isRunning())

			time.Sleep(100*time.Millisecond - time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(0), rtoCount.Load(), "replacement arming must keep its full interval")
			assert.Equal(t, uint(0), rt.retryCount())
			assert.InDelta(t, float64(100), rtoMgr.getRTO(), 1e-9)

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			assert.Equal(t, int32(1), rtoCount.Load(), "replacement arming must expire once when due")
			assert.Equal(t, uint(1), rt.retryCount())
			assert.InDelta(t, float64(200), rtoMgr.getRTO(), 1e-9)

			locker.Lock()
			rt.stop()
			locker.Unlock()
		})
	})
}

func TestRTOManagerGranularity(t *testing.T) {
	for _, srtt := range []float64{0, 2000} {
		m := newRTOManager(0, 0)
		m.srtt = srtt
		m.setNewRTT(srtt)
		assert.InDelta(t, float64(1), m.rttvar, 1e-9)

		assert.InDelta(t, math.Max(defaultRTOMin, srtt+4), m.getRTO(), 1e-9)

	}
}

func newTimerTestAssociation(t *testing.T, cfg Config) *Association {
	t.Helper()
	cfg.applyDefaults()
	assoc := createAssociationFromConfigWithTsn(&cfg, 100)
	t.Cleanup(assoc.closeAllTimers)
	close(assoc.closeWriteLoopCh)
	synctest.Wait()
	assoc.setState(established)
	assoc.inboundTSNLedger.reset(0)
	assoc.setRWND(4096)

	return assoc
}

func TestAssociationRTTSamplesCollapseBackoff(t *testing.T) {
	for _, rtoMax := range []float64{500, 4000} {
		for _, heartbeat := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				assoc := newTimerTestAssociation(t, Config{RTOMax: rtoMax})
				firstTSN := assoc.outboundTSNLedger.nextTSN()
				send := func() {
					assoc.pendingQueue.push(&chunkPayloadData{
						beginningFragment: true, endingFragment: true, userData: []byte("data"),
					})
					packets, _ := assoc.gatherOutbound()
					require.NotEmpty(t, packets)
				}
				send()
				time.Sleep(time.Duration(min(rtoInitial, rtoMax)) * time.Millisecond)
				synctest.Wait()
				assert.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts(), "initial T3 respects RTOMax")
				time.Sleep(time.Duration(min(2*rtoInitial, rtoMax)) * time.Millisecond)
				synctest.Wait()
				assert.InDelta(t, min(4*rtoInitial, rtoMax), assoc.rtoMgr.getRTO(), 1e-9)

				send()
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				assoc.lock.Lock()
				if heartbeat {
					info := make([]byte, 8)
					binary.BigEndian.PutUint64(info, uint64(time.Now().Add(-100*time.Millisecond).UnixNano()))
					assoc.handleHeartbeatAck(&chunkHeartbeatAck{params: []param{&paramHeartbeatInfo{
						heartbeatInformation: info,
					}}})
				} else {
					err := assoc.handleSack(&chunkSelectiveAck{
						cumulativeTSNAck: firstTSN - 1, advertisedReceiverWindowCredit: 4096,
						gapAckBlocks: []gapAckBlock{{start: 2, end: 2}},
					})
					require.NoError(t, err)
				}
				assoc.lock.Unlock()
				assert.InDelta(t, min(defaultRTOMin, rtoMax), assoc.rtoMgr.getRTO(), 1e-9)

				assert.InDelta(t, float64(100), assoc.SRTT(), 1e-9)

				// Neither a heartbeat nor a gap ACK of later DATA restarts T3.
				time.Sleep(time.Duration(min(4*rtoInitial, rtoMax))*time.Millisecond - 100*time.Millisecond)
				synctest.Wait()
				assert.Equal(t, uint64(3), assoc.stats.getNumT3Timeouts())
			})
		}
	}
}
