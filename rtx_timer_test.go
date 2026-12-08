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
		m := newRTOManager(0, 0, 0)
		assert.InDelta(t, rtoInitial, m.rto, 1e-9, "should be rtoInitial")

		assert.InDelta(t, rtoInitial, m.getRTO(), 1e-9, "should be rtoInitial")

		assert.Zero(t, m.srtt, "should be 0")

		assert.Zero(t, m.rttvar, "should be 0")
	})

	t.Run("RTO calculation (small RTT)", func(t *testing.T) {
		var rto float64
		m := newRTOManager(0, 0, 0)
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
		m := newRTOManager(0, 400, 0)
		for range 10 {
			m.setNewRTT(70)
			rto = m.getRTO()
		}
		assert.InDelta(t, float64(400), rto, 1e-9, "should be capped at the custom RTO.Min")

		assert.InDelta(t, rtoInitial, newRTOManager(0, 400, 0).getRTO(), 1e-9, "initial RTO is unchanged")
	})

	t.Run("RTO calculation (large RTT)", func(t *testing.T) {
		var rto float64
		m := newRTOManager(0, 0, 0)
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
	t.Run("calculateNextTimeout tiny starting RTO beyond 30 retries", func(t *testing.T) {
		const tinyRTO = 0.000001 // 1 ns in ms

		assert.InDelta(t, math.Ldexp(tinyRTO, 30), calculateNextTimeout(tinyRTO, 30, defaultRTOMax), 1e-9)
		assert.InDelta(t, math.Ldexp(tinyRTO, 31), calculateNextTimeout(tinyRTO, 31, defaultRTOMax), 1e-9)
		assert.InDelta(t, math.Ldexp(tinyRTO, 35), calculateNextTimeout(tinyRTO, 35, defaultRTOMax), 1e-9)
		assert.InDelta(t, defaultRTOMax, calculateNextTimeout(tinyRTO, 36, defaultRTOMax), 1e-9)
		assert.InDelta(t, defaultRTOMax, calculateNextTimeout(tinyRTO, math.MaxUint, defaultRTOMax), 1e-9)
		assert.InDelta(t, defaultRTOMax, calculateNextTimeout(math.SmallestNonzeroFloat64, math.MaxUint, defaultRTOMax), 1e-9)
	})

	t.Run("reset", func(t *testing.T) {
		m := newRTOManager(0, 0, 0)
		for range 10 {
			m.setNewRTT(200)
		}

		m.reset()
		assert.InDelta(t, rtoInitial, m.getRTO(), 1e-9, "should be rtoInitial")

		assert.Zero(t, m.srtt, "should be 0")

		assert.Zero(t, m.rttvar, "should be 0")
	})

	t.Run("RTO calculation (custom RTO.Min above default RTO.Max)", func(t *testing.T) {
		m := newRTOManager(0, 100000, 0)
		assert.InDelta(t, float64(100000), m.rtoMin, 1e-9)

		assert.InDelta(t, float64(100000), m.rtoMax, 1e-9)

		m.setNewRTT(100)
		assert.InDelta(t, float64(100000), m.getRTO(), 1e-9, "resolved maximum should yield to explicit minimum")
	})

	t.Run("custom RTO.Initial preserved across reset", func(t *testing.T) {
		m := newRTOManager(3000, 0, 0)
		assert.InDelta(t, float64(3000), m.getRTO(), 1e-9, "should start at custom RTO.Initial")

		for range 5 {
			m.setNewRTT(200)
		}
		assert.InDelta(t, float64(1000), m.getRTO(), 1e-9, "should adjust after RTT measurements")

		m.reset()
		assert.InDelta(t, float64(3000), m.getRTO(), 1e-9, "reset should restore custom RTO.Initial")
		assert.Zero(t, m.srtt, "srtt should be 0 after reset")
		assert.Zero(t, m.rttvar, "rttvar should be 0 after reset")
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
			var nCbs atomic.Int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					nCbs.Add(1)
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
			assert.Equal(t, int32(4), nCbs.Load(), "should be called 4 times")
		})
	})

	t.Run("last start wins", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 3
			var nCbs atomic.Int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					nCbs.Add(1)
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
			assert.Equal(t, int32(1), nCbs.Load(), "must be called once")
		})
	})

	t.Run("stop right afeter start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 3
			var nCbs atomic.Int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					nCbs.Add(1)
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
			assert.Equal(t, int32(0), nCbs.Load(), "no callback should be made")
		})
	})

	t.Run("start, stop then start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 1
			var nCbs atomic.Int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					nCbs.Add(1)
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
			assert.Equal(t, int32(1), nCbs.Load(), "must be called once")
		})
	})

	t.Run("start and stop in a tight loop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 2
			var nCbs atomic.Int32
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, _ uint) {
					nCbs.Add(1)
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
			assert.Equal(t, int32(0), nCbs.Load(), "no callback should be made")
		})
	})

	t.Run("timer should stop after rtx failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 4
			var nCbs atomic.Int32
			doneCh := make(chan bool)

			since := time.Now()
			var elapsed float64 // in seconds
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, nRtos uint) {
					assert.Equal(t, timerID, id, "unexpted timer ID: %d", id)
					t.Logf("onRTO: n=%d elapsed=%.03f\n", nRtos, time.Since(since).Seconds())
					nCbs.Add(1)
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
			assert.Equal(t, int32(5), nCbs.Load(), "should be called 5 times")
			assert.Greater(t, elapsed, 0.600, "must have taken more than 600 msec")
			assert.Less(t, elapsed, 0.700, "must fail in less than 700 msec")
		})
	})

	t.Run("timer should not stop if maxRetrans is 0", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			timerID := 4
			maxRtos := uint(6)
			var nCbs atomic.Int32
			doneCh := make(chan bool)

			since := time.Now()
			var elapsed float64 // in seconds
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(id int, nRtos uint) {
					assert.Equal(t, timerID, id, "unexpted timer ID: %d", id)
					elapsed = time.Since(since).Seconds()
					t.Logf("onRTO: n=%d elapsed=%.03f\n", nRtos, elapsed)
					nCbs.Add(1)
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
			assert.Equal(t, int32(6), nCbs.Load(), "should be called 6 times")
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
			var rtoCount atomic.Int32
			timerID := 6
			rt := newRTXTimer(timerID, &testTimerObserver{
				onRTO: func(_ int, _ uint) {
					rtoCount.Add(1)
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
			assert.Equal(t, int32(0), rtoCount.Load(), "RTO should not occur")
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
			rtoMgr := newRTOManager(0, 0, 0)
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
			rtoMgr := newRTOManager(0, 0, 0)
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
			rtoMgr := newRTOManager(0, 0, 0)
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
		m := newRTOManager(0, 0, 0)
		m.srtt = srtt
		m.setNewRTT(srtt)
		assert.InDelta(t, float64(1), m.rttvar, 1e-9)

		assert.InDelta(t, math.Max(defaultRTOMin, srtt+4), m.getRTO(), 1e-9)

	}
}

func newTimerTestAssociation(t *testing.T, cfg Config) *Association {
	t.Helper()

	peer := defaultTestPeer()
	peer.receiveCredit = 4096

	return newEstablishedTestAssociation(t, testAssociationSetup{config: cfg, localTSN: 100, hasLocalTSN: true}, peer)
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
				var sackErr error
				assoc.lock.Lock()
				if heartbeat {
					info := make([]byte, 8)
					binary.BigEndian.PutUint64(info, uint64(time.Now().Add(-100*time.Millisecond).UnixNano()))
					assoc.handleHeartbeatAck(&chunkHeartbeatAck{params: []param{&paramHeartbeatInfo{
						heartbeatInformation: info,
					}}})
				} else {
					sackErr = assoc.handleSack(&chunkSelectiveAck{
						cumulativeTSNAck: firstTSN - 1, advertisedReceiverWindowCredit: 4096,
						gapAckBlocks: []gapAckBlock{{start: 2, end: 2}},
					})
				}
				assoc.lock.Unlock()
				require.NoError(t, sackErr)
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

func TestSetDefaultRTOInitial(t *testing.T) {
	restoreDefault := func(t *testing.T) {
		t.Helper()
		t.Cleanup(func() {
			require.NoError(t, SetDefaultRTOInitial(time.Second))
		})
	}

	t.Run("default is 1000 ms at creation and after reset", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{})
			assert.InDelta(t, float64(1000), assoc.rtoMgr.getRTO(), 1e-9)

			assoc.rtoMgr.setNewRTT(200)
			assoc.rtoMgr.reset()
			assert.InDelta(t, float64(1000), assoc.rtoMgr.getRTO(), 1e-9)
		})
	})

	t.Run("setter controls first timeout and post-reset RTO", func(t *testing.T) {
		restoreDefault(t)
		require.NoError(t, SetDefaultRTOInitial(3*time.Second))

		// Direct newRTOManager(0, ...) stays defensively anchored to 1000 ms, independent of the global default.
		assert.InDelta(t, float64(1000), newRTOManager(0, 0, 0).getRTO(), 1e-9)

		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{})
			assert.InDelta(t, float64(3000), assoc.rtoMgr.getRTO(), 1e-9)

			assoc.pendingQueue.push(&chunkPayloadData{
				beginningFragment: true, endingFragment: true, userData: []byte("data"),
			})
			packets, _ := assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			// Should not fire at the old 1 s default.
			time.Sleep(2999 * time.Millisecond)
			synctest.Wait()
			assert.Equal(t, uint64(0), assoc.stats.getNumT3Timeouts())

			// Fires at 3 s.
			time.Sleep(time.Millisecond)
			synctest.Wait()
			assert.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts())

			// After RTT measurements and reset, RTO returns to 3000 ms.
			for range 5 {
				assoc.rtoMgr.setNewRTT(200)
			}
			assert.InDelta(t, float64(1000), assoc.rtoMgr.getRTO(), 1e-9)

			assoc.rtoMgr.reset()
			assert.InDelta(t, float64(3000), assoc.rtoMgr.getRTO(), 1e-9)
		})
	})

	t.Run("existing association keeps original RTO.Initial across later setter changes and reset", func(t *testing.T) {
		restoreDefault(t)
		require.NoError(t, SetDefaultRTOInitial(2500*time.Millisecond))

		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{})
			assert.InDelta(t, float64(2500), assoc.rtoMgr.getRTO(), 1e-9)

			require.NoError(t, SetDefaultRTOInitial(5*time.Second))
			assert.InDelta(t, float64(2500), assoc.rtoMgr.getRTO(), 1e-9)

			assoc.rtoMgr.setNewRTT(200)
			assoc.rtoMgr.reset()
			assert.InDelta(t, float64(2500), assoc.rtoMgr.getRTO(), 1e-9)
		})
	})

	t.Run("invalid values return sentinel error and leave default unchanged", func(t *testing.T) {
		restoreDefault(t)
		require.NoError(t, SetDefaultRTOInitial(3*time.Second))

		invalidDurations := []struct {
			name string
			d    time.Duration
		}{
			{name: "zero", d: 0},
			{name: "negative 1ns", d: -time.Nanosecond},
			{name: "negative 3s", d: -3 * time.Second},
			{name: "MaxInt64 rounds to 2^63 ns", d: math.MaxInt64},
		}

		for _, tc := range invalidDurations {
			t.Run(tc.name, func(t *testing.T) {
				err := SetDefaultRTOInitial(tc.d)
				require.ErrorIs(t, err, errInvalidRTOInitial)
			})
		}

		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{})
			assert.InDelta(t, float64(3000), assoc.rtoMgr.getRTO(), 1e-9)
		})
	})

	t.Run("value above RTOMax is accepted and timer caps timeout at RTOMax", func(t *testing.T) {
		restoreDefault(t)
		require.NoError(t, SetDefaultRTOInitial(3*time.Second))

		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{RTOMax: 500})
			assert.InDelta(t, float64(3000), assoc.rtoMgr.getRTO(), 1e-9)

			assoc.pendingQueue.push(&chunkPayloadData{
				beginningFragment: true, endingFragment: true, userData: []byte("data"),
			})
			packets, _ := assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			assert.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts())
		})
	})
}

func TestT2ShutdownBackoffTinyRTOInitial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newEstablishedTestAssociation(
			t,
			testAssociationSetup{options: []AssociationOption{WithRTOInitial(0.000001)}},
			defaultTestPeer(),
		)

		assoc.lock.Lock()
		assoc.willSendShutdown = true
		assoc.setState(shutdownSent)
		assoc.lock.Unlock()

		packets, ok := assoc.gatherOutbound()
		require.True(t, ok)
		require.Len(t, packets, 1)
		require.True(t, assoc.t2Shutdown.isRunning())

		// First 31 timeouts take 1 + 2 + ... + 2^30 = 2^31 - 1 ns.
		time.Sleep((1<<31 - 1) * time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, uint(31), assoc.t2Shutdown.retryCount())

		// Timeout 32 (nRtos == 31) must fire after 2^31 ns (~2.147 s), not jump to 60 s.
		time.Sleep((1<<31 - 1) * time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, uint(31), assoc.t2Shutdown.retryCount(), "retry 32 must not fire early")

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, uint(32), assoc.t2Shutdown.retryCount(), "retry 32 must fire at 2^31 ns")

		// Retries 33..36 continue doubling (2^32 + 2^33 + 2^34 + 2^35 = 2^36 - 2^32 ns).
		time.Sleep((1<<36 - 1<<32) * time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, uint(36), assoc.t2Shutdown.retryCount())

		// Retry 37 (nRtos == 36) would double to 2^36 ns (~68.7 s), so it caps at defaultRTOMax (60 s).
		time.Sleep(60*time.Second - time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, uint(36), assoc.t2Shutdown.retryCount(), "retry 37 must respect defaultRTOMax")

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, uint(37), assoc.t2Shutdown.retryCount())
	})
}
