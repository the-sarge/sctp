// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// RTO.Initial in msec.
	rtoInitial float64 = 1.0 * 1000

	// RTO.Min in msec.
	defaultRTOMin float64 = 1.0 * 1000

	// RTO.Max in msec.
	defaultRTOMax float64 = 60.0 * 1000

	// RTO.Alpha.
	rtoAlpha float64 = 0.125

	// RTO.Beta.
	rtoBeta float64 = 0.25

	// Max.Init.Retransmits.
	maxInitRetrans uint = 8

	noMaxRetrans uint = 0

	// maxRTODurationNS is 2^63 as an exact float64; any nanosecond value below
	// this bound fits in time.Duration (int64) without overflow.
	maxRTODurationNS float64 = 1 << 63
)

// defaultRTOInitialBits holds math.Float64bits of the package-default RTO.Initial
// in milliseconds. Zero means unset (use the built-in 1000 ms rtoInitial constant);
// SetDefaultRTOInitial validates inputs with isValidRTOBound, which requires at least
// 1 ns, so neither +0.0 nor -0.0 is ever stored here.
var defaultRTOInitialBits atomic.Uint64

func defaultRTOInitial() float64 {
	if bits := defaultRTOInitialBits.Load(); bits != 0 {
		return math.Float64frombits(bits)
	}

	return rtoInitial
}

// SetDefaultRTOInitial sets the package-level default RTO.Initial used by
// associations created after this call (default 1 s).
//
// It is safe to call concurrently with association creation. Each association
// records its RTO.Initial when created and restores that value on peer restart;
// already-created associations are unaffected by later calls. Per-association
// WithRTOInitial overrides this default.
//
// RTO.Initial applies wherever the starting RTO applies, including the T1-init
// and T1-cookie handshake timers, so a higher value also slows retransmission
// of a lost INIT. A value above RTO.Max is not rejected; each retransmission
// timer caps armed timeouts at RTO.Max.
//
// The duration must be positive and convert to a millisecond float64
// representable as a positive time.Duration (at least 1 ns and below 2^63 ns).
// On error, SetDefaultRTOInitial leaves the current default unchanged.
func SetDefaultRTOInitial(d time.Duration) error {
	ms := float64(d) / float64(time.Millisecond)
	if !isValidRTOBound(ms) {
		return errInvalidRTOInitial
	}
	defaultRTOInitialBits.Store(math.Float64bits(ms))

	return nil
}

// isValidRTOBound reports whether ms (in milliseconds) is finite and scales
// to a positive, representable time.Duration in [1 ns, 2^63 ns).
func isValidRTOBound(ms float64) bool {
	if math.IsNaN(ms) || math.IsInf(ms, 0) {
		return false
	}
	ns := ms * float64(time.Millisecond)

	return ns >= 1 && ns < maxRTODurationNS
}

// resolveRTOBounds resolves an optional (rtoMin, rtoMax) millisecond pair.
// Zero marks an omitted bound, which yields to the explicit bound so the
// resolved pair stays ordered when a single bound lies beyond the other's default.
func resolveRTOBounds(rtoMin, rtoMax float64) (float64, float64) {
	switch {
	case rtoMin == 0 && rtoMax == 0:
		return defaultRTOMin, defaultRTOMax
	case rtoMin == 0:
		return math.Min(defaultRTOMin, rtoMax), rtoMax
	case rtoMax == 0:
		return rtoMin, math.Max(defaultRTOMax, rtoMin)
	default:
		return rtoMin, rtoMax
	}
}

// rtoManager manages Rtx timeout values.
// This is an implementation of RFC 9260 sec 6.3.1.
type rtoManager struct {
	srtt       float64
	rttvar     float64
	rto        float64
	rtoInitial float64
	noUpdate   bool
	mutex      sync.RWMutex
	rtoMin     float64
	rtoMax     float64
}

// newRTOManager creates a new rtoManager. Zero values select the defaults,
// with an omitted bound yielding to an explicit bound when necessary.
func newRTOManager(initial, rtoMin, rtoMax float64) *rtoManager {
	if initial == 0 {
		initial = rtoInitial
	}
	resolvedMin, resolvedMax := resolveRTOBounds(rtoMin, rtoMax)

	return &rtoManager{
		rto:        initial,
		rtoInitial: initial,
		rtoMin:     resolvedMin,
		rtoMax:     resolvedMax,
	}
}

// setNewRTT takes a newly measured RTT then adjust the RTO in msec.
func (m *rtoManager) setNewRTT(rtt float64) float64 {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.noUpdate {
		return m.srtt
	}

	if m.srtt == 0 {
		// First measurement
		m.srtt = rtt
		m.rttvar = rtt / 2
	} else {
		// Subsequent rtt measurement
		m.rttvar = (1-rtoBeta)*m.rttvar + rtoBeta*math.Abs(m.srtt-rtt)
		m.srtt = (1-rtoAlpha)*m.srtt + rtoAlpha*rtt
	}
	// RFC 9260 section 6.3.1 G1, with clock granularity of 1 ms.
	if m.rttvar == 0 {
		m.rttvar = 1
	}
	m.rto = math.Min(math.Max(m.srtt+4*m.rttvar, m.rtoMin), m.rtoMax)

	return m.srtt
}

// getRTO simply returns the current RTO in msec.
func (m *rtoManager) getRTO() float64 {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	return m.rto
}

// backoff retains T3 expiration backoff until a fresh RTT measurement or reset.
func (m *rtoManager) backoff() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	m.rto = math.Min(2*m.rto, m.rtoMax)
}

// reset resets the RTO variables to the initial values.
func (m *rtoManager) reset() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.noUpdate {
		return
	}

	m.srtt = 0
	m.rttvar = 0
	m.rto = m.rtoInitial
}

// set RTO value for testing.
func (m *rtoManager) setRTO(rto float64, noUpdate bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	m.rto = rto
	m.noUpdate = noUpdate
}

// rtxTimerObserver is the interface to a timer observer.
// Callbacks run with the timer's lock held and the timer mutex released.
// NOTE: Observers MUST NOT call start() or stop() method on rtxTimer
// from within these callbacks.
type rtxTimerObserver interface {
	onRetransmissionTimeout(timerID int, n uint)
	onRetransmissionFailure(timerID int)
}

type rtxTimerState uint8

const (
	rtxTimerStopped rtxTimerState = iota
	rtxTimerStarted
	rtxTimerClosed
)

// rtxTimer implements retransmission timing according to RFC 9260 section 6.3.
type rtxTimer struct {
	timer      *time.Timer
	observer   rtxTimerObserver
	lock       sync.Locker
	id         int
	maxRetrans uint
	rtoMax     float64
	rtoMgr     *rtoManager // T3 shares the destination RTO, including backoff.
	mutex      sync.Mutex
	rto        float64
	nRtos      uint
	state      rtxTimerState
	pending    uint64
}

// newRTXTimer creates a new retransmission timer.
// if maxRetrans is set to 0, it will keep retransmitting until stop() is called.
// (it will never make onRetransmissionFailure() callback.
func newRTXTimer(id int, observer rtxTimerObserver, lock sync.Locker, maxRetrans uint,
	rtoMax float64,
) *rtxTimer {
	timer := rtxTimer{
		id:         id,
		observer:   observer,
		lock:       lock,
		maxRetrans: maxRetrans,
		rtoMax:     rtoMax,
	}
	if timer.rtoMax == 0 {
		timer.rtoMax = defaultRTOMax
	}
	timer.timer = time.AfterFunc(math.MaxInt64, timer.timeout)
	timer.timer.Stop()

	return &timer
}

func (t *rtxTimer) calculateNextTimeout() time.Duration {
	rto, nRtos := t.rto, t.nRtos
	if t.rtoMgr != nil {
		rto, nRtos = t.rtoMgr.getRTO(), 0
	}

	return time.Duration(calculateNextTimeout(rto, nRtos, t.rtoMax) * float64(time.Millisecond))
}

func (t *rtxTimer) timeout() {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.mutex.Lock()
	if t.pending--; t.pending == 0 && t.state == rtxTimerStarted {
		if t.nRtos++; t.maxRetrans == 0 || t.nRtos <= t.maxRetrans {
			if t.rtoMgr != nil {
				t.rtoMgr.backoff()
			}
			t.timer.Reset(t.calculateNextTimeout())
			t.pending++
			nRtos := t.nRtos
			t.mutex.Unlock()
			t.observer.onRetransmissionTimeout(t.id, nRtos)

			return
		}
		t.state = rtxTimerStopped
		t.mutex.Unlock()
		t.observer.onRetransmissionFailure(t.id)

		return
	}
	t.mutex.Unlock()
}

// start starts the timer.
func (t *rtxTimer) start(rto float64) bool {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	// this timer is already closed or aleady running
	if t.state != rtxTimerStopped {
		return false
	}

	// Note: rto value is intentionally not capped by RTO.Min to allow
	// fast timeout for the tests. Non-test code should pass in the
	// rto generated by rtoManager getRTO() method which caps the
	// value at RTO.Min or at RTO.Max.
	t.rto = rto
	t.nRtos = 0
	t.state = rtxTimerStarted
	t.pending++
	t.timer.Reset(t.calculateNextTimeout())

	return true
}

// stop stops the timer.
func (t *rtxTimer) stop() {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	if t.state == rtxTimerStarted {
		if t.timer.Stop() {
			t.pending--
		}
		t.state = rtxTimerStopped
	}
}

// closes the timer. this is similar to stop() but subsequent start() call
// will fail (the timer is no longer usable).
func (t *rtxTimer) close() {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	if t.state == rtxTimerStarted && t.timer.Stop() {
		t.pending--
	}
	t.state = rtxTimerClosed
}

// isRunning tests if the timer is running.
// Debug purpose only.
func (t *rtxTimer) isRunning() bool {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	return t.state == rtxTimerStarted
}

func calculateNextTimeout(rto float64, nRtos uint, rtoMax float64) float64 {
	// RFC 9260 section 6.3.3 E2: double RTO, bounded by RTO.Max.
	// Every positive float64 (>= 2^-1074) overflows to +Inf by exponent 2098
	// (2^1024), so clamping the shift avoids uint-to-int overflow on all platforms.
	const maxBackoffShift = 2098
	exp := maxBackoffShift
	if nRtos < maxBackoffShift {
		exp = int(nRtos)
	}

	return math.Min(math.Ldexp(rto, exp), rtoMax)
}
