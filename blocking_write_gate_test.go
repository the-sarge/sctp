// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

package sctp

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	errGateRefused = errors.New("write refused")
	errGateCause   = errors.New("write deadline")
)

// countingLocker is the gate's lock in these tests. It counts Lock calls so a
// test can show that a return took no lock. afterUnlock, set under mu, runs
// once on the goroutine that next unlocks, after the unlock.
type countingLocker struct {
	mu          sync.Mutex
	locks       atomic.Int64
	afterUnlock func()
}

func (l *countingLocker) Lock() {
	l.locks.Add(1)
	l.mu.Lock()
}

func (l *countingLocker) Unlock() {
	hook := l.afterUnlock
	l.afterUnlock = nil
	l.mu.Unlock()
	if hook != nil {
		hook()
	}
}

type gateResult struct {
	held bool
	err  error
}

// gateWriter is a scripted writer. Its callbacks run under the gate's lock, so
// the test changes refuse and park, and reads the counts, under that lock.
type gateWriter struct {
	refuse      error
	park        bool
	validations int
	admissions  int

	result chan gateResult
	got    *gateResult
}

func (w *gateWriter) validate() error {
	w.validations++

	return w.refuse
}

func (w *gateWriter) admit() bool {
	w.admissions++

	return !w.park
}

// returned reports the writer's result once it has left enter.
func (w *gateWriter) returned() (gateResult, bool) {
	if w.got != nil {
		return *w.got, true
	}
	select {
	case r := <-w.result:
		w.got = &r

		return r, true
	default:
		return gateResult{}, false
	}
}

// liveContext returns a context that never ends. Writers wait on it, so a
// writer left waiting at the end of a row deadlocks the bubble instead of
// leaving when the test's own context is canceled at cleanup.
func liveContext(t *testing.T) context.Context {
	t.Helper()

	return context.WithoutCancel(t.Context())
}

func requireWaiting(t *testing.T, w *gateWriter) {
	t.Helper()

	r, done := w.returned()
	require.False(t, done, "writer returned %+v; want it still waiting", r)
}

func requireReturned(t *testing.T, w *gateWriter) gateResult {
	t.Helper()

	r, done := w.returned()
	require.True(t, done, "writer is still waiting")

	return r
}

type gateHarness struct {
	t    *testing.T
	lock *countingLocker
	gate *blockingWriteGate
}

func newGateHarness(t *testing.T) *gateHarness {
	t.Helper()

	lock := &countingLocker{}
	gate := newBlockingWriteGate(lock, true)

	return &gateHarness{t: t, lock: lock, gate: &gate}
}

// enter runs one write as sendPayloadData does: lock, enter, unlock if held.
func (h *gateHarness) enter(ctx context.Context, w *gateWriter) gateResult {
	h.lock.Lock()
	held, err := h.gate.enter(ctx, w.validate, w.admit)
	if held {
		h.lock.Unlock()
	}

	return gateResult{held: held, err: err}
}

// start runs one write on its own goroutine and returns when that write has
// returned or is durably blocked.
func (h *gateHarness) start(ctx context.Context) *gateWriter {
	return h.startWriter(ctx, &gateWriter{})
}

// startWriter is start for a writer the test has already scripted.
func (h *gateHarness) startWriter(ctx context.Context, w *gateWriter) *gateWriter {
	w.result = make(chan gateResult, 1)
	go func() { w.result <- h.enter(ctx, w) }()
	synctest.Wait()

	return w
}

// locked runs f under the gate's lock, as the association reports events.
func (h *gateHarness) locked(f func()) {
	h.lock.Lock()
	defer h.lock.Unlock()
	f()
}

// admitHolder admits a write that takes the free reservation.
func (h *gateHarness) admitHolder() {
	h.t.Helper()

	require.Equal(h.t, gateResult{held: true}, h.enter(liveContext(h.t), &gateWriter{}))
	h.locked(func() { require.True(h.t, h.gate.reserved) })
}

// counts reads a writer's callback counts under the gate's lock.
func (h *gateHarness) counts(w *gateWriter) (validations, admissions int) {
	h.lock.Lock()
	defer h.lock.Unlock()

	return w.validations, w.admissions
}

// oneReturned requires that exactly one of a and b has returned.
func oneReturned(t *testing.T, a, b *gateWriter) (returned, waiting *gateWriter) {
	t.Helper()

	_, aDone := a.returned()
	_, bDone := b.returned()
	require.NotEqual(t, aDone, bDone, "want exactly one writer to return")
	if aDone {
		return a, b
	}

	return b, a
}

//nolint:maintidx // One table of gate rows, each an independent schedule.
func TestBlockingWriteGate(t *testing.T) {
	t.Run("disabled and zero value", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			lock := &countingLocker{}
			disabled := newBlockingWriteGate(lock, false)
			done, cancel := context.WithCancelCause(liveContext(t))
			cancel(errGateCause)

			// A disabled gate never touches its lock, so the test holds none.
			for name, gate := range map[string]*blockingWriteGate{"zero value": {}, "disabled": &disabled} {
				for _, ctx := range []context.Context{liveContext(t), done} {
					// A second write would wait if the first had taken a reservation.
					for range 2 {
						w := &gateWriter{}
						held, err := gate.enter(ctx, w.validate, w.admit)
						require.True(t, held, name)
						require.NoError(t, err, name)
						require.Equal(t, 1, w.validations, name)
						require.Equal(t, 1, w.admissions, name)
					}
				}

				gate.backlogRefilled()
				w := &gateWriter{}
				held, err := gate.enter(liveContext(t), w.validate, w.admit)
				require.True(t, held, name)
				require.NoError(t, err, name)

				gate.backlogDrained()
				gate.writesInvalidated()

				refused := &gateWriter{refuse: errGateRefused}
				held, err = gate.enter(liveContext(t), refused.validate, refused.admit)
				require.True(t, held, name)
				require.ErrorIs(t, err, errGateRefused, name)
				require.Zero(t, refused.admissions, name)

				parked := &gateWriter{park: true}
				held, err = gate.enter(liveContext(t), parked.validate, parked.admit)
				require.True(t, held, name)
				require.NoError(t, err, name)
				require.Equal(t, 1, parked.admissions, name)

				assert.False(t, gate.reserved, name)
				assert.Nil(t, gate.wakeup, name)
			}
			assert.Zero(t, lock.locks.Load(), "a disabled gate touched its lock")
		})
	})

	t.Run("one drain admits one waiter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)

			// A drain with the reservation free makes no token.
			h.locked(h.gate.backlogDrained)
			h.locked(func() {
				require.False(t, h.gate.reserved)
				require.Empty(t, h.gate.wakeup)
			})

			h.admitHolder()
			b := h.start(liveContext(t))
			c := h.start(liveContext(t))
			requireWaiting(t, b)
			requireWaiting(t, c)

			h.locked(h.gate.backlogDrained)
			synctest.Wait()
			admitted, waiting := oneReturned(t, b, c)
			require.Equal(t, gateResult{held: true}, requireReturned(t, admitted))
			validations, admissions := h.counts(admitted)
			require.Equal(t, 2, validations)
			require.Equal(t, 1, admissions)
			h.locked(func() { require.True(t, h.gate.reserved) })

			h.locked(h.gate.backlogDrained)
			synctest.Wait()
			require.Equal(t, gateResult{held: true}, requireReturned(t, waiting))
			h.locked(func() { require.True(t, h.gate.reserved) })
		})
	})

	t.Run("refused before waiting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			b := h.start(liveContext(t))

			refused := &gateWriter{refuse: errGateRefused}
			require.Equal(t, gateResult{held: true, err: errGateRefused}, h.enter(liveContext(t), refused))
			synctest.Wait()
			requireWaiting(t, b)
			h.locked(func() {
				require.Equal(t, 1, refused.validations)
				require.Zero(t, refused.admissions)
				require.True(t, h.gate.reserved, "a refusal released the reservation")
				require.Empty(t, h.gate.wakeup, "a refusal made a token")
				require.Equal(t, 1, b.validations, "a refusal woke a waiter")
			})

			h.locked(h.gate.backlogDrained)
			synctest.Wait()
			require.Equal(t, gateResult{held: true}, requireReturned(t, b))
		})
	})

	t.Run("refused waiters pass the turn on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			waiters := []*gateWriter{h.start(liveContext(t)), h.start(liveContext(t)), h.start(liveContext(t))}

			h.locked(func() {
				for _, w := range waiters {
					w.refuse = errGateRefused
				}
				h.gate.backlogDrained()
			})
			synctest.Wait()

			for _, w := range waiters {
				require.Equal(t, gateResult{held: true, err: errGateRefused}, requireReturned(t, w))
				validations, admissions := h.counts(w)
				require.Equal(t, 2, validations)
				require.Zero(t, admissions)
			}
			h.locked(func() { require.False(t, h.gate.reserved) })
		})
	})

	t.Run("parked waiters pass the turn on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			waiters := []*gateWriter{h.start(liveContext(t)), h.start(liveContext(t)), h.start(liveContext(t))}

			h.locked(func() {
				for _, w := range waiters {
					w.park = true
				}
				h.gate.backlogDrained()
			})
			synctest.Wait()

			for _, w := range waiters {
				require.Equal(t, gateResult{held: true}, requireReturned(t, w))
				validations, admissions := h.counts(w)
				require.Equal(t, 2, validations)
				require.Equal(t, 1, admissions)
			}
			h.locked(func() { require.False(t, h.gate.reserved, "a parked write took the reservation") })
		})
	})

	t.Run("refill while a woken waiter is in flight", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			b := h.start(liveContext(t))

			// A refill wakes no waiter and makes no token.
			h.locked(h.gate.backlogRefilled)
			synctest.Wait()
			requireWaiting(t, b)
			h.locked(func() {
				require.Equal(t, 1, b.validations, "a refill woke a waiter")
				require.Empty(t, h.gate.wakeup, "a refill made a token")
				require.True(t, h.gate.reserved)
			})

			// The reservation is taken again before the woken waiter takes its turn.
			h.locked(func() {
				h.gate.backlogDrained()
				h.gate.backlogRefilled()
			})
			synctest.Wait()
			requireWaiting(t, b)
			h.locked(func() {
				require.Equal(t, 2, b.validations)
				require.Zero(t, b.admissions)
				require.Empty(t, h.gate.wakeup, "a waiter that found the reservation held passed a token on")
				require.True(t, h.gate.reserved)
			})

			// The next drain admits it.
			h.locked(h.gate.backlogDrained)
			synctest.Wait()
			require.Equal(t, gateResult{held: true}, requireReturned(t, b))
			h.locked(func() { require.True(t, h.gate.reserved) })

			// A woken waiter that finds the reservation taken again and is then
			// refused holds a turn, but passes nothing on while the reservation
			// is held.
			c := h.start(liveContext(t))
			h.locked(func() {
				c.refuse = errGateRefused
				h.gate.backlogDrained()
				h.gate.backlogRefilled()
			})
			synctest.Wait()
			require.Equal(t, gateResult{held: true, err: errGateRefused}, requireReturned(t, c))
			h.locked(func() {
				require.Equal(t, 2, c.validations)
				require.True(t, h.gate.reserved)
				require.Empty(t, h.gate.wakeup, "a refused waiter passed a token on while the reservation was held")
			})
		})
	})

	t.Run("invalidation wakes every waiter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			waiters := []*gateWriter{h.start(liveContext(t)), h.start(liveContext(t)), h.start(liveContext(t))}

			var old chan struct{}
			h.locked(func() {
				old = h.gate.wakeup
				for _, w := range waiters {
					w.refuse = errGateRefused
				}
				h.gate.writesInvalidated()
			})
			synctest.Wait()

			for _, w := range waiters {
				require.Equal(t, gateResult{held: true, err: errGateRefused}, requireReturned(t, w))
			}
			h.locked(func() {
				require.False(t, h.gate.reserved)
				require.NotEqual(t, old, h.gate.wakeup, "the wakeup channel was not replaced")
				require.Empty(t, h.gate.wakeup, "a waiter woken by the close passed a token on")
			})
			_, open := <-old
			require.False(t, open, "the old wakeup channel was not closed")
		})
	})

	t.Run("invalidation retires a pending token", func(t *testing.T) {
		// The token is still buffered when the channel is retired: the drain
		// and the invalidation run after the waiter releases the lock and
		// before it selects, so it receives the buffered token from a closed,
		// retired channel.
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			var (
				old      chan struct{}
				buffered int
			)
			b := &gateWriter{}
			h.lock.mu.Lock()
			h.lock.afterUnlock = func() {
				h.locked(func() {
					old = h.gate.wakeup
					h.gate.backlogDrained()
					buffered = len(old)
					b.refuse = errGateRefused
					h.gate.writesInvalidated()
				})
			}
			h.lock.mu.Unlock()
			h.startWriter(liveContext(t), b)

			require.Equal(t, gateResult{held: true, err: errGateRefused}, requireReturned(t, b))
			require.Equal(t, 1, buffered, "the drain's token was not buffered")
			h.locked(func() {
				require.Equal(t, 2, b.validations)
				require.False(t, h.gate.reserved)
				require.NotEqual(t, old, h.gate.wakeup, "the wakeup channel was not replaced")
				require.Empty(t, h.gate.wakeup, "a token from the retired channel was passed to the live one")
			})
		})

		// The token has already reached a waiter, which is waiting for the
		// lock, when the channel is retired.
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			b := h.start(liveContext(t))
			c := h.start(liveContext(t))

			// The drain's token reaches one waiter before the channel is retired.
			h.locked(func() {
				b.refuse = errGateRefused
				c.refuse = errGateRefused
				h.gate.backlogDrained()
				h.gate.writesInvalidated()
			})
			synctest.Wait()

			require.Equal(t, gateResult{held: true, err: errGateRefused}, requireReturned(t, b))
			require.Equal(t, gateResult{held: true, err: errGateRefused}, requireReturned(t, c))
			h.locked(func() {
				require.False(t, h.gate.reserved)
				require.Empty(t, h.gate.wakeup, "a token from the retired channel was passed to the live one")
			})
		})
	})

	t.Run("cancellation while waiting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			h.admitHolder()
			ctx, cancel := context.WithCancelCause(liveContext(t))
			b := h.start(ctx)
			requireWaiting(t, b)

			// Do not hold the lock across Wait: a gate that took it again would
			// then block on a mutex, which synctest does not treat as durable.
			locks := h.lock.locks.Load()
			cancel(errGateCause)
			synctest.Wait()
			r := requireReturned(t, b)
			require.Equal(t, locks, h.lock.locks.Load(), "the context exit took the lock")
			require.False(t, r.held)
			require.ErrorIs(t, r.err, errGateCause)

			h.locked(func() {
				require.Equal(t, 1, b.validations)
				require.Zero(t, b.admissions)
				require.True(t, h.gate.reserved)
				require.Empty(t, h.gate.wakeup)
			})
		})
	})

	t.Run("cancellation racing a token", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var canceled, admitted int
			// The drain and the cancellation both happen after the waiter
			// releases the lock and before it selects, so select sees both
			// cases ready and picks one pseudo-randomly. Each run asserts the
			// same disjunction.
			for range 64 {
				h := newGateHarness(t)
				h.admitHolder()
				ctx, cancel := context.WithCancelCause(liveContext(t))
				h.lock.mu.Lock()
				h.lock.afterUnlock = func() {
					h.locked(h.gate.backlogDrained)
					cancel(errGateCause)
				}
				h.lock.mu.Unlock()
				b := h.start(ctx)

				r := requireReturned(t, b)
				validations, admissions := h.counts(b)
				h.locked(func() {
					if r.err != nil {
						// The context won: the token is left for another waiter.
						require.False(t, r.held)
						require.ErrorIs(t, r.err, errGateCause)
						require.Equal(t, 1, validations)
						require.Zero(t, admissions)
						require.False(t, h.gate.reserved)
						require.Len(t, h.gate.wakeup, 1, "the context ended the wait and the token was lost")
						canceled++
					} else {
						// The token won: the writer took the free reservation.
						require.True(t, r.held)
						require.Equal(t, 2, validations)
						require.Equal(t, 1, admissions)
						require.True(t, h.gate.reserved)
						require.Empty(t, h.gate.wakeup)
						admitted++
					}
				})
			}
			t.Logf("context: %d, token: %d", canceled, admitted)
		})
	})

	t.Run("a done context matters only while waiting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newGateHarness(t)
			done, cancel := context.WithCancelCause(liveContext(t))
			cancel(errGateCause)

			// The reservation is free: the write is admitted without waiting.
			first := &gateWriter{}
			require.Equal(t, gateResult{held: true}, h.enter(done, first))
			h.locked(func() { require.True(t, h.gate.reserved) })

			// A refusal is decided before any wait, so it wins over the deadline.
			refused := &gateWriter{refuse: errGateRefused}
			require.Equal(t, gateResult{held: true, err: errGateRefused}, h.enter(done, refused))

			// A write that has to wait ends with the cause and takes no lock again.
			late := &gateWriter{}
			locks := h.lock.locks.Load()
			r := h.enter(done, late)
			require.False(t, r.held)
			require.ErrorIs(t, r.err, errGateCause)
			require.Equal(t, locks+1, h.lock.locks.Load(), "the context exit took the lock")
			h.locked(func() {
				require.Equal(t, 1, late.validations)
				require.Zero(t, late.admissions)
				require.True(t, h.gate.reserved)
			})
		})
	})
}
