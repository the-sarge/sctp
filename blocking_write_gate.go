// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"context"
	"sync"
)

// blockingWriteGate owns blocking-write mode: whether it is on, whether the
// blocking-write reservation is held, and the wakeup channel blocked writers
// wait on. It runs a blocked writer's wait itself and decides at every exit of
// that wait whether the writer takes the reservation or passes its turn on.
//
// The wakeup channel carries at most one token, which wakes one waiter. A
// writer holds a turn when its last wakeup was a token taken from the channel
// that is still the live one. Closing and replacing the channel wakes every
// waiter without giving any of them a turn.
//
// Every operation is called with lock held. The zero value is a disabled gate
// that never waits and never touches its lock or channel.
type blockingWriteGate struct {
	lock     sync.Locker
	enabled  bool
	reserved bool
	wakeup   chan struct{}
}

// newBlockingWriteGate returns a gate that waits on lock, the association
// lock, when enabled is true.
func newBlockingWriteGate(lock sync.Locker, enabled bool) blockingWriteGate {
	gate := blockingWriteGate{lock: lock, enabled: enabled}
	if enabled {
		gate.wakeup = make(chan struct{}, 1)
	}

	return gate
}

// enter runs one write through the gate. On each pass it calls validate; on
// an error it returns the error. If the gate is disabled or the reservation is
// free it calls admit exactly once and returns: when admit reports that the
// write entered the send backlog the gate takes the reservation. Otherwise it
// releases lock and waits for a wakeup or for ctx to end, then validates
// again. ctx is consulted only while waiting. A writer that leaves without
// taking the reservation passes on any turn it holds.
//
// held reports whether lock is held on return. Every return holds it except
// one: when ctx ends during a wait, enter returns context.Cause(ctx) without
// taking lock again, so the write's deadline never waits for another holder
// of the association lock. validate and admit run with lock held and must not
// release it; admit runs in the same lock hold as the validation before it.
func (g *blockingWriteGate) enter(
	ctx context.Context,
	validate func() error,
	admit func() (queued bool),
) (held bool, err error) {
	turn := false
	for {
		if refusal := validate(); refusal != nil {
			g.passTurn(turn)

			return true, refusal
		}
		if !g.enabled || !g.reserved {
			if admit() {
				g.reserved = g.enabled
			} else {
				g.passTurn(turn)
			}

			return true, nil
		}

		waitedOn := g.wakeup
		g.lock.Unlock()
		select {
		case <-ctx.Done():
			// Waiting, so this writer holds no turn and has consumed nothing.
			return false, context.Cause(ctx)
		case _, token := <-waitedOn:
			g.lock.Lock()
			// A close, or a token from a channel retired since, is no turn.
			turn = token && waitedOn == g.wakeup
		}
	}
}

// passTurn hands a turn this writer holds, and will not use, to another
// waiter when the reservation is free.
func (g *blockingWriteGate) passTurn(turn bool) {
	if !turn || g.reserved {
		return
	}
	g.signal()
}

// backlogDrained reports that the send backlog emptied. If the reservation is
// held, it is freed and one waiter is woken.
func (g *blockingWriteGate) backlogDrained() {
	if !g.reserved {
		return
	}
	g.reserved = false
	g.signal()
}

// backlogRefilled reports that DATA entered the send backlog without a
// writer. It takes the reservation and wakes no waiter.
func (g *blockingWriteGate) backlogRefilled() {
	if g.enabled {
		g.reserved = true
	}
}

// writesInvalidated reports that every earlier validation of a write is void.
// It frees the reservation and wakes every waiter.
func (g *blockingWriteGate) writesInvalidated() {
	if !g.enabled {
		return
	}
	g.reserved = false
	close(g.wakeup)
	g.wakeup = make(chan struct{}, 1)
}

// signal makes one token available without blocking.
func (g *blockingWriteGate) signal() {
	select {
	case g.wakeup <- struct{}{}:
	default:
	}
}
