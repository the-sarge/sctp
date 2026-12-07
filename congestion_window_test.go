// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCongestionWindow(t *testing.T) {
	const testMTU uint32 = 1200

	t.Run("minCwnd floor applies on construction and every change", func(t *testing.T) {
		const minFloor uint32 = 6000
		cw := newCongestionWindow(minFloor, 0, initialCongestionWindow(testMTU))
		assert.Equal(t, minFloor, cw.window(), "constructor must apply minCwnd floor")

		cw.reset(testMTU, 65536)
		assert.Equal(t, minFloor, cw.window(), "reset must apply minCwnd floor")
		assert.Equal(t, uint32(65536), cw.slowStartThreshold())

		entered := cw.onLoss(105, testMTU)
		assert.True(t, entered)
		assert.Equal(t, 4*testMTU, cw.slowStartThreshold())
		assert.Equal(t, minFloor, cw.window(), "onLoss must apply minCwnd floor")

		ended := cw.onRTO(testMTU)
		assert.True(t, ended)
		assert.Equal(t, 4*testMTU, cw.slowStartThreshold())
		assert.Equal(t, minFloor, cw.window(), "onRTO must apply minCwnd floor")

		cw.onAckAdvanced(100, 101, 500, testMTU, true)
		assert.Equal(t, minFloor, cw.window(), "onAckAdvanced must keep minCwnd floor")
	})

	t.Run("slow start growth is gated by Fast Recovery and pending backlog", func(t *testing.T) {
		cw := newCongestionWindow(0, 0, initialCongestionWindow(testMTU))
		cw.reset(testMTU, 65536)
		initial := cw.window()
		require.Equal(t, uint32(4380), initial)

		// No pending backlog prevents slow-start growth.
		ended := cw.onAckAdvanced(100, 101, 1000, testMTU, false)
		assert.False(t, ended)
		assert.Equal(t, initial, cw.window())

		// With backlog pending, slow start adds min(bytesAcked, cwnd).
		ended = cw.onAckAdvanced(101, 102, 1000, testMTU, true)
		assert.False(t, ended)
		assert.Equal(t, initial+1000, cw.window())

		// bytesAcked larger than cwnd is capped at cwnd.
		beforeCap := cw.window()
		ended = cw.onAckAdvanced(102, 105, beforeCap+5000, testMTU, true)
		assert.False(t, ended)
		assert.Equal(t, 2*beforeCap, cw.window())

		// Fast Recovery suppresses slow-start growth while active.
		require.True(t, cw.onLoss(110, testMTU))
		cwndInFR := cw.window()
		ended = cw.onAckAdvanced(105, 109, 2000, testMTU, true)
		assert.False(t, ended)
		assert.True(t, cw.inFastRecovery())
		assert.Equal(t, cwndInFR, cw.window())
	})

	t.Run("congestion avoidance accumulates partial_bytes_acked and steps by max(MTU, CwndCAStep)", func(t *testing.T) {
		const caStep uint32 = 2800
		cw := newCongestionWindow(0, caStep, initialCongestionWindow(testMTU))
		// Peer credit smaller than initial cwnd (4380) places controller in congestion avoidance.
		cw.reset(testMTU, 2000)
		require.Greater(t, cw.window(), cw.slowStartThreshold())

		// Accumulates below cwnd without growing.
		cw.onAckAdvanced(1, 2, 3000, testMTU, true)
		assert.Equal(t, uint32(4380), cw.window())
		assert.Equal(t, uint32(3000), cw.partialBytesAcked)

		// Reaches cwnd without backlog pending: does not grow yet, keeps accumulated bytes.
		cw.onAckAdvanced(2, 3, 2000, testMTU, false)
		assert.Equal(t, uint32(4380), cw.window())
		assert.Equal(t, uint32(5000), cw.partialBytesAcked)

		// Backlog pending triggers growth by max(MTU, CwndCAStep) = 2800 and subtracts cwnd.
		cw.onAckAdvanced(3, 4, 0, testMTU, true)
		assert.Equal(t, 4380+caStep, cw.window())
		assert.Equal(t, uint32(5000-4380), cw.partialBytesAcked)

		// When CwndCAStep is below MTU, growth steps by MTU.
		smallStep := newCongestionWindow(0, 400, initialCongestionWindow(testMTU))
		smallStep.reset(testMTU, 2000)
		smallStep.onAckAdvanced(1, 2, 4380, testMTU, true)
		assert.Equal(t, 4380+testMTU, smallStep.window())
		assert.Zero(t, smallStep.partialBytesAcked)
	})

	t.Run("onLoss enters Fast Recovery once and ignores repeated loss while active", func(t *testing.T) {
		cw := newCongestionWindow(0, 0, 20*testMTU)
		cw.onAckAdvanced(1, 2, 500, testMTU, false)
		require.Equal(t, uint32(500), cw.partialBytesAcked)

		entered := cw.onLoss(200, testMTU)
		assert.True(t, entered)
		assert.True(t, cw.inFastRecovery())
		assert.Equal(t, uint32(200), cw.exitPoint())
		assert.Equal(t, 10*testMTU, cw.slowStartThreshold())
		assert.Equal(t, 10*testMTU, cw.window())
		assert.Zero(t, cw.partialBytesAcked)

		// Second loss while already in Fast Recovery must make no change.
		entered = cw.onLoss(250, testMTU)
		assert.False(t, entered)
		assert.True(t, cw.inFastRecovery())
		assert.Equal(t, uint32(200), cw.exitPoint())
		assert.Equal(t, 10*testMTU, cw.slowStartThreshold())
		assert.Equal(t, 10*testMTU, cw.window())
	})

	t.Run("onAckAdvanced exits Fast Recovery only when exit point lies in (prevCumAck, newCumAck] including wrap", func(t *testing.T) {
		// Ordinary TSNs: exit at exact exit point and grow on the same call.
		cw := newCongestionWindow(0, 0, 12*testMTU)
		require.True(t, cw.onLoss(101, testMTU))
		cwndInFR := cw.window()

		// Below exit point does not exit.
		assert.False(t, cw.onAckAdvanced(99, 100, 100, testMTU, true))
		assert.True(t, cw.inFastRecovery())
		assert.Equal(t, uint32(101), cw.exitPoint())
		assert.Equal(t, cwndInFR, cw.window())

		// Exact exit point in (100, 101] exits before slow-start growth.
		assert.True(t, cw.onAckAdvanced(100, 101, 300, testMTU, true))
		assert.False(t, cw.inFastRecovery())
		assert.Zero(t, cw.exitPoint())
		assert.Equal(t, cwndInFR+300, cw.window())

		// Already outside Fast Recovery reports ended=false.
		assert.False(t, cw.onAckAdvanced(101, 105, 100, testMTU, true))

		// Exit point at prevCumAck is excluded from (prevCumAck, newCumAck].
		require.True(t, cw.onLoss(200, testMTU))
		assert.False(t, cw.onAckAdvanced(200, 205, 100, testMTU, true))
		assert.True(t, cw.inFastRecovery())

		// Serial arithmetic wrap: prev=MaxUint32-2, exit=1, new=0 does not exit; new=2 exits.
		wrap := newCongestionWindow(0, 0, 12*testMTU)
		require.True(t, wrap.onLoss(1, testMTU))
		assert.False(t, wrap.onAckAdvanced(math.MaxUint32-2, 0, 100, testMTU, true))
		assert.True(t, wrap.inFastRecovery())
		assert.True(t, wrap.onAckAdvanced(0, 2, 200, testMTU, true))
		assert.False(t, wrap.inFastRecovery())
		assert.Zero(t, wrap.exitPoint())

		// Wrap right on MaxUint32: prev=MaxUint32-1, exit=MaxUint32, new=0 exits.
		require.True(t, wrap.onLoss(math.MaxUint32, testMTU))
		assert.True(t, wrap.onAckAdvanced(math.MaxUint32-1, 0, 200, testMTU, true))
		assert.False(t, wrap.inFastRecovery())
	})

	t.Run("onRTO resets cwnd and partial_bytes_acked inside and outside Fast Recovery", func(t *testing.T) {
		// Inside Fast Recovery with positive partial_bytes_acked (enabled by minCwnd > post-loss ssthresh):
		// reports ended=true, clears Fast Recovery and exit point, and resets partial_bytes_acked to zero.
		const minFloor uint32 = 6000
		inFR := newCongestionWindow(minFloor, 0, 8*testMTU)
		require.True(t, inFR.onLoss(110, testMTU))
		require.Equal(t, 4*testMTU, inFR.slowStartThreshold())
		require.Equal(t, minFloor, inFR.window())
		require.False(t, inFR.onAckAdvanced(100, 105, 1234, testMTU, false))
		require.True(t, inFR.inFastRecovery())
		require.Equal(t, uint32(1234), inFR.partialBytesAcked)

		assert.True(t, inFR.onRTO(testMTU))
		assert.False(t, inFR.inFastRecovery())
		assert.Zero(t, inFR.exitPoint())
		assert.Zero(t, inFR.partialBytesAcked)
		assert.Equal(t, minFloor, inFR.window())
		assert.Equal(t, 4*testMTU, inFR.slowStartThreshold())

		// Inside Fast Recovery without minCwnd floor: resets cwnd to 1*MTU.
		unfloored := newCongestionWindow(0, 0, 12*testMTU)
		require.True(t, unfloored.onLoss(110, testMTU))
		assert.True(t, unfloored.onRTO(testMTU))
		assert.False(t, unfloored.inFastRecovery())
		assert.Zero(t, unfloored.exitPoint())
		assert.Zero(t, unfloored.partialBytesAcked)
		assert.Equal(t, testMTU, unfloored.window())
		assert.Equal(t, 4*testMTU, unfloored.slowStartThreshold())

		// Outside Fast Recovery in congestion avoidance: resets partial_bytes_acked and reports ended=false.
		outFR := newCongestionWindow(0, 0, 10*testMTU)
		outFR.onAckAdvanced(1, 2, 1234, testMTU, false)
		require.Equal(t, uint32(1234), outFR.partialBytesAcked)

		assert.False(t, outFR.onRTO(testMTU))
		assert.False(t, outFR.inFastRecovery())
		assert.Zero(t, outFR.exitPoint())
		assert.Zero(t, outFR.partialBytesAcked)
		assert.Equal(t, testMTU, outFR.window())
		assert.Equal(t, 5*testMTU, outFR.slowStartThreshold())
	})

	t.Run("reset restores initial window, peer credit ssthresh, zero partial_bytes_acked, and clears Fast Recovery", func(t *testing.T) {
		// With minCwnd above post-loss ssthresh: accumulate credit and grow CWND during Fast Recovery,
		// then verify reset restores the floored initial window, clears credit, and leaves Fast Recovery.
		const minFloor uint32 = 6000
		floored := newCongestionWindow(minFloor, 0, 8*testMTU)
		require.True(t, floored.onLoss(500, testMTU))
		require.False(t, floored.onAckAdvanced(400, 450, 6500, testMTU, true))
		require.True(t, floored.inFastRecovery())
		require.Equal(t, minFloor+testMTU, floored.window())
		require.Equal(t, uint32(500), floored.partialBytesAcked)

		floored.reset(testMTU, 131072)
		assert.Equal(t, minFloor, floored.window())
		assert.Equal(t, uint32(131072), floored.slowStartThreshold())
		assert.Zero(t, floored.partialBytesAcked)
		assert.False(t, floored.inFastRecovery())
		assert.Zero(t, floored.exitPoint())

		// Without minCwnd floor: reset restores initialCongestionWindow(testMTU) and clears Fast Recovery.
		cw := newCongestionWindow(0, 2800, 10*testMTU)
		require.True(t, cw.onLoss(500, testMTU))
		require.True(t, cw.inFastRecovery())

		cw.reset(testMTU, 131072)
		assert.Equal(t, initialCongestionWindow(testMTU), cw.window())
		assert.Equal(t, uint32(131072), cw.slowStartThreshold())
		assert.Zero(t, cw.partialBytesAcked)
		assert.False(t, cw.inFastRecovery())
		assert.Zero(t, cw.exitPoint())
	})
}
