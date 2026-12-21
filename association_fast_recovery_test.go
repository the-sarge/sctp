// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newFastRecoveryTestAssoc(t *testing.T, base uint32, count int, payloadSize int) *Association {
	t.Helper()

	peer := defaultTestPeer()
	peer.initiateTag = 1
	peer.receiveCredit = 1 << 20
	assoc := newEstablishedTestAssociation(t, testAssociationSetup{localTSN: base, hasLocalTSN: true}, peer)
	// Have a non-zero SRTT so SRTT-bounding code runs deterministically.
	assoc.srtt.Store(float64(100.0)) // 100 ms

	targetCWND := 100 * assoc.MTU()
	for range 32 {
		prev := assoc.CWND()
		if prev >= targetCWND {
			break
		}
		assoc.congestionWindow.onAckAdvanced(0, 1, targetCWND-prev, assoc.MTU(), true)
		require.Greater(t, assoc.CWND(), prev, "slow-start setup step must grow cwnd")
	}
	require.Equal(t, targetCWND, assoc.CWND(), "Fast Recovery fixture must reach target cwnd")

	// Shared send time and no rackInsert so RACK cannot mark chunks for retransmission.
	sentAt := time.Now().Add(-20 * time.Millisecond)
	for i := range count {
		chunk := mkChunk(base+uint32(i), sentAt)
		if payloadSize > 0 {
			chunk.userData = make([]byte, payloadSize)
		}
		assoc.outboundTSNLedger.assign(chunk)
	}

	return assoc
}

func applyTestSack(t *testing.T, assoc *Association, cum uint32, gaps ...gapAckBlock) {
	t.Helper()

	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	require.NoError(t, assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck:               cum,
		advertisedReceiverWindowCredit: 1 << 20,
		gapAckBlocks:                   gaps,
	}))
}

func drainAwakeWriteLoop(assoc *Association) bool {
	select {
	case <-assoc.awakeWriteLoopCh:
		return true
	default:
		return false
	}
}

func gatherDataTSNs(t *testing.T, assoc *Association) []uint32 {
	t.Helper()

	rawPackets, keepOpen := assoc.gatherOutbound()
	require.True(t, keepOpen)

	var tsns []uint32
	for _, raw := range rawPackets {
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(true, raw))
		for _, c := range pkt.chunks {
			if d, ok := c.(*chunkPayloadData); ok {
				tsns = append(tsns, d.tsn)
			}
		}
	}

	return tsns
}

func TestFastRecoveryTwoHolesInOneWindowReduceCwndOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		base uint32
	}{
		{name: "base 100", base: 100},
		{name: "window wraps 32-bit TSN space", base: math.MaxUint32 - 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const window = 20
			base := tc.base
			firstHole := base
			secondHole := base + 10
			highestOutstanding := base + window - 1

			assoc := newFastRecoveryTestAssoc(t, base, window, 0)

			hole1, ok := assoc.outboundTSNLedger.retained(firstHole)
			require.True(t, ok)
			hole2, ok := assoc.outboundTSNLedger.retained(secondHole)
			require.True(t, ok)

			// Drive firstHole to 3 misses with a repeated SACK in between.
			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})
			assert.Equal(t, uint32(1), hole1.missIndicator)
			assert.False(t, assoc.congestionWindow.inFastRecovery())

			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})
			assert.Equal(t, uint32(1), hole1.missIndicator, "repeated SACK with no newly acked TSN must not add a miss")
			assert.False(t, assoc.congestionWindow.inFastRecovery())

			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 5})
			assert.Equal(t, uint32(2), hole1.missIndicator)
			assert.False(t, assoc.congestionWindow.inFastRecovery())

			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 6})
			assert.Equal(t, uint32(3), hole1.missIndicator)
			require.True(t, assoc.congestionWindow.inFastRecovery())
			assert.Equal(t, highestOutstanding, assoc.congestionWindow.exitPoint(),
				"exit point must be the highest outstanding TSN")
			assert.True(t, assoc.willRetransmitFast)
			assert.False(t, hole1.retransmit, "entry SACK must leave firstHole to the fast stage")

			ssthreshInRecovery := assoc.congestionWindow.slowStartThreshold()
			cwndInRecovery := assoc.CWND()
			require.Less(t, ssthreshInRecovery, uint32(math.MaxUint32), "entering Fast Recovery reduces ssthresh")
			require.Less(t, cwndInRecovery, 100*assoc.MTU(), "entering Fast Recovery reduces cwnd")

			// Next gather sends firstHole through the fast stage.
			assert.Equal(t, []uint32{firstHole}, gatherDataTSNs(t, assoc))
			assert.Equal(t, uint32(2), hole1.nSent)
			assert.Equal(t, uint64(1), assoc.stats.getNumFastRetrans())
			assert.False(t, assoc.willRetransmitFast)

			// First hole is repaired; secondHole accumulates misses during the same Fast Recovery.
			applyTestSack(t, assoc, base+9, gapAckBlock{start: 2, end: 3})
			assert.True(t, assoc.congestionWindow.inFastRecovery(), "repairing the first hole must not end Fast Recovery")
			assert.Equal(t, uint32(1), hole2.missIndicator)
			assert.False(t, assoc.willRetransmitFast, "cumulative advance during Fast Recovery must not re-arm fast stage")

			applyTestSack(t, assoc, base+9, gapAckBlock{start: 2, end: 4})
			assert.Equal(t, uint32(2), hole2.missIndicator)
			assert.False(t, hole2.retransmit)

			applyTestSack(t, assoc, base+9, gapAckBlock{start: 2, end: 4})
			assert.Equal(t, uint32(2), hole2.missIndicator, "repeated SACK during Fast Recovery must not add a miss")
			assert.False(t, hole2.retransmit)

			// Drain any earlier wakeup before the third-miss SACK on secondHole.
			drainAwakeWriteLoop(assoc)

			applyTestSack(t, assoc, base+9, gapAckBlock{start: 2, end: 5})
			assert.Equal(t, uint32(3), hole2.missIndicator)
			assert.True(t, hole2.retransmit, "third miss during Fast Recovery must mark chunk for retransmission")
			assert.True(t, drainAwakeWriteLoop(assoc), "marking during Fast Recovery must wake the write loop")
			assert.True(t, assoc.congestionWindow.inFastRecovery())
			assert.False(t, assoc.willRetransmitFast)
			assert.Equal(t, ssthreshInRecovery, assoc.congestionWindow.slowStartThreshold(), "second hole must not reduce ssthresh again")
			assert.Equal(t, cwndInRecovery, assoc.CWND(), "second hole must not reduce cwnd again")
			assert.Equal(t, highestOutstanding, assoc.congestionWindow.exitPoint())

			// Next gather sends secondHole through the ordinary retransmission stage.
			assert.Equal(t, []uint32{secondHole}, gatherDataTSNs(t, assoc))
			assert.Equal(t, uint32(2), hole2.nSent)
			assert.False(t, hole2.retransmit)
			assert.Equal(t, uint64(1), assoc.stats.getNumFastRetrans(),
				"second hole must be sent through ordinary retransmission, not the fast stage")

			// Acknowledging through the exit point ends Fast Recovery.
			applyTestSack(t, assoc, highestOutstanding)
			assert.False(t, assoc.congestionWindow.inFastRecovery(), "Fast Recovery must exit once the exit point is cumulatively acked")
		})
	}
}

func TestFastRecoveryExitPointSkipsGapAckedTail(t *testing.T) {
	const base = uint32(100)
	assoc := newFastRecoveryTestAssoc(t, base, 8, 0)

	hole, ok := assoc.outboundTSNLedger.retained(base)
	require.True(t, ok)

	// Gap-ack the tail TSN (base+7) first, then drive base to 3 misses via base+1 and base+2.
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 8, end: 8})
	assert.Equal(t, uint32(1), hole.missIndicator)
	assert.False(t, assoc.congestionWindow.inFastRecovery())

	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2}, gapAckBlock{start: 8, end: 8})
	assert.Equal(t, uint32(2), hole.missIndicator)
	assert.False(t, assoc.congestionWindow.inFastRecovery())

	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3}, gapAckBlock{start: 8, end: 8})
	assert.Equal(t, uint32(3), hole.missIndicator)
	require.True(t, assoc.congestionWindow.inFastRecovery())
	assert.Equal(t, base+6, assoc.congestionWindow.exitPoint(),
		"exit point must be highest outstanding TSN (base+6), skipping gap-acknowledged tail (base+7)")
}

func TestFastRecoveryCumulativeAdvanceCountsEveryReportedHole(t *testing.T) {
	t.Run("mid_recovery_advance_and_htna", func(t *testing.T) {
		const base = uint32(100)
		assoc := newFastRecoveryTestAssoc(t, base, 10, 0)

		hole, ok := assoc.outboundTSNLedger.retained(base + 4)
		require.True(t, ok)

		// Acknowledge base+8 early while driving base to 3 misses.
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2}, gapAckBlock{start: 9, end: 9})
		assert.Equal(t, uint32(1), hole.missIndicator)

		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3}, gapAckBlock{start: 9, end: 9})
		assert.Equal(t, uint32(1), hole.missIndicator, "already-acked base+8 must not raise HTNA above base+2")

		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4}, gapAckBlock{start: 9, end: 9})
		require.True(t, assoc.congestionWindow.inFastRecovery())
		assert.Equal(t, uint32(1), hole.missIndicator, "already-acked base+8 must not raise HTNA above base+3")

		// Advance cumulative ack to base+3 (newly acking only base) while repeating base+8 (offset 5).
		// Verify both the returned HTNA (base, the sole newly acknowledged TSN) and the
		// Fast Recovery cumulative-advance counting bound (highest reported gap end base+8).
		finalSack := &chunkSelectiveAck{
			cumulativeTSNAck:               base + 3,
			advertisedReceiverWindowCredit: 1 << 20,
			gapAckBlocks:                   []gapAckBlock{{start: 5, end: 5}},
		}
		assoc.lock.Lock()
		result, err := assoc.processAcknowledgement(finalSack)
		require.NoError(t, err)
		require.True(t, result.processed)
		assert.Equal(t, base, result.htna, "HTNA must be the highest TSN newly acknowledged across both loops")
		require.NoError(t, assoc.finishAcknowledgement(finalSack, result, ctSack))
		assoc.lock.Unlock()

		assert.True(t, assoc.congestionWindow.inFastRecovery())
		assert.Equal(t, uint32(2), hole.missIndicator,
			"cumulative advance during Fast Recovery must count every hole below the highest reported gap end")
	})

	t.Run("exit_sack_counts_reported_holes", func(t *testing.T) {
		const base = uint32(100)
		assoc := newFastRecoveryTestAssoc(t, base, 6, 0)

		// Enter Fast Recovery with exit point base+5.
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})
		require.True(t, assoc.congestionWindow.inFastRecovery())
		require.Equal(t, base+5, assoc.congestionWindow.exitPoint())
		assert.Equal(t, []uint32{base}, gatherDataTSNs(t, assoc))

		// Send additional TSNs base+6..base+9 during Fast Recovery.
		sentAt := time.Now().Add(-10 * time.Millisecond)
		for tsn := base + 6; tsn <= base+9; tsn++ {
			assoc.outboundTSNLedger.assign(mkChunk(tsn, sentAt))
		}

		hole6, ok := assoc.outboundTSNLedger.retained(base + 6)
		require.True(t, ok)
		hole7, ok := assoc.outboundTSNLedger.retained(base + 7)
		require.True(t, ok)

		// Gap-ack base+8 so base+6 and base+7 each reach 1 miss.
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4}, gapAckBlock{start: 9, end: 9})
		assert.Equal(t, uint32(1), hole6.missIndicator)
		assert.Equal(t, uint32(1), hole7.missIndicator)

		// Exit SACK cumulatively acks base+5 while repeating gap base+8 (offset 3).
		applyTestSack(t, assoc, base+5, gapAckBlock{start: 3, end: 3})
		assert.False(t, assoc.congestionWindow.inFastRecovery(), "SACK reaching exit point must exit Fast Recovery")
		assert.Equal(t, uint32(2), hole6.missIndicator, "exit SACK must still apply cumulative-advance miss counting")
		assert.Equal(t, uint32(2), hole7.missIndicator, "exit SACK must still apply cumulative-advance miss counting")
		assert.False(t, hole6.retransmit)
		assert.False(t, hole7.retransmit)
		assert.False(t, assoc.willRetransmitFast)
	})

	t.Run("exit_sack_reenters_on_third_miss", func(t *testing.T) {
		const base = uint32(100)
		assoc := newFastRecoveryTestAssoc(t, base, 6, 0)

		// Enter Fast Recovery with exit point base+5.
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})
		require.True(t, assoc.congestionWindow.inFastRecovery())
		require.Equal(t, base+5, assoc.congestionWindow.exitPoint())
		assert.Equal(t, []uint32{base}, gatherDataTSNs(t, assoc))

		// Send additional TSNs base+6..base+10 during Fast Recovery.
		sentAt := time.Now().Add(-10 * time.Millisecond)
		for tsn := base + 6; tsn <= base+10; tsn++ {
			assoc.outboundTSNLedger.assign(mkChunk(tsn, sentAt))
		}

		hole6, ok := assoc.outboundTSNLedger.retained(base + 6)
		require.True(t, ok)
		hole7, ok := assoc.outboundTSNLedger.retained(base + 7)
		require.True(t, ok)

		// Drive base+6 and base+7 to 2 misses via new gap acks base+8 and base+9.
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4}, gapAckBlock{start: 9, end: 9})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4}, gapAckBlock{start: 9, end: 10})
		require.Equal(t, uint32(2), hole6.missIndicator)
		require.Equal(t, uint32(2), hole7.missIndicator)

		cwndBeforeExit := assoc.CWND()
		expectedNewSsthresh := max32(cwndBeforeExit/2, 4*assoc.MTU())

		// Exit SACK cumulatively acks base+5 while repeating gaps base+8..base+9 (offsets 3..4).
		// Old episode exits, base+6 and base+7 reach 3 misses, and a new Fast Recovery episode starts.
		applyTestSack(t, assoc, base+5, gapAckBlock{start: 3, end: 4})
		assert.True(t, assoc.congestionWindow.inFastRecovery(), "third miss on exit SACK must enter a new Fast Recovery episode")
		assert.Equal(t, base+10, assoc.congestionWindow.exitPoint(), "new episode exit point must be highest outstanding TSN")
		assert.Equal(t, expectedNewSsthresh, assoc.congestionWindow.slowStartThreshold(), "new episode must cut ssthresh once")
		assert.Equal(t, expectedNewSsthresh, assoc.CWND(), "new episode must cut cwnd once")
		assert.True(t, assoc.willRetransmitFast, "new episode must arm the fast stage")
		assert.Equal(t, uint32(3), hole6.missIndicator)
		assert.Equal(t, uint32(3), hole7.missIndicator)
		assert.False(t, hole6.retransmit, "new entry chunks must not be marked for ordinary retransmission")
		assert.False(t, hole7.retransmit, "new entry chunks must not be marked for ordinary retransmission")

		assert.Equal(t, []uint32{base + 6, base + 7}, gatherDataTSNs(t, assoc))
		assert.Equal(t, uint64(3), assoc.stats.getNumFastRetrans())
		assert.False(t, assoc.willRetransmitFast)
	})
}

func TestFastRecoveryEntryOverflowUsesCongestionWindow(t *testing.T) {
	const base = uint32(100)
	// Full-MTU payloads: 12 (common) + 16 (DATA header) + 1000 = 1028 <= 1200 (fits 1 chunk),
	// while 2 chunks exceed the default MTU fast retransmit window (1200).
	assoc := newFastRecoveryTestAssoc(t, base, 6, 1000)

	hole1, ok := assoc.outboundTSNLedger.retained(base)
	require.True(t, ok)
	hole2, ok := assoc.outboundTSNLedger.retained(base + 1)
	require.True(t, ok)

	// Both holes reach 3 misses on the entry SACK.
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 3, end: 3})
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 3, end: 4})
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 3, end: 5})

	require.True(t, assoc.congestionWindow.inFastRecovery())
	assert.Equal(t, base+5, assoc.congestionWindow.exitPoint())
	assert.Equal(t, uint32(3), hole1.missIndicator)
	assert.Equal(t, uint32(3), hole2.missIndicator)
	assert.True(t, assoc.willRetransmitFast)
	assert.False(t, hole1.retransmit)
	assert.False(t, hole2.retransmit)

	// Fast stage sends only hole1 due to the default fast retransmit window.
	assert.Equal(t, []uint32{base}, gatherDataTSNs(t, assoc))
	assert.Equal(t, uint32(2), hole1.nSent)
	assert.Equal(t, uint32(1), hole2.nSent)
	assert.False(t, hole2.retransmit)
	assert.Equal(t, uint64(1), assoc.stats.getNumFastRetrans())
	assert.False(t, assoc.willRetransmitFast)

	// Next cumulative advance marks hole2 for ordinary retransmission instead of re-arming fast stage.
	drainAwakeWriteLoop(assoc)
	applyTestSack(t, assoc, base, gapAckBlock{start: 2, end: 4})
	assert.True(t, assoc.congestionWindow.inFastRecovery())
	assert.False(t, assoc.willRetransmitFast)
	assert.True(t, hole2.retransmit, "overflowed entry hole must be marked on the next SACK")
	assert.True(t, drainAwakeWriteLoop(assoc), "marking overflowed hole must wake the write loop")

	// Following gather sends hole2 through the ordinary retransmission stage under cwnd.
	assert.Equal(t, []uint32{base + 1}, gatherDataTSNs(t, assoc))
	assert.Equal(t, uint32(2), hole2.nSent)
	assert.False(t, hole2.retransmit)
	assert.Equal(t, uint64(1), assoc.stats.getNumFastRetrans(),
		"overflowed hole must be sent through ordinary retransmission, leaving fast-retransmit count unchanged")
}

func TestFastRecoveryExitPrecedesGrowth(t *testing.T) {
	const (
		base        = uint32(100)
		payloadSize = 100
	)
	assoc := newFastRecoveryTestAssoc(t, base, 6, payloadSize)
	// Stop automatic T3-rtx/PTO/RACK delivery so background timers cannot race
	// pendingQueue writes or clear Fast Recovery during the SACK sequence.
	assoc.closeAllTimers()

	assoc.lock.Lock()
	stream := assoc.createStream(1, false)
	stream.bufferedAmount = 6 * payloadSize
	assoc.lock.Unlock()

	// Enter Fast Recovery on hole base; gap-ack base+1..base+3 so base+5 is the exit point.
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2})
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3})
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})

	assoc.lock.Lock()
	inFRBeforeExit := assoc.congestionWindow.inFastRecovery()
	exitBeforeExit := assoc.congestionWindow.exitPoint()
	ssthreshBeforeExit := assoc.congestionWindow.slowStartThreshold()
	cwndBeforeExit := assoc.CWND()
	// Queue pending data under the association lock so slow-start growth is eligible once Fast Recovery exits.
	assoc.pendingQueue.pushMessage([]*chunkPayloadData{{
		streamIdentifier:  1,
		beginningFragment: true,
		endingFragment:    true,
		userData:          make([]byte, payloadSize),
	}})
	assoc.lock.Unlock()

	require.True(t, inFRBeforeExit)
	require.Equal(t, base+5, exitBeforeExit)
	require.Equal(t, ssthreshBeforeExit, cwndBeforeExit, "entry into Fast Recovery sets cwnd equal to ssthresh")

	// SACK reaching the exit point newly acknowledges base, base+4, and base+5 (3 * payloadSize).
	// Fast Recovery must exit before slow-start growth runs on this same SACK.
	applyTestSack(t, assoc, base+5)

	assoc.lock.RLock()
	inFRAfterExit := assoc.congestionWindow.inFastRecovery()
	cwndAfterExit := assoc.CWND()
	assoc.lock.RUnlock()

	assert.False(t, inFRAfterExit, "SACK reaching exit point must exit Fast Recovery")
	assert.Equal(t, cwndBeforeExit+3*payloadSize, cwndAfterExit,
		"exiting Fast Recovery must precede slow-start growth on the same SACK")
}

func TestFastRecoveryRTOClearsWillRetransmitFast(t *testing.T) {
	t.Run("in Fast Recovery clears willRetransmitFast", func(t *testing.T) {
		const base = uint32(100)
		assoc := newFastRecoveryTestAssoc(t, base, 6, 0)
		// Prevent live T3-rtx/PTO timers from firing before the deliberate timeout call below.
		assoc.closeAllTimers()

		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})

		assoc.lock.RLock()
		inFRBefore := assoc.congestionWindow.inFastRecovery()
		willFastBefore := assoc.willRetransmitFast
		assoc.lock.RUnlock()
		require.True(t, inFRBefore)
		require.True(t, willFastBefore)

		assoc.lock.Lock()
		assoc.onRetransmissionTimeout(timerT3RTX, 1)
		inFR := assoc.congestionWindow.inFastRecovery()
		willFast := assoc.willRetransmitFast
		completed := assoc.rackDetector.pendingCompletedRecoveries()
		cwnd := assoc.CWND()
		assoc.lock.Unlock()

		assert.False(t, inFR, "T3-rtx timeout must exit Fast Recovery")
		assert.False(t, willFast, "T3-rtx timeout ending Fast Recovery must clear willRetransmitFast")
		assert.Equal(t, 1, completed, "T3-rtx timeout ending Fast Recovery must record one completed recovery")
		assert.Equal(t, assoc.MTU(), cwnd, "T3-rtx timeout must reset cwnd to MTU")
	})

	t.Run("outside Fast Recovery leaves willRetransmitFast unchanged", func(t *testing.T) {
		const base = uint32(100)
		assoc := newFastRecoveryTestAssoc(t, base, 4, 0)
		assoc.closeAllTimers()

		assoc.lock.Lock()
		inFRBefore := assoc.congestionWindow.inFastRecovery()
		assoc.willRetransmitFast = true
		assoc.onRetransmissionTimeout(timerT3RTX, 1)
		willFast := assoc.willRetransmitFast
		completed := assoc.rackDetector.pendingCompletedRecoveries()
		assoc.lock.Unlock()

		require.False(t, inFRBefore)
		assert.True(t, willFast, "T3-rtx timeout outside Fast Recovery must not clear willRetransmitFast")
		assert.Zero(t, completed, "T3-rtx timeout outside Fast Recovery must not record a completed recovery")
	})

	t.Run("unsigned acknowledged bytes preserve 32-bit high bit at controller boundary", func(t *testing.T) {
		// A peer receive credit below the initial congestion window starts the
		// association in congestion avoidance.
		peer := defaultTestPeer()
		peer.receiveCredit = 2000
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{localTSN: 100, hasLocalTSN: true}, peer)
		assoc.closeAllTimers()

		const halfHighBit = 1 << 30
		const expectedTotal = uint32(1 << 31)

		assoc.lock.Lock()
		require.Greater(t, assoc.CWND(), assoc.congestionWindow.slowStartThreshold(), "association should be in congestion avoidance")
		stream := assoc.createStream(1, false)
		now := time.Now()
		_, totalBytesAcked, _, _, _ := assoc.consumeAcknowledgedChunks([]ackedChunk{
			{chunk: mkChunk(100, now), bytesAcked: halfHighBit, stream: stream},
			{chunk: mkChunk(101, now), bytesAcked: halfHighBit, stream: stream},
		}, now)
		// In congestion avoidance the controller records totalBytesAcked directly
		// into partial_bytes_acked without requiring a 2 GiB payload allocation.
		assoc.onCumulativeTSNAckPointAdvanced(99, 101, totalBytesAcked)
		partial := assoc.congestionWindow.partialBytesAcked
		assoc.lock.Unlock()

		assert.Equal(t, expectedTotal, totalBytesAcked, "totalBytesAcked must preserve unsigned 2^31 boundary")
		assert.Equal(t, expectedTotal, partial, "controller handoff must receive full unsigned 2^31 credit")
	})
}

type missState struct {
	missIndicator uint32
	retransmit    bool
}

func snapshotMissStates(t *testing.T, assoc *Association, first, last uint32) map[uint32]missState {
	t.Helper()

	assoc.lock.RLock()
	defer assoc.lock.RUnlock()
	states := make(map[uint32]missState)
	for tsn := first; sna32LTE(tsn, last); tsn++ {
		chunk, ok := assoc.outboundTSNLedger.retained(tsn)
		require.True(t, ok, "tsn %d must stay outstanding", tsn)
		states[tsn] = missState{missIndicator: chunk.missIndicator, retransmit: chunk.retransmit}
	}

	return states
}

func applyTestShutdown(t *testing.T, assoc *Association, cum uint32) {
	t.Helper()

	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	require.NoError(t, assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: cum}))
	require.Equal(t, shutdownReceived, assoc.getState())
	require.Equal(t, cum, assoc.outboundTSNLedger.cumulativeTSN())
}

// A SHUTDOWN carries no Gap Ack Blocks, so it reports no missing TSN. Its
// acknowledgement must not count miss indications for the DATA still
// outstanding above its Cumulative TSN Ack, so it neither enters Fast Recovery
// nor marks DATA for fast retransmission. Like any cumulative acknowledgement,
// it still ends Fast Recovery once it reaches the exit point; the in-recovery
// case acknowledges only through base+3, below the exit point base+9.
func TestShutdownAcknowledgementSkipsMissIndications(t *testing.T) {
	const base = uint32(100)

	t.Run("outside Fast Recovery", func(t *testing.T) {
		assoc := newFastRecoveryTestAssoc(t, base, 6, 0)
		assoc.closeAllTimers()

		// One more miss on base+1 would enter Fast Recovery.
		assoc.lock.Lock()
		for tsn, misses := range map[uint32]uint32{base + 1: 2, base + 2: 1, base + 3: 2} {
			chunk, ok := assoc.outboundTSNLedger.retained(tsn)
			require.True(t, ok)
			chunk.missIndicator = misses
		}
		assoc.lock.Unlock()
		before := snapshotMissStates(t, assoc, base+1, base+5)

		applyTestShutdown(t, assoc, base)

		assert.Equal(t, before, snapshotMissStates(t, assoc, base+1, base+5))
		assoc.lock.RLock()
		defer assoc.lock.RUnlock()
		assert.False(t, assoc.congestionWindow.inFastRecovery())
		assert.False(t, assoc.willRetransmitFast)
	})

	t.Run("in Fast Recovery", func(t *testing.T) {
		assoc := newFastRecoveryTestAssoc(t, base, 10, 0)
		assoc.closeAllTimers()

		// Three misses on base enter Fast Recovery with base+9 as the exit point.
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3})
		applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})

		assoc.lock.Lock()
		require.True(t, assoc.congestionWindow.inFastRecovery())
		exitPoint := assoc.congestionWindow.exitPoint()
		require.Equal(t, base+9, exitPoint)
		ssthresh := assoc.congestionWindow.slowStartThreshold()
		willRetransmitFast := assoc.willRetransmitFast
		// One more miss on base+4 would mark it for fast retransmission.
		for tsn, misses := range map[uint32]uint32{base + 4: 2, base + 5: 1, base + 6: 2} {
			chunk, ok := assoc.outboundTSNLedger.retained(tsn)
			require.True(t, ok)
			chunk.missIndicator = misses
		}
		assoc.lock.Unlock()
		before := snapshotMissStates(t, assoc, base+4, base+9)

		// Advances the cumulative point over the hole, below the exit point.
		applyTestShutdown(t, assoc, base+3)

		assert.Equal(t, before, snapshotMissStates(t, assoc, base+4, base+9))
		assoc.lock.RLock()
		defer assoc.lock.RUnlock()
		assert.True(t, assoc.congestionWindow.inFastRecovery())
		assert.Equal(t, exitPoint, assoc.congestionWindow.exitPoint())
		assert.Equal(t, ssthresh, assoc.congestionWindow.slowStartThreshold())
		assert.Equal(t, willRetransmitFast, assoc.willRetransmitFast)
	})
}
