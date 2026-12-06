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

	assoc := newRackTestAssoc(t)
	t.Cleanup(func() {
		assoc.closeAllTimers()
		assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
	})

	assoc.initialTSN = base
	assoc.myNextTSN = base + uint32(count) //nolint:gosec // count is small positive test fixture size
	assoc.cumulativeTSNAckPoint = base - 1
	assoc.advancedPeerTSNAckPoint = base - 1
	assoc.rackHighestDeliveredOrigTSN = base - 1
	assoc.setCWND(100 * assoc.MTU())
	assoc.ssthresh = math.MaxUint32
	assoc.setRWND(1 << 20)

	// Shared send time and no rackInsert so RACK cannot mark chunks for retransmission.
	sentAt := time.Now().Add(-20 * time.Millisecond)
	for i := range count {
		chunk := mkChunk(base+uint32(i), sentAt) //nolint:gosec // i is small positive test fixture index
		if payloadSize > 0 {
			chunk.userData = make([]byte, payloadSize)
		}
		assoc.inflightQueue.pushNoCheck(chunk)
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

			hole1, ok := assoc.inflightQueue.get(firstHole)
			require.True(t, ok)
			hole2, ok := assoc.inflightQueue.get(secondHole)
			require.True(t, ok)

			// Drive firstHole to 3 misses with a repeated SACK in between.
			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})
			assert.Equal(t, uint32(1), hole1.missIndicator)
			assert.False(t, assoc.inFastRecovery)

			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4})
			assert.Equal(t, uint32(1), hole1.missIndicator, "repeated SACK with no newly acked TSN must not add a miss")
			assert.False(t, assoc.inFastRecovery)

			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 5})
			assert.Equal(t, uint32(2), hole1.missIndicator)
			assert.False(t, assoc.inFastRecovery)

			applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 6})
			assert.Equal(t, uint32(3), hole1.missIndicator)
			require.True(t, assoc.inFastRecovery)
			assert.Equal(t, highestOutstanding, assoc.fastRecoverExitPoint,
				"exit point must be the highest outstanding TSN")
			assert.True(t, assoc.willRetransmitFast)
			assert.False(t, hole1.retransmit, "entry SACK must leave firstHole to the fast stage")

			ssthreshInRecovery := assoc.ssthresh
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
			assert.True(t, assoc.inFastRecovery, "repairing the first hole must not end Fast Recovery")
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
			assert.True(t, assoc.inFastRecovery)
			assert.False(t, assoc.willRetransmitFast)
			assert.Equal(t, ssthreshInRecovery, assoc.ssthresh, "second hole must not reduce ssthresh again")
			assert.Equal(t, cwndInRecovery, assoc.CWND(), "second hole must not reduce cwnd again")
			assert.Equal(t, highestOutstanding, assoc.fastRecoverExitPoint)

			// Next gather sends secondHole through the ordinary retransmission stage.
			assert.Equal(t, []uint32{secondHole}, gatherDataTSNs(t, assoc))
			assert.Equal(t, uint32(2), hole2.nSent)
			assert.False(t, hole2.retransmit)
			assert.Equal(t, uint64(1), assoc.stats.getNumFastRetrans(),
				"second hole must be sent through ordinary retransmission, not the fast stage")

			// Acknowledging through the exit point ends Fast Recovery.
			applyTestSack(t, assoc, highestOutstanding)
			assert.False(t, assoc.inFastRecovery, "Fast Recovery must exit once the exit point is cumulatively acked")
		})
	}
}

func TestFastRecoveryExitPointSkipsGapAckedTail(t *testing.T) {
	const base = uint32(100)
	assoc := newFastRecoveryTestAssoc(t, base, 8, 0)

	hole, ok := assoc.inflightQueue.get(base)
	require.True(t, ok)

	// Gap-ack the tail TSN (base+7) first, then drive base to 3 misses via base+1 and base+2.
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 8, end: 8})
	assert.Equal(t, uint32(1), hole.missIndicator)
	assert.False(t, assoc.inFastRecovery)

	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2}, gapAckBlock{start: 8, end: 8})
	assert.Equal(t, uint32(2), hole.missIndicator)
	assert.False(t, assoc.inFastRecovery)

	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3}, gapAckBlock{start: 8, end: 8})
	assert.Equal(t, uint32(3), hole.missIndicator)
	require.True(t, assoc.inFastRecovery)
	assert.Equal(t, base+6, assoc.fastRecoverExitPoint,
		"exit point must be highest outstanding TSN (base+6), skipping gap-acknowledged tail (base+7)")
}

func TestFastRecoveryCumulativeAdvanceCountsEveryReportedHole(t *testing.T) {
	const base = uint32(100)
	assoc := newFastRecoveryTestAssoc(t, base, 10, 0)

	hole, ok := assoc.inflightQueue.get(base + 4)
	require.True(t, ok)

	// Acknowledge base+8 early while driving base to 3 misses.
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 2}, gapAckBlock{start: 9, end: 9})
	assert.Equal(t, uint32(1), hole.missIndicator)

	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 3}, gapAckBlock{start: 9, end: 9})
	assert.Equal(t, uint32(1), hole.missIndicator, "already-acked base+8 must not raise HTNA above base+2")

	applyTestSack(t, assoc, base-1, gapAckBlock{start: 2, end: 4}, gapAckBlock{start: 9, end: 9})
	require.True(t, assoc.inFastRecovery)
	assert.Equal(t, uint32(1), hole.missIndicator, "already-acked base+8 must not raise HTNA above base+3")

	// Advance cumulative ack to base+3 (newly acking only base) while repeating base+8 (offset 5).
	applyTestSack(t, assoc, base+3, gapAckBlock{start: 5, end: 5})
	assert.True(t, assoc.inFastRecovery)
	assert.Equal(t, uint32(2), hole.missIndicator,
		"cumulative advance during Fast Recovery must count every hole below the highest reported gap end")
}

func TestFastRecoveryEntryOverflowUsesCongestionWindow(t *testing.T) {
	const base = uint32(100)
	// Full-MTU payloads: 12 (common) + 16 (DATA header) + 1000 = 1028 <= 1200 (fits 1 chunk),
	// while 2 chunks exceed the default MTU fast retransmit window (1200).
	assoc := newFastRecoveryTestAssoc(t, base, 6, 1000)

	hole1, ok := assoc.inflightQueue.get(base)
	require.True(t, ok)
	hole2, ok := assoc.inflightQueue.get(base + 1)
	require.True(t, ok)

	// Both holes reach 3 misses on the entry SACK.
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 3, end: 3})
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 3, end: 4})
	applyTestSack(t, assoc, base-1, gapAckBlock{start: 3, end: 5})

	require.True(t, assoc.inFastRecovery)
	assert.Equal(t, base+5, assoc.fastRecoverExitPoint)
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
	assert.True(t, assoc.inFastRecovery)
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
