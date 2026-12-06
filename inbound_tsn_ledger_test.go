// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInboundTSNLedger(t *testing.T) {
	t.Run("classify order across wrap, horizon, and duplicate bound", testInboundTSNLedgerClassify)
	t.Run("record, advance, highestHeld, and gap blocks across wrap", testInboundTSNLedgerRecordAdvanceGaps)
	t.Run("default-sized ring is wrap-safe across uint32 wrap", testInboundTSNLedgerDefaultRingWrap)
	t.Run("forward handles stale, covered held TSNs, contiguous advance, far forward, and half-space ambiguity", testInboundTSNLedgerForward)
	t.Run("sack priority, truncation, clearing, and reset", testInboundTSNLedgerSackAndReset)
}

func testInboundTSNLedgerClassify(t *testing.T) {
	t.Helper()
	const horizon = uint32(64)
	cumTSN := uint32(math.MaxUint32 - 4)
	ledger := newInboundTSNLedger(horizon, 2)
	ledger.reset(cumTSN)
	assert.True(t, ledger.record(cumTSN+3))

	for _, tc := range []struct {
		name string
		tsn  uint32
		want inboundTSNClass
	}{
		{name: "below cumulative", tsn: cumTSN - 1, want: inboundTSNDuplicate},
		{name: "at cumulative", tsn: cumTSN, want: inboundTSNDuplicate},
		{name: "held gap across wrap", tsn: cumTSN + 3, want: inboundTSNDuplicate},
		{name: "fresh next", tsn: cumTSN + 1, want: inboundTSNFresh},
		{name: "fresh across wrap at horizon", tsn: cumTSN + horizon, want: inboundTSNFresh},
		{name: "just beyond horizon", tsn: cumTSN + horizon + 1, want: inboundTSNBeyondHorizon},
		{name: "half-space ambiguity beyond horizon", tsn: cumTSN + (1 << 31), want: inboundTSNBeyondHorizon},
	} {
		assert.Equal(t, tc.want, ledger.classify(tc.tsn), tc.name)
	}

	// With one gap held and capacity 2, SACK lists the gap first and one duplicate,
	// then clears retained reports.
	cum, gaps, dups := ledger.sack()
	assert.Equal(t, cumTSN, cum)
	assert.Equal(t, []gapAckBlock{{start: 3, end: 3}}, gaps)
	assert.Equal(t, []uint32{cumTSN - 1}, dups)

	_, gaps, dups = ledger.sack()
	assert.Equal(t, []gapAckBlock{{start: 3, end: 3}}, gaps)
	assert.Empty(t, dups)

	// Retaining full capacity (not capacity minus current gaps) preserves reports
	// when a later gap fill clears the gap before SACK, while still capping at 2.
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(cumTSN-1))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(cumTSN))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(cumTSN+3))
	assert.True(t, ledger.record(cumTSN+1))
	assert.True(t, ledger.record(cumTSN+2))
	assert.True(t, ledger.advance())

	cum, gaps, dups = ledger.sack()
	assert.Equal(t, cumTSN+3, cum)
	assert.Empty(t, gaps)
	assert.Equal(t, []uint32{cumTSN - 1, cumTSN}, dups)

	// Once capacity is full, further duplicates do not grow retained storage.
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(cumTSN+3))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(cumTSN+3))
	assert.Zero(t, testing.AllocsPerRun(1, func() {
		for range 256 {
			ledger.classify(cumTSN + 3)
		}
	}))

	// Zero and negative capacities classify duplicates without retaining reports.
	for _, capVal := range []int{0, -5} {
		zeroCap := newInboundTSNLedger(horizon, capVal)
		zeroCap.reset(cumTSN)
		assert.Equal(t, inboundTSNDuplicate, zeroCap.classify(cumTSN))
		_, _, dups = zeroCap.sack()
		assert.Empty(t, dups)
	}
}

func testInboundTSNLedgerRecordAdvanceGaps(t *testing.T) {
	t.Helper()
	const horizon = uint32(512)
	ledger := newInboundTSNLedger(horizon, selectiveAckEntryCapacity(initialMTU))
	initTSN := uint32(math.MaxUint32 - 10)
	ledger.reset(initTSN - 1)

	assert.Equal(t, initTSN-1, ledger.cumulative())
	assert.False(t, ledger.hasGaps())
	_, ok := ledger.highestHeld()
	assert.False(t, ok)
	assert.False(t, ledger.advance())
	cum, gaps, dups := ledger.sack()
	assert.Equal(t, initTSN-1, cum)
	assert.Empty(t, gaps)
	assert.Empty(t, dups)

	// record rejects beyond-horizon, at-or-below cumulative, and already-held TSNs
	// without adding duplicate reports.
	nextTSN := initTSN + horizon - 1
	assert.False(t, ledger.record(initTSN+horizon))
	assert.False(t, ledger.record(initTSN-1))
	assert.False(t, ledger.record(initTSN-2))
	assert.True(t, ledger.record(nextTSN))
	assert.False(t, ledger.record(nextTSN))
	assert.True(t, ledger.hasGaps())
	highest, ok := ledger.highestHeld()
	assert.True(t, ok)
	assert.Equal(t, nextTSN, highest)

	assert.True(t, ledger.record(initTSN))
	cum, gaps, dups = ledger.sack()
	assert.Equal(t, initTSN-1, cum)
	assert.Empty(t, dups)
	assert.Equal(t, []gapAckBlock{
		{start: 1, end: 1},
		{start: uint16(horizon), end: uint16(horizon)},
	}, gaps)

	assert.True(t, ledger.advance())
	assert.Equal(t, initTSN, ledger.cumulative())
	assert.False(t, ledger.advance())
	assert.True(t, ledger.hasGaps())

	// Record two disjoint ranges across uint32 wrap.
	range0 := [2]uint32{initTSN + 5, initTSN + 6}
	range1 := [2]uint32{initTSN + 9, initTSN + 140}
	for tsn := range0[0]; sna32LTE(tsn, range0[1]); tsn++ {
		assert.True(t, ledger.record(tsn))
		assert.False(t, ledger.advance())
	}
	for tsn := range1[0]; sna32LTE(tsn, range1[1]); tsn++ {
		assert.True(t, ledger.record(tsn))
		assert.False(t, ledger.advance())
	}

	_, gaps, _ = ledger.sack()
	assert.Equal(t, []gapAckBlock{
		//nolint:gosec // G115
		{start: uint16(range0[0] - initTSN), end: uint16(range0[1] - initTSN)},
		//nolint:gosec // G115
		{start: uint16(range1[0] - initTSN), end: uint16(range1[1] - initTSN)},
		//nolint:gosec // G115
		{start: uint16(nextTSN - initTSN), end: uint16(nextTSN - initTSN)},
	}, gaps)

	// Fill both gaps so one advance moves cumulative through range1[1].
	for tsn := initTSN + 1; sna32LT(tsn, range0[0]); tsn++ {
		assert.True(t, ledger.record(tsn))
	}
	for tsn := range0[1] + 1; sna32LT(tsn, range1[0]); tsn++ {
		assert.True(t, ledger.record(tsn))
	}
	assert.True(t, ledger.advance())
	assert.Equal(t, range1[1], ledger.cumulative())
	assert.False(t, ledger.advance())
	assert.True(t, ledger.hasGaps())

	// Extend the tail gap contiguously across wrap.
	endTSN := horizon - 1
	for tsn := nextTSN + 1; sna32LTE(tsn, endTSN); tsn++ {
		assert.True(t, ledger.record(tsn))
	}
	highest, ok = ledger.highestHeld()
	assert.True(t, ok)
	assert.Equal(t, endTSN, highest)
	_, gaps, _ = ledger.sack()
	assert.Equal(t, []gapAckBlock{
		//nolint:gosec // G115
		{start: uint16(nextTSN - range1[1]), end: uint16(endTSN - range1[1])},
	}, gaps)
	assert.NotEmpty(t, ledger.gapAckBlocksString())

	// Fill the final gap to clear all held TSNs.
	for tsn := range1[1] + 1; sna32LT(tsn, nextTSN); tsn++ {
		assert.True(t, ledger.record(tsn))
	}
	assert.True(t, ledger.advance())
	assert.Equal(t, endTSN, ledger.cumulative())
	assert.False(t, ledger.hasGaps())
	_, ok = ledger.highestHeld()
	assert.False(t, ok)
}

func testInboundTSNLedgerDefaultRingWrap(t *testing.T) {
	t.Helper()
	ledger := newInboundTSNLedger(getMaxTSNOffset(initialRecvBufSize), selectiveAckEntryCapacity(initialMTU))
	base := uint32(0xffffeffe)
	ledger.reset(base)

	assert.Equal(t, inboundTSNFresh, ledger.classify(base+8448))
	assert.Equal(t, inboundTSNBeyondHorizon, ledger.classify(base+8449))

	assert.True(t, ledger.record(0))
	assert.Equal(t, inboundTSNFresh, ledger.classify(0xfffff000))
	_, _, dups := ledger.sack()
	assert.Empty(t, dups)

	assert.True(t, ledger.record(0xfffff000))
	assert.True(t, ledger.hasGaps())
	_, gaps, _ := ledger.sack()
	assert.Equal(t, []gapAckBlock{
		{start: 2, end: 2},
		{start: 4098, end: 4098},
	}, gaps)

	assert.Equal(t, inboundTSNDuplicate, ledger.classify(0xfffff000))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(0))
	_, _, dups = ledger.sack()
	assert.Equal(t, []uint32{0xfffff000, 0}, dups)

	assert.False(t, ledger.forward(0xfffff000))
	assert.True(t, ledger.hasGaps())
	highest, ok := ledger.highestHeld()
	assert.True(t, ok)
	assert.Equal(t, uint32(0), highest)
	_, gaps, _ = ledger.sack()
	assert.Equal(t, []gapAckBlock{{start: 4096, end: 4096}}, gaps)

	assert.False(t, ledger.forward(0))
	assert.False(t, ledger.hasGaps())
	_, ok = ledger.highestHeld()
	assert.False(t, ok)
	_, gaps, _ = ledger.sack()
	assert.Empty(t, gaps)
}

func testInboundTSNLedgerForward(t *testing.T) {
	t.Helper()
	ledger := newInboundTSNLedger(512, selectiveAckEntryCapacity(initialMTU))
	initTSN := uint32(math.MaxUint32 - 10)
	ledger.reset(initTSN)

	assert.True(t, ledger.record(initTSN+3))
	assert.True(t, ledger.record(initTSN+5))
	assert.True(t, ledger.record(initTSN+6))
	assert.True(t, ledger.record(initTSN+20))

	// Stale forwards at or below cumulative report stale without mutating state.
	assert.True(t, ledger.forward(initTSN))
	assert.True(t, ledger.forward(initTSN-1))
	assert.Equal(t, initTSN, ledger.cumulative())
	assert.True(t, ledger.hasGaps())

	// Non-stale forward clears covered held TSNs and keeps higher held TSNs.
	assert.False(t, ledger.forward(initTSN+5))
	assert.Equal(t, initTSN+5, ledger.cumulative())
	assert.True(t, ledger.hasGaps())
	_, gaps, _ := ledger.sack()
	assert.Equal(t, []gapAckBlock{
		{start: 1, end: 1},
		{start: 15, end: 15},
	}, gaps)

	// advance reports progress only for further contiguous held TSNs beyond forward.
	assert.True(t, ledger.advance())
	assert.Equal(t, initTSN+6, ledger.cumulative())
	assert.False(t, ledger.advance())
	_, gaps, _ = ledger.sack()
	assert.Equal(t, []gapAckBlock{{start: 14, end: 14}}, gaps)

	// Late DATA covered by forward is classified as duplicate.
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(initTSN+4))
	_, _, dups := ledger.sack()
	assert.Equal(t, []uint32{initTSN + 4}, dups)

	// Stale forward behind the advanced cumulative point returns stale.
	assert.True(t, ledger.forward(initTSN+5))
	assert.Equal(t, initTSN+6, ledger.cumulative())

	// Far forward clears all held TSNs in bounded time.
	farTSN := initTSN + (1<<31 - 1)
	assert.False(t, ledger.forward(farTSN))
	assert.Equal(t, farTSN, ledger.cumulative())
	assert.False(t, ledger.hasGaps())
	_, ok := ledger.highestHeld()
	assert.False(t, ok)
	_, gaps, _ = ledger.sack()
	assert.Empty(t, gaps)

	// Half-space ambiguous forward (cum + 2^31) is treated as stale without mutation.
	ambiguous := newInboundTSNLedger(512, selectiveAckEntryCapacity(initialMTU))
	ambiguous.reset(initTSN)
	assert.True(t, ambiguous.record(initTSN+2))
	assert.True(t, ambiguous.forward(initTSN+(1<<31)))
	assert.Equal(t, initTSN, ambiguous.cumulative())
	assert.True(t, ambiguous.hasGaps())
}

func testInboundTSNLedgerSackAndReset(t *testing.T) {
	t.Helper()
	ledger := newInboundTSNLedger(64, 3)
	ledger.reset(10)

	// 2 gaps + 3 duplicates with capacity 3 -> 2 gaps + 1 duplicate.
	assert.True(t, ledger.record(12))
	assert.True(t, ledger.record(14))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(10))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(9))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(8))

	cum, gaps, dups := ledger.sack()
	assert.Equal(t, uint32(10), cum)
	assert.Equal(t, []gapAckBlock{{start: 2, end: 2}, {start: 4, end: 4}}, gaps)
	assert.Equal(t, []uint32{10}, dups)

	// Duplicates are cleared by sack while gaps remain.
	_, gaps, dups = ledger.sack()
	assert.Equal(t, []gapAckBlock{{start: 2, end: 2}, {start: 4, end: 4}}, gaps)
	assert.Empty(t, dups)

	// 4 gaps + 2 duplicates with capacity 3 -> 3 gaps, 0 duplicates; 4th gap still held.
	assert.True(t, ledger.record(16))
	assert.True(t, ledger.record(18))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(10))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(9))

	_, gaps, dups = ledger.sack()
	assert.Equal(t, []gapAckBlock{
		{start: 2, end: 2},
		{start: 4, end: 4},
		{start: 6, end: 6},
	}, gaps)
	assert.Empty(t, dups)
	highest, ok := ledger.highestHeld()
	assert.True(t, ok)
	assert.Equal(t, uint32(18), highest)

	// Retained duplicates were cleared even though gaps filled capacity.
	assert.False(t, ledger.forward(18))
	_, gaps, dups = ledger.sack()
	assert.Empty(t, gaps)
	assert.Empty(t, dups)

	// reset discards gaps and retained duplicates while preserving capacity.
	assert.True(t, ledger.record(20))
	assert.Equal(t, inboundTSNDuplicate, ledger.classify(18))
	ledger.reset(100)
	assert.Equal(t, uint32(100), ledger.cumulative())
	assert.False(t, ledger.hasGaps())
	_, ok = ledger.highestHeld()
	assert.False(t, ok)
	_, gaps, dups = ledger.sack()
	assert.Empty(t, gaps)
	assert.Empty(t, dups)

	for _, d := range []uint32{100, 99, 98, 97} {
		assert.Equal(t, inboundTSNDuplicate, ledger.classify(d))
	}
	_, _, dups = ledger.sack()
	assert.Equal(t, []uint32{100, 99, 98}, dups)
}

func TestBitfunc(t *testing.T) {
	idx, ok := getFirstNonZeroBit(0xf, 0, 20)
	assert.True(t, ok)
	assert.Equal(t, 0, idx)
	_, ok = getFirstNonZeroBit(0xf<<20, 0, 20)
	assert.False(t, ok)
	idx, ok = getFirstNonZeroBit(0xf<<20, 5, 25)
	assert.True(t, ok)
	assert.Equal(t, 20, idx)
	_, ok = getFirstNonZeroBit(0xf<<20, 30, 40)
	assert.False(t, ok)
	_, ok = getFirstNonZeroBit(0, 0, 64)
	assert.False(t, ok)

	idx, ok = getFirstZeroBit(0xf, 0, 20)
	assert.True(t, ok)
	assert.Equal(t, 4, idx)
	idx, ok = getFirstZeroBit(0xf<<20, 0, 20)
	assert.True(t, ok)
	assert.Equal(t, 0, idx)
	_, ok = getFirstZeroBit(0xf<<20, 20, 24)
	assert.False(t, ok)
	idx, ok = getFirstZeroBit(0xf<<20, 30, 40)
	assert.True(t, ok)
	assert.Equal(t, 30, idx)
	_, ok = getFirstZeroBit(math.MaxUint64, 0, 64)
	assert.False(t, ok)
}
