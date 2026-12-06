// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReceivePayloadQueue(t *testing.T) {
	maxOffset := uint32(512)
	payloadQueue := newReceivePayloadQueue(maxOffset, selectiveAckEntryCapacity(initialMTU))
	initTSN := uint32(math.MaxUint32 - 10)
	payloadQueue.init(initTSN - 2)
	assert.Equal(t, initTSN-2, payloadQueue.getcumulativeTSN())
	assert.Zero(t, payloadQueue.size())
	_, ok := payloadQueue.getLastTSNReceived()
	assert.False(t, ok)
	assert.Empty(t, payloadQueue.getGapAckBlocks(payloadQueue.size()))
	// force pop empy queue to advance cumulative TSN
	assert.False(t, payloadQueue.pop(true))
	assert.Equal(t, initTSN-1, payloadQueue.getcumulativeTSN())
	assert.Zero(t, payloadQueue.size())
	assert.Empty(t, payloadQueue.getGapAckBlocks(payloadQueue.size()))

	nextTSN := initTSN + maxOffset - 1
	assert.True(t, payloadQueue.push(nextTSN))
	assert.Equal(t, 1, payloadQueue.size())
	lastTSN, ok := payloadQueue.getLastTSNReceived()
	assert.Truef(t, lastTSN == nextTSN && ok, "lastTSN:%d, ok:%t", lastTSN, ok)
	assert.True(t, payloadQueue.hasChunk(nextTSN))

	assert.True(t, payloadQueue.push(initTSN))
	assert.Equal(t, inboundTSNDuplicate, payloadQueue.classify(initTSN-1))
	assert.Equal(t, inboundTSNBeyondHorizon, payloadQueue.classify(initTSN+maxOffset))
	assert.False(t, payloadQueue.push(initTSN+maxOffset))
	assert.Equal(t, inboundTSNFresh, payloadQueue.classify(nextTSN-1))
	assert.EqualValues(t, []uint32{initTSN - 1}, payloadQueue.popDuplicates())
	assert.Equal(t, 2, payloadQueue.size())

	gaps := payloadQueue.getGapAckBlocks(payloadQueue.size())
	assert.EqualValues(t, []gapAckBlock{
		{start: uint16(1), end: uint16(1)},
		{start: uint16(maxOffset), end: uint16(maxOffset)},
	}, gaps)

	assert.True(t, payloadQueue.pop(false))
	assert.Equal(t, 1, payloadQueue.size())
	assert.Equal(t, initTSN, payloadQueue.cumulativeTSN)
	assert.False(t, payloadQueue.pop(false))
	assert.Equal(t, initTSN, payloadQueue.cumulativeTSN)

	size := payloadQueue.size()
	// push tsn with two gap
	// tsnRange [[start,end]...]
	tsnRange := [][]uint32{
		{initTSN + 5, initTSN + 6},
		{initTSN + 9, initTSN + 140},
	}
	range0, range1 := tsnRange[0], tsnRange[1]
	for tsn := range0[0]; sna32LTE(tsn, range0[1]); tsn++ {
		assert.True(t, payloadQueue.push(tsn))
		assert.False(t, payloadQueue.pop(false))
		assert.True(t, payloadQueue.hasChunk(tsn))
	}
	size += int(range0[1] - range0[0] + 1)

	for tsn := range1[0]; sna32LTE(tsn, range1[1]); tsn++ {
		assert.True(t, payloadQueue.push(tsn))
		assert.False(t, payloadQueue.pop(false))
		assert.True(t, payloadQueue.hasChunk(tsn))
	}
	size += int(range1[1] - range1[0] + 1)

	assert.Equal(t, size, payloadQueue.size())
	gaps = payloadQueue.getGapAckBlocks(payloadQueue.size())
	assert.EqualValues(t, []gapAckBlock{
		//nolint:gosec // G115
		{start: uint16(range0[0] - initTSN), end: uint16(range0[1] - initTSN)},
		//nolint:gosec // G115
		{start: uint16(range1[0] - initTSN), end: uint16(range1[1] - initTSN)},
		//nolint:gosec // G115
		{start: uint16(nextTSN - initTSN), end: uint16(nextTSN - initTSN)},
	}, gaps)

	// push does not record duplicates; classify records duplicates up to capacity.
	assert.False(t, payloadQueue.push(initTSN-2))
	assert.Empty(t, payloadQueue.popDuplicates())

	assert.Equal(t, inboundTSNDuplicate, payloadQueue.classify(initTSN-2))
	assert.Equal(t, inboundTSNDuplicate, payloadQueue.classify(range0[0]))
	assert.Equal(t, inboundTSNDuplicate, payloadQueue.classify(range0[0]))
	assert.Equal(t, inboundTSNDuplicate, payloadQueue.classify(nextTSN))
	assert.Equal(t, inboundTSNBeyondHorizon, payloadQueue.classify(initTSN+maxOffset+1))
	duplicates := payloadQueue.popDuplicates()
	assert.EqualValues(t, []uint32{initTSN - 2, range0[0], range0[0], nextTSN}, duplicates)

	// force pop to advance cumulativeTSN to fill the gap [initTSN, initTSN+4]
	for tsn := initTSN + 1; sna32LT(tsn, range0[0]); tsn++ {
		assert.False(t, payloadQueue.pop(true))
		assert.Equal(t, size, payloadQueue.size())
		assert.Equal(t, tsn, payloadQueue.cumulativeTSN)
	}

	for tsn := range0[0]; sna32LTE(tsn, range0[1]); tsn++ {
		assert.True(t, payloadQueue.pop(false))
		assert.Equal(t, tsn, payloadQueue.getcumulativeTSN())
	}
	assert.False(t, payloadQueue.pop(false))
	cumulativeTSN := payloadQueue.getcumulativeTSN()
	assert.Equal(t, range0[1], cumulativeTSN)
	gaps = payloadQueue.getGapAckBlocks(payloadQueue.size())
	assert.EqualValues(t, []gapAckBlock{
		//nolint:gosec // G115
		{start: uint16(range1[0] - range0[1]), end: uint16(range1[1] - range0[1])},
		//nolint:gosec // G115
		{start: uint16(nextTSN - range0[1]), end: uint16(nextTSN - range0[1])},
	}, gaps)

	// fill the gap with received tsn
	for tsn := range0[1] + 1; sna32LT(tsn, range1[0]); tsn++ {
		assert.True(t, payloadQueue.push(tsn), tsn)
	}
	for tsn := range0[1] + 1; sna32LTE(tsn, range1[1]); tsn++ {
		assert.True(t, payloadQueue.pop(false))
		assert.Equal(t, tsn, payloadQueue.getcumulativeTSN())
	}
	assert.False(t, payloadQueue.pop(false))
	assert.Equal(t, range1[1], payloadQueue.getcumulativeTSN())
	gaps = payloadQueue.getGapAckBlocks(payloadQueue.size())
	assert.EqualValues(t, []gapAckBlock{
		//nolint:gosec // G115
		{start: uint16(nextTSN - range1[1]), end: uint16(nextTSN - range1[1])},
	}, gaps)

	// gap block cross end tsn
	endTSN := maxOffset - 1
	for tsn := nextTSN + 1; sna32LTE(tsn, endTSN); tsn++ {
		assert.True(t, payloadQueue.push(tsn))
	}
	gaps = payloadQueue.getGapAckBlocks(payloadQueue.size())
	assert.EqualValues(t, []gapAckBlock{
		//nolint:gosec // G115
		{start: uint16(nextTSN - range1[1]), end: uint16(endTSN - range1[1])},
	}, gaps)

	assert.NotEmpty(t, payloadQueue.getGapAckBlocksString())

	t.Run("classify order across wrap, horizon, and duplicate bound", func(t *testing.T) {
		const horizon = uint32(64)
		cumTSN := uint32(math.MaxUint32 - 4)
		queue := newReceivePayloadQueue(horizon, 2)
		queue.init(cumTSN)
		assert.True(t, queue.push(cumTSN+3))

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
			assert.Equal(t, tc.want, queue.classify(tc.tsn), tc.name)
		}

		// Capacity 2 retains only the first two duplicates in arrival order.
		assert.Equal(t, []uint32{cumTSN - 1, cumTSN}, queue.popDuplicates())
		assert.Empty(t, queue.popDuplicates())

		// Re-initializing clears retained duplicates while preserving capacity.
		assert.Equal(t, inboundTSNDuplicate, queue.classify(cumTSN))
		queue.init(cumTSN)
		assert.Empty(t, queue.popDuplicates())

		// Zero capacity classifies duplicates without retaining reports.
		zeroCap := newReceivePayloadQueue(horizon, 0)
		zeroCap.init(cumTSN)
		assert.Equal(t, inboundTSNDuplicate, zeroCap.classify(cumTSN))
		assert.Empty(t, zeroCap.popDuplicates())
	})

	t.Run("default-sized ring is wrap-safe across uint32 wrap", func(t *testing.T) {
		queue := newReceivePayloadQueue(getMaxTSNOffset(initialRecvBufSize), selectiveAckEntryCapacity(initialMTU))
		assert.Equal(t, uint32(8448), queue.maxTSNOffset)
		queue.init(0xffffeffe)

		assert.True(t, queue.push(0))
		assert.Equal(t, inboundTSNFresh, queue.classify(0xfffff000))
		assert.Empty(t, queue.popDuplicates())

		assert.True(t, queue.push(0xfffff000))
		assert.True(t, queue.hasChunk(0xfffff000))
		assert.True(t, queue.hasChunk(0))
		assert.Equal(t, 2, queue.size())
		assert.Equal(t, []gapAckBlock{
			{start: 2, end: 2},
			{start: 4098, end: 4098},
		}, queue.getGapAckBlocks(2))

		assert.Equal(t, inboundTSNDuplicate, queue.classify(0xfffff000))
		assert.Equal(t, inboundTSNDuplicate, queue.classify(0))
		assert.Equal(t, []uint32{0xfffff000, 0}, queue.popDuplicates())

		queue.advanceCumulativeTSN(0xfffff000)
		assert.False(t, queue.hasChunk(0xfffff000))
		assert.True(t, queue.hasChunk(0))
		assert.Equal(t, 1, queue.size())
		assert.Equal(t, []gapAckBlock{{start: 4096, end: 4096}}, queue.getGapAckBlocks(2))

		queue.advanceCumulativeTSN(0)
		assert.False(t, queue.hasChunk(0))
		assert.Zero(t, queue.size())
		assert.Empty(t, queue.getGapAckBlocks(2))
	})
}

func TestReceivePayloadQueueAdvanceCumulativeTSN(t *testing.T) {
	payloadQueue := newReceivePayloadQueue(512, selectiveAckEntryCapacity(initialMTU))
	initTSN := uint32(math.MaxUint32 - 10)
	payloadQueue.init(initTSN)

	assert.True(t, payloadQueue.push(initTSN+3))
	assert.True(t, payloadQueue.push(initTSN+5))
	assert.True(t, payloadQueue.push(initTSN+20))

	payloadQueue.advanceCumulativeTSN(initTSN + 5)

	assert.Equal(t, initTSN+5, payloadQueue.getcumulativeTSN())
	assert.Equal(t, 1, payloadQueue.size())
	assert.False(t, payloadQueue.hasChunk(initTSN+3))
	assert.False(t, payloadQueue.hasChunk(initTSN+5))
	assert.True(t, payloadQueue.hasChunk(initTSN+20))
	assert.EqualValues(t, []gapAckBlock{{start: 15, end: 15}}, payloadQueue.getGapAckBlocks(payloadQueue.size()))

	payloadQueue.advanceCumulativeTSN(initTSN + 4)

	assert.Equal(t, initTSN+5, payloadQueue.getcumulativeTSN())
	assert.Equal(t, 1, payloadQueue.size())
	assert.True(t, payloadQueue.hasChunk(initTSN+20))

	newCumulativeTSN := initTSN + (1<<31 - 1)
	payloadQueue.advanceCumulativeTSN(newCumulativeTSN)

	assert.Equal(t, newCumulativeTSN, payloadQueue.getcumulativeTSN())
	assert.Zero(t, payloadQueue.size())
	_, ok := payloadQueue.getLastTSNReceived()
	assert.False(t, ok)
	assert.Empty(t, payloadQueue.getGapAckBlocks(payloadQueue.size()))

	ambiguousPayloadQueue := newReceivePayloadQueue(512, selectiveAckEntryCapacity(initialMTU))
	ambiguousPayloadQueue.init(initTSN)
	ambiguousPayloadQueue.advanceCumulativeTSN(initTSN + (1 << 31))

	assert.Equal(t, initTSN, ambiguousPayloadQueue.getcumulativeTSN())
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
