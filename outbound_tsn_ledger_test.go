// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOutboundTSNLedgerAssign(t *testing.T) {
	t.Run("assigns sequential TSNs tracks bytes and yields outstanding in TSN order", func(t *testing.T) {
		ledger := newOutboundTSNLedger(100)

		assert.Equal(t, uint32(100), ledger.nextTSN())
		assert.Equal(t, uint32(99), ledger.cumulativeTSN())
		assert.Equal(t, uint32(99), ledger.advancedPeerAckPoint())
		assert.Zero(t, ledger.retainedCount())
		assert.Zero(t, ledger.outstandingBytes())

		first := &chunkPayloadData{userData: make([]byte, 10), beginningFragment: true, endingFragment: true}
		second := &chunkPayloadData{userData: make([]byte, 20), beginningFragment: true, endingFragment: true}
		third := &chunkPayloadData{
			userData:          make([]byte, 30),
			beginningFragment: true,
			endingFragment:    true,
			_abandoned:        true,
		}

		ledger.assign(first)
		ledger.assign(second)
		ledger.assign(third)

		assert.Equal(t, uint32(100), first.tsn)
		assert.Equal(t, uint32(101), second.tsn)
		assert.Equal(t, uint32(102), third.tsn)
		assert.Equal(t, uint32(103), ledger.nextTSN())
		assert.Equal(t, 3, ledger.retainedCount())
		assert.Equal(t, 60, ledger.outstandingBytes())
		assert.True(t, third.abandoned())

		ackedBytes := ledger.inflightQueue.markAsAcked(101)
		assert.Equal(t, 20, ackedBytes)
		assert.Equal(t, 3, ledger.retainedCount())
		assert.Equal(t, 40, ledger.outstandingBytes())

		got, ok := ledger.retained(100)
		require.True(t, ok)
		assert.Same(t, first, got)

		got, ok = ledger.retained(101)
		require.True(t, ok)
		assert.Same(t, second, got)
		assert.True(t, got.acked)

		got, ok = ledger.retained(102)
		require.True(t, ok)
		assert.Same(t, third, got)

		_, ok = ledger.retained(103)
		assert.False(t, ok)

		var outstandingTSNs []uint32
		for chunk := range ledger.outstanding() {
			outstandingTSNs = append(outstandingTSNs, chunk.tsn)
		}
		assert.Equal(t, []uint32{100, 102}, outstandingTSNs,
			"outstanding must yield unacknowledged chunks in TSN order including abandoned ones")

		var firstOnly []uint32
		for chunk := range ledger.outstanding() {
			firstOnly = append(firstOnly, chunk.tsn)

			break
		}
		assert.Equal(t, []uint32{100}, firstOnly)

		ledger.reset(500)
		assert.Equal(t, uint32(500), ledger.nextTSN())
		assert.Equal(t, uint32(499), ledger.cumulativeTSN())
		assert.Equal(t, uint32(499), ledger.advancedPeerAckPoint())
		assert.Zero(t, ledger.retainedCount())
		assert.Zero(t, ledger.outstandingBytes())

		_, ok = ledger.retained(100)
		assert.False(t, ok)

		var afterReset []uint32
		for chunk := range ledger.outstanding() {
			afterReset = append(afterReset, chunk.tsn)
		}
		assert.Empty(t, afterReset)
	})

	t.Run("wraps across uint32 boundary", func(t *testing.T) {
		ledger := newOutboundTSNLedger(math.MaxUint32)
		assert.Equal(t, uint32(math.MaxUint32-1), ledger.cumulativeTSN())
		assert.Equal(t, uint32(math.MaxUint32-1), ledger.advancedPeerAckPoint())

		first := &chunkPayloadData{userData: []byte("a")}
		second := &chunkPayloadData{userData: []byte("bb")}
		ledger.assign(first)
		ledger.assign(second)

		assert.Equal(t, uint32(math.MaxUint32), first.tsn)
		assert.Equal(t, uint32(0), second.tsn)
		assert.Equal(t, uint32(1), ledger.nextTSN())

		var outstandingTSNs []uint32
		for chunk := range ledger.outstanding() {
			outstandingTSNs = append(outstandingTSNs, chunk.tsn)
		}
		assert.Equal(t, []uint32{math.MaxUint32, 0}, outstandingTSNs)
	})
}

func TestOutboundTSNLedgerAdvanceAbandoned(t *testing.T) {
	t.Run("stops before gap-acknowledged non-abandoned chunk", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(101)

		abandonedChunk := &chunkPayloadData{
			userData:          []byte("a"),
			beginningFragment: true,
			endingFragment:    true,
			_abandoned:        true,
		}
		gapAckedChunk := &chunkPayloadData{
			userData:          []byte("b"),
			beginningFragment: true,
			endingFragment:    true,
		}
		ledger.assign(abandonedChunk)
		ledger.assign(gapAckedChunk)
		assert.Equal(t, 1, ledger.inflightQueue.markAsAcked(102))
		assert.True(t, gapAckedChunk.allInflight())
		assert.False(t, gapAckedChunk.abandoned())

		needForward := ledger.advanceAbandoned()
		assert.True(t, needForward)
		assert.Equal(t, uint32(101), ledger.advancedPeerAckPoint())
		assert.Equal(t, uint32(100), ledger.cumulativeTSN())

		// Calling again with no newly abandoned chunks still reports FORWARD-TSN needed.
		assert.True(t, ledger.advanceAbandoned())
		assert.Equal(t, uint32(101), ledger.advancedPeerAckPoint())
	})

	t.Run("passes outstanding and gap-acknowledged fragments of an abandoned message", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(101)

		frag0 := &chunkPayloadData{
			userData:          []byte("f0"),
			beginningFragment: true,
			_abandoned:        true,
			_unsentFragments:  3,
		}
		frag1 := &chunkPayloadData{
			userData: []byte("f1"),
			head:     frag0,
		}
		frag2 := &chunkPayloadData{
			userData:       []byte("f2"),
			head:           frag0,
			endingFragment: true,
		}
		ledger.assign(frag0)
		ledger.assign(frag1)
		assert.Equal(t, 2, ledger.inflightQueue.markAsAcked(102))

		// Ending fragment has no TSN yet, so the walk must not advance.
		assert.False(t, frag0.allInflight())
		assert.False(t, ledger.advanceAbandoned())
		assert.Equal(t, uint32(100), ledger.advancedPeerAckPoint())

		// Assigning the ending fragment completes the message and allows the walk through all three.
		ledger.assign(frag2)
		assert.True(t, frag0.allInflight())

		needForward := ledger.advanceAbandoned()
		assert.True(t, needForward)
		assert.Equal(t, uint32(103), ledger.advancedPeerAckPoint())
	})

	t.Run("does not advance when abandoned latch is set without ending fragment TSN", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(101)

		partial := &chunkPayloadData{
			userData:          []byte("p0"),
			beginningFragment: true,
			endingFragment:    false,
			_abandoned:        true,
			_unsentFragments:  2,
		}
		ledger.assign(partial)
		assert.False(t, partial.allInflight())

		needForward := ledger.advanceAbandoned()
		assert.False(t, needForward)
		assert.Equal(t, uint32(100), ledger.advancedPeerAckPoint())
	})

	t.Run("passes remaining abandoned fragments after first fragment was cumulatively acknowledged", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(101)

		ackedHead := &chunkPayloadData{
			tsn:               100,
			userData:          []byte("h0"),
			beginningFragment: true,
			_abandoned:        true,
			_unsentFragments:  2,
		}
		frag1 := &chunkPayloadData{
			userData: []byte("h1"),
			head:     ackedHead,
		}
		frag2 := &chunkPayloadData{
			userData:       []byte("h2"),
			head:           ackedHead,
			endingFragment: true,
		}
		ledger.assign(frag1)
		ledger.assign(frag2)
		assert.True(t, ackedHead.allInflight())

		needForward := ledger.advanceAbandoned()
		assert.True(t, needForward)
		assert.Equal(t, uint32(102), ledger.advancedPeerAckPoint())
	})
}
