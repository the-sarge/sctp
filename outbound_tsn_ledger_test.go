// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"net"
	"testing"

	"github.com/pion/logging"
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

		res, err := ledger.applySack(99, []gapAckBlock{{start: 2, end: 2}})
		require.NoError(t, err)
		require.Len(t, res.newlyAcked, 1)
		assert.Equal(t, 20, res.newlyAcked[0].bytesAcked)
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
		res, err := ledger.applySack(100, []gapAckBlock{{start: 2, end: 2}})
		require.NoError(t, err)
		require.Len(t, res.newlyAcked, 1)
		assert.Equal(t, 1, res.newlyAcked[0].bytesAcked)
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
		res, err := ledger.applySack(100, []gapAckBlock{{start: 2, end: 2}})
		require.NoError(t, err)
		require.Len(t, res.newlyAcked, 1)
		assert.Equal(t, 2, res.newlyAcked[0].bytesAcked)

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

func TestOutboundTSNLedgerApplySack(t *testing.T) {
	t.Run("drops SACK below cumulative point without change", func(t *testing.T) {
		ledger := newOutboundTSNLedger(101)
		first := &chunkPayloadData{userData: make([]byte, 10), beginningFragment: true, endingFragment: true}
		second := &chunkPayloadData{userData: make([]byte, 20), beginningFragment: true, endingFragment: true}
		ledger.assign(first)
		ledger.assign(second)

		res, err := ledger.applySack(99, []gapAckBlock{{start: 0, end: 0}})
		require.NoError(t, err)
		assert.False(t, res.processed)
		assert.False(t, res.cumulativeAdvanced())
		assert.False(t, res.stopT3)
		assert.Empty(t, res.newlyAcked)
		assert.Equal(t, uint32(100), ledger.cumulativeTSN())
		assert.Equal(t, uint32(100), ledger.advancedPeerAckPoint())
		assert.Equal(t, 2, ledger.retainedCount())
		assert.Equal(t, 30, ledger.outstandingBytes())
		assert.False(t, first.acked)
		assert.False(t, second.acked)
	})

	t.Run("validation errors leave ledger unchanged", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			count       int
			cum         uint32
			gaps        []gapAckBlock
			expectedErr error
		}{
			{
				name:        "missing first cumulative TSN",
				count:       0,
				cum:         100,
				expectedErr: ErrInflightQueueTSNPop,
			},
			{
				name:        "missing last cumulative TSN",
				count:       1,
				cum:         101,
				expectedErr: ErrInflightQueueTSNPop,
			},
			{
				name:        "missing gap start",
				count:       2,
				cum:         100,
				gaps:        []gapAckBlock{{start: 2, end: 2}},
				expectedErr: ErrTSNRequestNotExist,
			},
			{
				name:        "missing gap end",
				count:       2,
				cum:         100,
				gaps:        []gapAckBlock{{start: 1, end: 2}},
				expectedErr: ErrTSNRequestNotExist,
			},
			{
				name:        "zero gap offset",
				count:       2,
				cum:         100,
				gaps:        []gapAckBlock{{start: 0, end: 0}},
				expectedErr: ErrTSNRequestNotExist,
			},
			{
				name:        "reversed gap",
				count:       2,
				cum:         99,
				gaps:        []gapAckBlock{{start: 2, end: 1}},
				expectedErr: ErrTSNRequestNotExist,
			},
			{
				name:  "cumulative advance with later invalid gap does not partially mutate",
				count: 3,
				cum:   100,
				gaps: []gapAckBlock{
					{start: 1, end: 1},
					{start: 3, end: 2},
				},
				expectedErr: ErrTSNRequestNotExist,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var ledger outboundTSNLedger
				ledger.reset(100)

				chunks := make([]*chunkPayloadData, 0, tc.count)
				expectedBytes := 0
				for i := range tc.count {
					chunk := &chunkPayloadData{
						userData:          make([]byte, (i+1)*10),
						beginningFragment: true,
						endingFragment:    true,
						retransmit:        true,
					}
					expectedBytes += len(chunk.userData)
					chunks = append(chunks, chunk)
					ledger.assign(chunk)
				}

				res, err := ledger.applySack(tc.cum, tc.gaps)
				require.ErrorIs(t, err, tc.expectedErr)
				assert.False(t, res.processed)
				assert.Equal(t, uint32(99), ledger.cumulativeTSN())
				assert.Equal(t, uint32(99), ledger.advancedPeerAckPoint())
				assert.Equal(t, tc.count, ledger.retainedCount())
				assert.Equal(t, expectedBytes, ledger.outstandingBytes())

				for i, chunk := range chunks {
					tsn := uint32(100 + i) //nolint:gosec // small test index
					got, ok := ledger.retained(tsn)
					require.Truef(t, ok, "TSN %d should remain retained", tsn)
					assert.Same(t, chunk, got)
					assert.False(t, got.acked)
					assert.True(t, got.retransmit)
					assert.Len(t, got.userData, (i+1)*10)
				}
			})
		}
	})

	t.Run("cumulative advance new gaps repeated gaps overlapping gaps and C2 HTNA definitions", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(100)

		streamA := &Stream{streamIdentifier: 1}
		streamB := &Stream{streamIdentifier: 2}
		chunks := []*chunkPayloadData{
			{userData: make([]byte, 10), stream: streamA, beginningFragment: true, endingFragment: true},
			{userData: make([]byte, 20), stream: streamB, beginningFragment: true, endingFragment: true, retransmit: true},
			{userData: make([]byte, 30), stream: streamA, beginningFragment: true, endingFragment: true},
			{userData: make([]byte, 40), stream: streamB, beginningFragment: true, endingFragment: true, retransmit: true},
			{userData: make([]byte, 50), stream: streamA, beginningFragment: true, endingFragment: true},
			{userData: make([]byte, 60), stream: streamB, beginningFragment: true, endingFragment: true, retransmit: true},
		}
		for _, chunk := range chunks {
			ledger.assign(chunk)
		}

		// Gap-ack 101 and 105; earliest outstanding is 100 so stopT3 is false.
		res, err := ledger.applySack(99, []gapAckBlock{{start: 2, end: 2}, {start: 6, end: 6}})
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.False(t, res.cumulativeAdvanced())
		assert.False(t, res.stopT3)
		assert.Equal(t, uint32(99), res.prevCumulative)
		assert.Equal(t, uint32(99), res.newCumulative)
		assert.Equal(t, uint32(105), res.htna)
		assert.Equal(t, uint32(105), res.highestReportedGapEnd)
		assert.Equal(t, []ackedChunk{
			{chunk: chunks[1], bytesAcked: 20, stream: streamB},
			{chunk: chunks[5], bytesAcked: 60, stream: streamB},
		}, res.newlyAcked)
		assert.False(t, chunks[1].retransmit)
		assert.False(t, chunks[5].retransmit)
		assert.Equal(t, 6, ledger.retainedCount())
		assert.Equal(t, 130, ledger.outstandingBytes())
		assert.Same(t, chunks[4], ledger.latestOutstanding(), "latestOutstanding must skip gap-acked tail 105")

		// Advance cumulative to 101 (100 new, 101 already gap-acked), newly gap-ack 103, repeat 105.
		res, err = ledger.applySack(101, []gapAckBlock{{start: 2, end: 2}, {start: 4, end: 4}})
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.True(t, res.cumulativeAdvanced())
		assert.True(t, res.stopT3, "acknowledging earliest outstanding 100 must signal stopT3")
		assert.Equal(t, uint32(99), res.prevCumulative)
		assert.Equal(t, uint32(101), res.newCumulative)
		assert.Equal(t, uint32(103), res.htna, "HTNA must be highest newly acknowledged TSN (103), not repeated 105")
		assert.Equal(t, uint32(105), res.highestReportedGapEnd, "highestReportedGapEnd must include repeated gap 105")
		assert.Equal(t, []ackedChunk{
			{chunk: chunks[0], bytesAcked: 10, stream: streamA},
			{chunk: chunks[3], bytesAcked: 40, stream: streamB},
		}, res.newlyAcked)
		assert.False(t, chunks[3].retransmit)
		assert.Equal(t, uint32(101), ledger.cumulativeTSN())
		assert.Equal(t, uint32(101), ledger.advancedPeerAckPoint())
		assert.Equal(t, 4, ledger.retainedCount())
		assert.Equal(t, 80, ledger.outstandingBytes())

		// Repeated SACK with no newly acknowledged TSN falls back to cumulative TSN for HTNA.
		res, err = ledger.applySack(101, []gapAckBlock{{start: 2, end: 2}, {start: 4, end: 4}})
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.False(t, res.cumulativeAdvanced())
		assert.False(t, res.stopT3)
		assert.Empty(t, res.newlyAcked)
		assert.Equal(t, uint32(101), res.htna)
		assert.Equal(t, uint32(105), res.highestReportedGapEnd)

		// Overlapping gap blocks acknowledge earliest outstanding 102 once and 104 once.
		res, err = ledger.applySack(101, []gapAckBlock{{start: 1, end: 1}, {start: 1, end: 3}})
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.True(t, res.stopT3, "gap-acking earliest outstanding 102 must signal stopT3")
		assert.Equal(t, uint32(104), res.htna)
		assert.Equal(t, uint32(104), res.highestReportedGapEnd)
		assert.Equal(t, []ackedChunk{
			{chunk: chunks[2], bytesAcked: 30, stream: streamA},
			{chunk: chunks[4], bytesAcked: 50, stream: streamA},
		}, res.newlyAcked)
		assert.Zero(t, ledger.outstandingBytes())
		assert.Nil(t, ledger.latestOutstanding())
	})

	t.Run("wraps across uint32 boundary", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(math.MaxUint32)

		first := &chunkPayloadData{userData: []byte("a"), beginningFragment: true, endingFragment: true}
		second := &chunkPayloadData{userData: []byte("bb"), beginningFragment: true, endingFragment: true}
		third := &chunkPayloadData{userData: []byte("ccc"), beginningFragment: true, endingFragment: true}
		ledger.assign(first)
		ledger.assign(second)
		ledger.assign(third)

		// Gap-ack wrapped TSNs 0 and 1 first, then cumulatively ack through 1.
		gapRes, err := ledger.applySack(math.MaxUint32-1, []gapAckBlock{{start: 2, end: 3}})
		require.NoError(t, err)
		assert.True(t, gapRes.processed)
		assert.False(t, gapRes.stopT3)
		assert.Equal(t, uint32(1), gapRes.htna)
		assert.Equal(t, uint32(1), gapRes.highestReportedGapEnd)
		assert.Equal(t, []ackedChunk{
			{chunk: second, bytesAcked: 2},
			{chunk: third, bytesAcked: 3},
		}, gapRes.newlyAcked)

		cumRes, err := ledger.applySack(1, nil)
		require.NoError(t, err)
		assert.True(t, cumRes.processed)
		assert.True(t, cumRes.cumulativeAdvanced())
		assert.True(t, cumRes.stopT3)
		assert.Equal(t, uint32(math.MaxUint32-1), cumRes.prevCumulative)
		assert.Equal(t, uint32(1), cumRes.newCumulative)
		assert.Equal(t, uint32(math.MaxUint32), cumRes.htna)
		assert.Equal(t, uint32(1), cumRes.highestReportedGapEnd)
		assert.Equal(t, []ackedChunk{{chunk: first, bytesAcked: 1}}, cumRes.newlyAcked)
		assert.Zero(t, ledger.retainedCount())
		assert.Zero(t, ledger.outstandingBytes())
		assert.Equal(t, uint32(1), ledger.cumulativeTSN())
		assert.Equal(t, uint32(1), ledger.advancedPeerAckPoint())
	})

	t.Run("handles uint16 max gap offset", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(100)

		var target *chunkPayloadData
		for range math.MaxUint16 {
			chunk := &chunkPayloadData{userData: []byte("x"), beginningFragment: true, endingFragment: true}
			ledger.assign(chunk)
			target = chunk
		}
		tsnInGap := ledger.cumulativeTSN() + math.MaxUint16
		require.Equal(t, tsnInGap, target.tsn)

		res, err := ledger.applySack(ledger.cumulativeTSN(), []gapAckBlock{{start: math.MaxUint16, end: math.MaxUint16}})
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.False(t, res.stopT3)
		assert.Equal(t, tsnInGap, res.htna)
		assert.Equal(t, tsnInGap, res.highestReportedGapEnd)
		assert.Equal(t, []ackedChunk{{chunk: target, bytesAcked: 1}}, res.newlyAcked)

		got, ok := ledger.retained(tsnInGap)
		require.True(t, ok)
		assert.Same(t, target, got)
		assert.True(t, got.acked)
	})

	t.Run("raises advanced peer ack point to published cumulative point without regressing", func(t *testing.T) {
		var ledger outboundTSNLedger
		ledger.reset(100)

		reliable := &chunkPayloadData{userData: []byte("r"), beginningFragment: true, endingFragment: true}
		abandoned1 := &chunkPayloadData{userData: []byte("a1"), beginningFragment: true, endingFragment: true, _abandoned: true}
		abandoned2 := &chunkPayloadData{userData: []byte("a2"), beginningFragment: true, endingFragment: true, _abandoned: true}
		ledger.assign(reliable)
		ledger.assign(abandoned1)
		ledger.assign(abandoned2)

		// Publishing cumulative 100 raises advancedPeerAckPoint from 99 to 100 atomically.
		res, err := ledger.applySack(100, nil)
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.True(t, res.cumulativeAdvanced())
		assert.Equal(t, uint32(100), ledger.cumulativeTSN())
		assert.Equal(t, uint32(100), ledger.advancedPeerAckPoint())

		// Walking the abandoned prefix advances advancedPeerAckPoint to 102.
		assert.True(t, ledger.advanceAbandoned())
		assert.Equal(t, uint32(102), ledger.advancedPeerAckPoint())

		// A later cumulative advance to 101 must not regress advancedPeerAckPoint below 102.
		res, err = ledger.applySack(101, nil)
		require.NoError(t, err)
		assert.True(t, res.processed)
		assert.Equal(t, uint32(101), ledger.cumulativeTSN())
		assert.Equal(t, uint32(102), ledger.advancedPeerAckPoint())
		assert.Equal(t, []ackedChunk{{chunk: abandoned1, bytesAcked: 2}}, res.newlyAcked)
	})
}

func TestT3RtxMarksOutstandingNonAbandonedChunks(t *testing.T) {
	assoc, err := createServerAssociation(Config{
		NetConn:       struct{ net.Conn }{},
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assoc.closeAllTimers()
		assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
	})

	assoc.outboundTSNLedger.reset(100)

	newChunk := func() *chunkPayloadData {
		return &chunkPayloadData{
			streamIdentifier:     1,
			streamSequenceNumber: 1,
			beginningFragment:    true,
			endingFragment:       true,
			userData:             []byte("x"),
			nSent:                1,
		}
	}

	outstandingFirst := newChunk()
	gapAcked := newChunk()
	abandoned := newChunk()
	abandoned.setAbandoned(true)
	outstandingLast := newChunk()

	assoc.outboundTSNLedger.assign(outstandingFirst)
	assoc.outboundTSNLedger.assign(gapAcked)
	assoc.outboundTSNLedger.assign(abandoned)
	assoc.outboundTSNLedger.assign(outstandingLast)

	_, err = assoc.outboundTSNLedger.applySack(99, []gapAckBlock{{start: 2, end: 2}})
	require.NoError(t, err)

	assoc.lock.Lock()
	assoc.onRetransmissionTimeout(timerT3RTX, 1)
	assoc.lock.Unlock()

	for _, tc := range []struct {
		tsn            uint32
		expectedChunk  *chunkPayloadData
		wantRetransmit bool
		desc           string
	}{
		{tsn: 100, expectedChunk: outstandingFirst, wantRetransmit: true, desc: "first outstanding chunk should be marked for retransmission"},
		{tsn: 101, expectedChunk: gapAcked, wantRetransmit: false, desc: "gap-acknowledged chunk must not be marked for retransmission"},
		{tsn: 102, expectedChunk: abandoned, wantRetransmit: false, desc: "abandoned chunk must not be marked for retransmission"},
		{tsn: 103, expectedChunk: outstandingLast, wantRetransmit: true, desc: "last outstanding chunk should be marked for retransmission"},
	} {
		got, ok := assoc.outboundTSNLedger.retained(tc.tsn)
		require.Truef(t, ok, "TSN %d should remain retained after T3-rtx", tc.tsn)
		assert.Same(t, tc.expectedChunk, got)
		assert.Equal(t, tc.wantRetransmit, got.retransmit, tc.desc)
	}
}
