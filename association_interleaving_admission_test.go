// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordedIDataAssignment struct {
	tsn   uint32
	sid   uint16
	mid   uint32
	fsn   uint32
	len   int
	begin bool
	end   bool
}

// peakMessageOverlap computes peak message overlap in original assignment order
// from observed I-DATA chunks and an independent map of (sid, mid) -> full length.
func peakMessageOverlap(t *testing.T, assignments []recordedIDataAssignment, msgLens map[[2]uint32]uint64) uint64 {
	t.Helper()

	type progress struct {
		seenBytes uint64
		totalLen  uint64
	}
	active := map[[2]uint32]*progress{}
	var (
		current uint64
		peak    uint64
	)

	for _, a := range assignments {
		key := [2]uint32{uint32(a.sid), a.mid}
		total, ok := msgLens[key]
		require.True(t, ok, "unknown message key sid=%d mid=%d", a.sid, a.mid)

		p, started := active[key]
		if !started {
			p = &progress{totalLen: total}
			active[key] = p
			current += total
		}
		if current > peak {
			peak = current
		}
		require.GreaterOrEqual(t, a.len, 0)
		p.seenBytes += uint64(a.len) //nolint:gosec // checked non-negative above
		require.LessOrEqual(t, p.seenBytes, p.totalLen, "observed bytes exceed original message length for sid=%d mid=%d", a.sid, a.mid)
		if p.seenBytes == p.totalLen {
			delete(active, key)
			current -= total
		}
	}

	return peak
}

func newRoundRobinInterleavingDriver(t *testing.T, mtu, peerCredit uint32, extraOpts ...AssociationOption) *Association {
	t.Helper()

	opts := []AssociationOption{
		WithEnableInterleaving(true),
		WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
	}
	opts = append(opts, extraOpts...)

	peer := defaultTestPeer()
	peer.interleaving = true
	peer.receiveCredit = peerCredit

	return newEstablishedTestAssociation(t, testAssociationSetup{
		config: Config{
			MTU:     mtu,
			MinCwnd: 65536,
		},
		options:     opts,
		localTSN:    1000,
		hasLocalTSN: true,
	}, peer)
}

func ackCumulative(t *testing.T, assoc *Association, cumTSN, arwnd uint32) {
	t.Helper()

	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	require.NoError(t, assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck:               cumTSN,
		advertisedReceiverWindowCredit: arwnd,
	}))
}

func gatherOneIData(t *testing.T, assoc *Association) *chunkPayloadData {
	t.Helper()

	assoc.lock.Lock()
	// Limit burst allowance to one MTU packet so each gather emits one fragment
	// when testing fine-grained turn order and per-fragment replenishment.
	allowance := dataBurstAllowance{enabled: true, remaining: int64(assoc.MTU()) * tlrUnitsPerMTU}
	groups, _ := assoc.popPendingDataChunksToSend(&allowance)
	assoc.lock.Unlock()

	require.Len(t, groups, 1, "expected exactly one packet group")
	require.Len(t, groups[0], 1, "expected exactly one DATA chunk in group")
	chunk, ok := groups[0][0].(*chunkPayloadData)
	require.True(t, ok)

	return chunk
}

func TestInterleavingRoundRobinAdmission_ThreeStreamsAt6144(t *testing.T) {
	// At MTU 1056, I-DATA max payload is 1024 bytes.
	// Queue three 3072-byte messages in rotation order A (1), B (2), C (3) at B = 6144.
	// Expected original assignments: A, B, A, B, A, C (then remaining B and C fragments).
	assoc := newRoundRobinInterleavingDriver(t, 1056, 6144)

	streamA, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	streamB, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	streamC, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	_, err = streamA.Write(bytes.Repeat([]byte{'A'}, 3072))
	require.NoError(t, err)
	_, err = streamB.Write(bytes.Repeat([]byte{'B'}, 3072))
	require.NoError(t, err)
	_, err = streamC.Write(bytes.Repeat([]byte{'C'}, 3072))
	require.NoError(t, err)

	msgLens := map[[2]uint32]uint64{
		{1, 0}: 3072,
		{2, 0}: 3072,
		{3, 0}: 3072,
	}

	var assignments []recordedIDataAssignment
	for range 9 {
		c := gatherOneIData(t, assoc)
		assignments = append(assignments, recordedIDataAssignment{
			tsn:   c.tsn,
			sid:   c.streamIdentifier,
			mid:   c.messageIdentifier,
			fsn:   c.fragmentSequenceNumber,
			len:   len(c.userData),
			begin: c.beginningFragment,
			end:   c.endingFragment,
		})
		// Acknowledge cumulatively with ample live transport credit so only admission governs order.
		ackCumulative(t, assoc, c.tsn, 65536)
	}

	gotPrefix := []uint16{
		assignments[0].sid,
		assignments[1].sid,
		assignments[2].sid,
		assignments[3].sid,
		assignments[4].sid,
		assignments[5].sid,
	}
	assert.Equal(t, []uint16{1, 2, 1, 2, 1, 3}, gotPrefix, "C must start sixth alongside unfinished B")
	assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(6144))
}

func TestInterleavingRoundRobinAdmission_WaitingMessageGetsFirstSufficientTurn(t *testing.T) {
	// At B = 4096, MTU 1056: queue 2048 on A (1), 3072 on M (2), 2048 on B (3).
	// Replenish A and B with 2048-byte messages; M must start at the first sufficient opening
	// (right after A's first message finishes) without being bypassed by B or A's refill.
	assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)

	streamA, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	streamM, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	streamB, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	_, err = streamA.Write(bytes.Repeat([]byte{'a'}, 2048))
	require.NoError(t, err)
	_, err = streamM.Write(bytes.Repeat([]byte{'m'}, 3072))
	require.NoError(t, err)
	_, err = streamB.Write(bytes.Repeat([]byte{'b'}, 2048))
	require.NoError(t, err)

	msgLens := map[[2]uint32]uint64{
		{1, 0}: 2048,
		{2, 0}: 3072,
		{3, 0}: 2048,
	}

	var assignments []recordedIDataAssignment
	aRefills := 0
	bRefills := 0
	mStartedAt := -1

	for step := range 15 {
		c := gatherOneIData(t, assoc)
		assignments = append(assignments, recordedIDataAssignment{
			tsn:   c.tsn,
			sid:   c.streamIdentifier,
			mid:   c.messageIdentifier,
			fsn:   c.fragmentSequenceNumber,
			len:   len(c.userData),
			begin: c.beginningFragment,
			end:   c.endingFragment,
		})
		if c.streamIdentifier == 2 && mStartedAt == -1 {
			mStartedAt = step
		}
		ackCumulative(t, assoc, c.tsn, 65536)

		// Replenish A and B as soon as their current message finishes.
		if c.streamIdentifier == 1 && c.endingFragment && aRefills < 2 {
			aRefills++
			_, err = streamA.Write(bytes.Repeat([]byte{'A'}, 2048))
			require.NoError(t, err)
			msgLens[[2]uint32{1, uint32(aRefills)}] = 2048
		}
		if c.streamIdentifier == 3 && c.endingFragment && bRefills < 2 {
			bRefills++
			_, err = streamB.Write(bytes.Repeat([]byte{'B'}, 2048))
			require.NoError(t, err)
			msgLens[[2]uint32{3, uint32(bRefills)}] = 2048
		}
	}

	// Step 0: A0 (starts A, overlap 2048).
	// Step 1: M (3072) cannot fit alongside A (2048) at B=4096 -> A1 finishes A (overlap 0).
	// Step 2: M0 MUST start now (first sufficient turn), before B0 or A's refill!
	require.Equal(t, 2, mStartedAt, "3072-byte waiting message must start on the first sufficient turn")
	assert.Equal(t, []uint16{1, 1, 2, 2, 2}, []uint16{
		assignments[0].sid,
		assignments[1].sid,
		assignments[2].sid,
		assignments[3].sid,
		assignments[4].sid,
	})
	assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(4096))
}

func TestInterleavingRoundRobinAdmission_SingleFragmentAndBurstRefusalRetry(t *testing.T) {
	t.Run("single fragment acquires and releases in one assignment and checks fit", func(t *testing.T) {
		// B = 4096, MTU 1056 (1024-byte fragments).
		// Stream 1: 3072 (3 frags).
		// Stream 2: 1024 (1 frag) -> fits alongside stream 1 (3072 + 1024 == 4096) and releases immediately!
		// Stream 3: 1024 (1 frag) -> ALSO fits alongside stream 1 right after stream 2 released!
		// Stream 4: 1025 (2 frags: 1024 + 1) -> does NOT fit alongside stream 1 (3072 + 1025 > 4096).
		assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)
		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s4, err := assoc.OpenStream(4, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{1}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{2}, 1024))
		require.NoError(t, err)
		_, err = s3.Write(bytes.Repeat([]byte{3}, 1024))
		require.NoError(t, err)
		_, err = s4.Write(bytes.Repeat([]byte{4}, 1025))
		require.NoError(t, err)

		msgLens := map[[2]uint32]uint64{
			{1, 0}: 3072,
			{2, 0}: 1024,
			{3, 0}: 1024,
			{4, 0}: 1025,
		}

		var assignments []recordedIDataAssignment
		var sids []uint16
		for range 7 {
			c := gatherOneIData(t, assoc)
			sids = append(sids, c.streamIdentifier)
			assignments = append(assignments, recordedIDataAssignment{
				tsn: c.tsn, sid: c.streamIdentifier, mid: c.messageIdentifier,
				fsn: c.fragmentSequenceNumber, len: len(c.userData),
				begin: c.beginningFragment, end: c.endingFragment,
			})
			ackCumulative(t, assoc, c.tsn, 65536)
		}

		// Order:
		// 0: s1 frag 0 (active=3072)
		// 1: s2 single frag 1024 (3072+1024<=4096 -> acquires and releases immediately, active=3072)
		// 2: s3 single frag 1024 (3072+1024<=4096 -> acquires and releases immediately, active=3072)
		// 3: s4 (1025) cannot fit -> s1 frag 1 (active=3072)
		// 4: s4 still cannot fit -> s1 frag 2 (releases s1, active=0)
		// 5: s4 frag 0 (active=1025)
		// 6: s4 frag 1 (releases s4, active=0)
		assert.Equal(t, []uint16{1, 2, 3, 1, 1, 4, 4}, sids)
		assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(4096))
	})

	t.Run("single fragment exceeding remaining capacity is blocked until opening", func(t *testing.T) {
		// B = 3500, MTU 1056: s1 has 3072 (3 frags), s2 has 500 (1 frag; 3072+500=3572 > 3500).
		assoc := newRoundRobinInterleavingDriver(t, 1056, 3500)
		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{1}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{2}, 500))
		require.NoError(t, err)

		var sids []uint16
		for range 4 {
			c := gatherOneIData(t, assoc)
			sids = append(sids, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 1, 1, 2}, sids)
	})

	t.Run("burst refusal preserves pinned selection, rwnd, queue totals, and overlap", func(t *testing.T) {
		assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)
		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 2048)) // 2x1024
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'B'}, 2048)) // 2x1024
		require.NoError(t, err)

		// Exhaust burst allowance after one packet (used=true, remaining=0) so the very first
		// chunk is refused by packer.place without being popped or debiting RWND/overlap.
		assoc.lock.Lock()
		rwndBefore := assoc.RWND()
		pendingBefore := assoc.pendingQueue.size()
		bytesBefore := assoc.pendingQueue.getNumBytes()
		exhausted := dataBurstAllowance{enabled: true, remaining: 0, used: true}
		groups, _ := assoc.popPendingDataChunksToSend(&exhausted)
		require.Empty(t, groups)
		assert.Equal(t, rwndBefore, assoc.RWND(), "refused placement must not debit RWND")
		assert.Equal(t, pendingBefore, assoc.pendingQueue.size(), "refused placement must not pop")
		assert.Equal(t, bytesBefore, assoc.pendingQueue.getNumBytes(), "refused placement must not subtract bytes")
		assert.Zero(t, assoc.outboundTSNLedger.retainedCount(), "refused placement must not assign TSN")

		policy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, policy.admission)
		assert.Zero(t, policy.admission.activeOverlap, "refused placement must not commit overlap charge")
		assoc.lock.Unlock()

		// Enqueue another stream while selection is pinned; retry must still emit stream 1's first fragment.
		s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s3.Write(bytes.Repeat([]byte{'C'}, 1024))
		require.NoError(t, err)

		c := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(1), c.streamIdentifier)
		assert.Equal(t, uint32(0), c.fragmentSequenceNumber)
		assert.Equal(t, rwndBefore-1024, assoc.RWND(), "retry must debit RWND exactly once")

		assoc.lock.Lock()
		assert.Equal(t, uint64(2048), policy.admission.activeOverlap)
		assert.Equal(t, 4, assoc.pendingQueue.size())
		assert.Equal(t, 4096, assoc.pendingQueue.getNumBytes())
		assoc.lock.Unlock()
	})
}

func TestInterleavingRoundRobinAdmission_ResetMarkerUnderPressure(t *testing.T) {
	// B = 4096, MTU 1056.
	// Stream 1: 3072 (active, holds 3072).
	// Stream 2: 3072 (waiting, blocked at head of rotation) + Close() marker behind it.
	// Stream 3: Close() marker only (no earlier DATA) -> zero-cost marker must be served even under pressure!
	assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)
	s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	_, err = s1.Write(bytes.Repeat([]byte{1}, 3072))
	require.NoError(t, err)
	_, err = s2.Write(bytes.Repeat([]byte{2}, 3072))
	require.NoError(t, err)
	require.NoError(t, s2.Close())

	// First gather emits s1 frag 0 (3072 active), rotating to [s2, s1].
	c0 := gatherOneIData(t, assoc)
	require.Equal(t, uint16(1), c0.streamIdentifier)
	ackCumulative(t, assoc, c0.tsn, 65536)

	// Close s3 while s1 holds 3072 and s2 (3072) is blocked at the head of rotation.
	// Stream order becomes [s2, s1, s3].
	require.NoError(t, s3.Close())

	// Next gather: s2 is blocked (3072+3072 > 4096), s2's marker MUST NOT overtake s2's DATA,
	// s1's continuation is placed (consuming the single-packet budget), and s3's zero-cost reset
	// marker is ALSO popped immediately under pressure!
	assoc.lock.Lock()
	allowance := dataBurstAllowance{enabled: true, remaining: int64(assoc.MTU()) * tlrUnitsPerMTU}
	groups, streamsToReset := assoc.popPendingDataChunksToSend(&allowance)
	assoc.lock.Unlock()

	require.Len(t, streamsToReset, 1, "zero-cost marker on stream 3 must be served under pressure")
	assert.Equal(t, uint16(3), streamsToReset[0].streamIdentifier)
	require.Len(t, groups, 1)
	c1, ok := groups[0][0].(*chunkPayloadData)
	require.True(t, ok)
	assert.Equal(t, uint16(1), c1.streamIdentifier)
	ackCumulative(t, assoc, c1.tsn, 65536)

	// Finish s1, then s2's 3 fragments, and only AFTER s2's last fragment is s2's reset marker popped!
	c2 := gatherOneIData(t, assoc)
	assert.Equal(t, uint16(1), c2.streamIdentifier)
	assert.True(t, c2.endingFragment)
	ackCumulative(t, assoc, c2.tsn, 65536)

	for frag := range uint32(3) {
		assoc.lock.Lock()
		allowance := dataBurstAllowance{enabled: true, remaining: int64(assoc.MTU()) * tlrUnitsPerMTU}
		groups, resets := assoc.popPendingDataChunksToSend(&allowance)
		assoc.lock.Unlock()
		require.Len(t, groups, 1)
		c, ok := groups[0][0].(*chunkPayloadData)
		require.True(t, ok)
		assert.Equal(t, uint16(2), c.streamIdentifier)
		assert.Equal(t, frag, c.fragmentSequenceNumber)
		if frag < 2 {
			assert.Empty(t, resets, "stream 2 marker must not overtake earlier DATA")
		} else {
			require.Len(t, resets, 1, "stream 2 marker must be served right after stream 2's last DATA")
			assert.Equal(t, uint16(2), resets[0].streamIdentifier)
		}
		ackCumulative(t, assoc, c.tsn, 65536)
	}
}

func TestInterleavingRoundRobinAdmission_OversizedAndSNAPCredit(t *testing.T) {
	t.Run("5120 accepted alone at 4096 and isolates other DATA starts", func(t *testing.T) {
		assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)
		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sBig, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sSmall, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Queue 2048 on s1, 5120 (> B=4096) on sBig, 1024 on sSmall.
		_, err = s1.Write(bytes.Repeat([]byte{1}, 2048))
		require.NoError(t, err)
		n, err := sBig.Write(bytes.Repeat([]byte{2}, 5120))
		require.NoError(t, err, "oversized message within MaxMessageSize must be accepted locally")
		require.Equal(t, 5120, n)
		_, err = sSmall.Write(bytes.Repeat([]byte{3}, 1024))
		require.NoError(t, err)

		// Expected order:
		// s1 starts (2048), sBig waits (5120>4096 requires activeOverlap==0, sSmall cannot bypass),
		// s1 finishes (overlap 0), sBig runs ALL 5 fragments alone (excluding sSmall),
		// then sSmall runs once sBig finishes!
		var sids []uint16
		for range 8 {
			c := gatherOneIData(t, assoc)
			sids = append(sids, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 1, 2, 2, 2, 2, 2, 3}, sids)
	})

	for _, tc := range []struct {
		name       string
		snapCredit uint32
	}{
		{name: "SNAP zero credit", snapCredit: 0},
		{name: "SNAP tiny credit 64", snapCredit: 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Out-of-band SNAP establishment with zero or tiny initial peer credit.
			assoc := newUnestablishedTestAssociation(t, testAssociationSetup{
				config: Config{MTU: 1056, MinCwnd: 65536},
				options: []AssociationOption{
					WithEnableInterleaving(true),
					WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
				},
				localTSN:    500,
				hasLocalTSN: true,
			})

			localInit := &chunkInit{chunkInitCommon: chunkInitCommon{
				initiateTag:                    assoc.myVerificationTag,
				initialTSN:                     500,
				numOutboundStreams:             10,
				numInboundStreams:              10,
				advertisedReceiverWindowCredit: 65536,
			}}
			setSupportedExtensions(&localInit.chunkInitCommon, true)

			remoteInit := &chunkInit{chunkInitCommon: chunkInitCommon{
				initiateTag:                    0x44444444,
				initialTSN:                     900,
				numOutboundStreams:             10,
				numInboundStreams:              10,
				advertisedReceiverWindowCredit: tc.snapCredit,
			}}
			setSupportedExtensions(&remoteInit.chunkInitCommon, true)

			assoc.lock.Lock()
			require.NoError(t, assoc.establishFromInits(localInit, remoteInit))
			assoc.lock.Unlock()

			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			// Queue two 2048-byte messages (both > snapCredit): no software-only wait; each runs alone!
			_, err = s1.Write(bytes.Repeat([]byte{'X'}, 2048))
			require.NoError(t, err)
			_, err = s2.Write(bytes.Repeat([]byte{'Y'}, 2048))
			require.NoError(t, err)

			// Even with zero initial RWND, zero-window probe admits s1's first fragment;
			// acknowledge with live credit to observe admission isolation across all 4 fragments.
			var sids []uint16
			for range 4 {
				c := gatherOneIData(t, assoc)
				sids = append(sids, c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			assert.Equal(t, []uint16{1, 1, 2, 2}, sids, "positive messages above SNAP credit must each run alone without stalling")
		})
	}
}

func TestInterleavingRoundRobinAdmission_CompetingOffersRestartAndFailedSetup(t *testing.T) {
	makeInterleavingInit := func(tag, tsn, credit uint32) *chunkInit {
		init := &chunkInit{chunkInitCommon: chunkInitCommon{
			initiateTag:                    tag,
			initialTSN:                     tsn,
			numOutboundStreams:             10,
			numInboundStreams:              10,
			advertisedReceiverWindowCredit: credit,
		}}
		setSupportedExtensions(&init.chunkInitCommon, true)

		return init
	}

	assertBoundTo4096 := func(t *testing.T, assoc *Association) {
		t.Helper()

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Lower bound: at B = 4096, two 2048-byte messages DO interleave (1,2,1,2).
		// If B remained unbound at 0 (same-mode fast path missed) or < 4096, they would serialize (1,1,2,2).
		_, err = s1.Write(bytes.Repeat([]byte{'x'}, 2048))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'y'}, 2048))
		require.NoError(t, err)

		var fitSids []uint16
		for range 4 {
			c := gatherOneIData(t, assoc)
			fitSids = append(fitSids, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 2, 1, 2}, fitSids, "B = 4096 must admit two 2048-byte messages together (rules out B = 0)")

		// Upper bound: at B = 4096, two 3072-byte messages must serialize (1,1,1,2,2,2).
		// If B had bound to the losing offer (8192) or live SACK credit (65536), they would alternate.
		_, err = s1.Write(bytes.Repeat([]byte{'1'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'2'}, 3072))
		require.NoError(t, err)

		var serSids []uint16
		for range 6 {
			c := gatherOneIData(t, assoc)
			serSids = append(serSids, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 1, 1, 2, 2, 2}, serSids, "B = 4096 must serialize two 3072-byte messages (rules out loser 8192 and SACK 65536)")
	}

	for _, winner := range []string{"active", "responder"} {
		t.Run("competing same-mode offers "+winner+" wins, late echo and SACK do not rebind", func(t *testing.T) {
			assoc := newUnestablishedTestAssociation(t, testAssociationSetup{
				config: Config{MTU: 1056, MinCwnd: 65536},
				options: []AssociationOption{
					WithEnableInterleaving(true),
					WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
				},
				localTSN:    1000,
				hasLocalTSN: true,
			})
			assoc.lock.Lock()
			assoc.handshakeCompletedCh = make(chan error, 1)
			assoc.sourcePort, assoc.destinationPort = defaultSCTPSrcDstPort, defaultSCTPSrcDstPort
			assoc.setState(cookieWait)

			// Both offers negotiate interleaving=true (same-mode fast path at confirmation),
			// but winner offers credit=4096 while loser offers credit=8192.
			var activeCredit, responderCredit uint32 = 8192, 4096
			if winner == "active" {
				activeCredit, responderCredit = 4096, 8192
			}

			// Stage active offer (INIT ACK).
			activeInit := makeInterleavingInit(0x22222222, 2000, activeCredit)
			activeAck := &chunkInitAck{chunkInitCommon: activeInit.chunkInitCommon}
			activeAck.params = append(activeAck.params, &paramStateCookie{cookie: []byte("active-cookie")})
			require.NoError(t, assoc.handleInitAck(&packet{
				sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
			}, activeAck))
			require.True(t, assoc.useInterleaving)

			// Stage competing responder offer (INIT) with same mode but different credit.
			respInit := makeInterleavingInit(0x33333333, 3000, responderCredit)
			respReplies, err := assoc.handleInit(&packet{
				sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
			}, respInit)
			require.NoError(t, err)
			require.Len(t, respReplies, 1)
			respAck, ok := respReplies[0].chunks[0].(*chunkInitAck)
			require.True(t, ok)
			respCookie, ok := respAck.params[0].(*paramStateCookie)
			require.True(t, ok)

			// Confirm the winning exchange (same-mode fast path: pendingQueue.interleaving is already true).
			if winner == "active" {
				assoc.handleCookieAck()
			} else {
				echoReplies := assoc.handleCookieEcho(&packet{
					sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
					verificationTag: assoc.myVerificationTag,
				}, &chunkCookieEcho{cookie: respCookie.cookie})
				require.Len(t, echoReplies, 1)
			}
			require.Equal(t, established, assoc.getState())
			require.NoError(t, <-assoc.handshakeCompletedCh)

			// Replay a late duplicate COOKIE ECHO (must reply COOKIE ACK without rebinding capacity).
			lateReplies := assoc.handleCookieEcho(&packet{
				sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
				verificationTag: assoc.myVerificationTag,
			}, &chunkCookieEcho{cookie: respCookie.cookie})
			require.Len(t, lateReplies, 1)

			// Apply a SACK advertising huge live credit (must update RWND only, NEVER rebind B).
			require.NoError(t, assoc.handleSack(&chunkSelectiveAck{
				cumulativeTSNAck:               assoc.outboundTSNLedger.cumulativeTSN(),
				advertisedReceiverWindowCredit: 65536,
			}))
			assert.Equal(t, uint32(65536), assoc.RWND())
			assoc.lock.Unlock()

			assertBoundTo4096(t, assoc)
		})
	}

	t.Run("validated restart replaces capacity and discards queued work", func(t *testing.T) {
		assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)

		// Generation 0 at B = 4096: start s1 (3072) and leave s2 (3072) waiting.
		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s1.Write(bytes.Repeat([]byte{'a'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'b'}, 3072))
		require.NoError(t, err)
		_ = gatherOneIData(t, assoc) // s1 active, s2 waiting

		// Issue and confirm a validated restart with peer credit = 6144.
		restartInit := makeInterleavingInit(0x77777777, 5000, 6144)
		assoc.lock.Lock()
		oldQueue := assoc.pendingQueue
		replies, err := assoc.handleInit(&packet{
			sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
		}, restartInit)
		require.NoError(t, err)
		require.Len(t, replies, 1)
		ack, ok := replies[0].chunks[0].(*chunkInitAck)
		require.True(t, ok)
		cookie, ok := ack.params[0].(*paramStateCookie)
		require.True(t, ok)
		echoReplies := assoc.handleCookieEcho(&packet{
			sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
			verificationTag: ack.initiateTag,
		}, &chunkCookieEcho{cookie: cookie.cookie})
		require.Len(t, echoReplies, 1)
		require.Equal(t, uint64(1), assoc.restartGeneration)
		assert.NotSame(t, oldQueue, assoc.pendingQueue)
		assert.Zero(t, assoc.pendingQueue.size())
		assoc.lock.Unlock()

		// Generation 1 at B = 6144: three 3072-byte messages must emit A, B, A, B, A, C.
		s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
		require.NoError(t, err)
		_, err = s3.Write(bytes.Repeat([]byte{'C'}, 3072))
		require.NoError(t, err)

		var prefix []uint16
		for range 6 {
			c := gatherOneIData(t, assoc)
			prefix = append(prefix, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 2, 1, 2, 1, 3}, prefix)
	})

	t.Run("failed scheduler setup on restart preserves old generation capacity and queued work", func(t *testing.T) {
		assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s1.Write(bytes.Repeat([]byte{'a'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'b'}, 3072))
		require.NoError(t, err)
		c0 := gatherOneIData(t, assoc) // s1 frag 0 active
		ackCumulative(t, assoc, c0.tsn, 65536)

		restartInit := makeInterleavingInit(0x88888888, 6000, 8192)
		assoc.lock.Lock()
		oldQueue := assoc.pendingQueue
		pendingBefore := assoc.pendingQueue.size()
		replies, err := assoc.handleInit(&packet{
			sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
		}, restartInit)
		require.NoError(t, err)
		ack, ok := replies[0].chunks[0].(*chunkInitAck)
		require.True(t, ok)
		cookie, ok := ack.params[0].(*paramStateCookie)
		require.True(t, ok)

		// Force scheduler setup failure on the restart attempt.
		assoc.pendingQueue.newStreamScheduler = func() InterleavingStreamScheduler { return nil }
		echoReplies := assoc.handleCookieEcho(&packet{
			sourcePort: assoc.destinationPort, destinationPort: assoc.sourcePort,
			verificationTag: ack.initiateTag,
		}, &chunkCookieEcho{cookie: cookie.cookie})
		assert.Nil(t, echoReplies)
		assert.Zero(t, assoc.restartGeneration)
		assert.Same(t, oldQueue, assoc.pendingQueue)
		assert.Equal(t, pendingBefore, assoc.pendingQueue.size())
		assoc.lock.Unlock()

		// Old generation still enforces B = 4096: s1 must finish before s2 starts (rules out 8192),
		// and two follow-up 2048-byte messages still interleave (rules out failed restart zeroing B to 0).
		var rest []uint16
		for range 5 {
			c := gatherOneIData(t, assoc)
			rest = append(rest, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 1, 2, 2, 2}, rest)

		_, err = s1.Write(bytes.Repeat([]byte{'x'}, 2048))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'y'}, 2048))
		require.NoError(t, err)
		var fit []uint16
		for range 4 {
			c := gatherOneIData(t, assoc)
			fit = append(fit, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{1, 2, 1, 2}, fit)
	})
}

func TestInterleavingRoundRobinAdmission_CongestionAndShutdownDrain(t *testing.T) {
	t.Run("CWND refusal preserves writer admission, pinned selection, and uncommitted overlap", func(t *testing.T) {
		// MTU 1056 (1024-byte fragments), B = 4096, tight initial CWND = 2112 (2x MTU -> 2 fragments fit).
		peer := defaultTestPeer()
		peer.interleaving = true
		peer.receiveCredit = 4096
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{
			config: Config{MTU: 1056},
			options: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
			},
			localTSN:    1000,
			hasLocalTSN: true,
		}, peer)

		assoc.lock.Lock()
		assoc.congestionWindow.setWindow(1024) // Allow exactly 1 fragment in flight.
		assoc.lock.Unlock()

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Public writer admission succeeds immediately regardless of tight CWND.
		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 2048))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
		require.NoError(t, err)

		// Gather sends only s1 frag 0 (1024 bytes == CWND); s1 frag 1 is refused by CWND without pop/charge.
		assoc.lock.Lock()
		rwndBefore := assoc.RWND()
		allowance := dataBurstAllowance{}
		groups, _ := assoc.popPendingDataChunksToSend(&allowance)
		require.Len(t, groups, 1)
		c0, ok := groups[0][0].(*chunkPayloadData)
		require.True(t, ok)
		assert.Equal(t, uint16(1), c0.streamIdentifier)
		assert.Equal(t, rwndBefore-1024, assoc.RWND())
		assert.Equal(t, 4, assoc.pendingQueue.size(), "waiting s2 (3) + remaining s1 (1) must stay counted")

		// A second gather while CWND is full refuses transmission with zero mutation.
		groupsRefused, _ := assoc.popPendingDataChunksToSend(&allowance)
		assert.Empty(t, groupsRefused)
		assert.Equal(t, rwndBefore-1024, assoc.RWND())
		assert.Equal(t, 4, assoc.pendingQueue.size())

		// Acknowledge c0: backlogPending (pendingQueue.size() > 0, including capacity-blocked s2)
		// must allow slow-start CWND growth!
		cwndBeforeSACK := assoc.CWND()
		require.NoError(t, assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               c0.tsn,
			advertisedReceiverWindowCredit: 65536,
		}))
		assert.Greater(t, assoc.CWND(), cwndBeforeSACK, "slow-start CWND must grow while pendingQueue holds waiting work")
		assoc.lock.Unlock()
	})

	t.Run("shutdown drain waits for capacity-blocked waiting message in pendingQueue", func(t *testing.T) {
		assoc := newRoundRobinInterleavingDriver(t, 1056, 4096)
		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{'1'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'2'}, 3072))
		require.NoError(t, err)

		// Enter shutdown-pending while s2 is waiting behind s1 under B = 4096.
		assoc.lock.Lock()
		assoc.setState(shutdownPending)
		assoc.lock.Unlock()

		// Drain and acknowledge all 3 fragments of s1; s2 is still queued so SHUTDOWN must NOT be sent yet.
		for range 3 {
			c := gatherOneIData(t, assoc)
			require.Equal(t, uint16(1), c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assoc.lock.RLock()
		assert.Equal(t, shutdownPending, assoc.getState(), "shutdown must wait while waiting message remains in pendingQueue")
		assert.True(t, assoc.hasPendingOrInflightData())
		assert.Equal(t, 3, assoc.pendingQueue.size())
		assoc.lock.RUnlock()

		// Drain and acknowledge all 3 fragments of s2 -> now shutdown advances to shutdownSent!
		for range 3 {
			c := gatherOneIData(t, assoc)
			require.Equal(t, uint16(2), c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assoc.lock.RLock()
		assert.Equal(t, shutdownSent, assoc.getState(), "shutdown must advance once waiting message drains and is acknowledged")
		assert.False(t, assoc.hasPendingOrInflightData())
		assoc.lock.RUnlock()
	})
}

func TestInterleavingRoundRobinAdmission_PreservesWFQCustomAndClassicDATA(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []AssociationOption
	}{
		{
			name: "default WFQ retains existing unrestricted selection awaiting A1.4",
			opts: []AssociationOption{WithEnableInterleaving(true)},
		},
		{
			name: "configured weighted WFQ retains existing unrestricted selection awaiting A1.4",
			opts: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingWeightedFairQueueingWeight(1, 2)),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := defaultTestPeer()
			peer.interleaving = true
			peer.receiveCredit = 4096
			assoc := newEstablishedTestAssociation(t, testAssociationSetup{
				config:      Config{MTU: 1056, MinCwnd: 65536},
				options:     tc.opts,
				localTSN:    1000,
				hasLocalTSN: true,
			}, peer)

			assoc.lock.RLock()
			policy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
			require.True(t, ok)
			assert.Nil(t, policy.admission, "WFQ must carry no shadow admission bookkeeping in A1.3")
			assoc.lock.RUnlock()

			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = s1.Write(bytes.Repeat([]byte{1}, 3072))
			require.NoError(t, err)
			_, err = s2.Write(bytes.Repeat([]byte{2}, 3072))
			require.NoError(t, err)

			// Unrestricted WFQ starts both streams without overlap gating (1, 2 or 1, 1, 2).
			c0 := gatherOneIData(t, assoc)
			ackCumulative(t, assoc, c0.tsn, 65536)
			c1 := gatherOneIData(t, assoc)
			ackCumulative(t, assoc, c1.tsn, 65536)
			c2 := gatherOneIData(t, assoc)
			seenSids := map[uint16]bool{
				c0.streamIdentifier: true,
				c1.streamIdentifier: true,
				c2.streamIdentifier: true,
			}
			assert.True(t, seenSids[1] && seenSids[2], "unrestricted WFQ must interleave both streams within first 3 chunks")
		})
	}

	t.Run("custom opaque scheduler retains existing selection awaiting A1.5", func(t *testing.T) {
		peer := defaultTestPeer()
		peer.interleaving = true
		peer.receiveCredit = 4096
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{
			config: Config{MTU: 1056, MinCwnd: 65536},
			options: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler {
					return &lifoStreamScheduler{}
				})),
			},
			localTSN:    1000,
			hasLocalTSN: true,
		}, peer)

		assoc.lock.RLock()
		policy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		assert.Nil(t, policy.admission, "custom scheduler must carry no shadow admission bookkeeping in A1.3")
		assoc.lock.RUnlock()

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s1.Write(bytes.Repeat([]byte{1}, 2048))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{2}, 2048))
		require.NoError(t, err)

		// LIFO pops s2's last chunk first without admission filtering.
		c0 := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(2), c0.streamIdentifier)
	})

	t.Run("classic DATA stays isolated on messagePendingQueuePolicy", func(t *testing.T) {
		peer := defaultTestPeer()
		peer.interleaving = false
		peer.receiveCredit = 4096
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{
			config: Config{MTU: 1056, MinCwnd: 65536},
			options: []AssociationOption{
				WithEnableInterleaving(false),
				WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
			},
			localTSN:    1000,
			hasLocalTSN: true,
		}, peer)

		assoc.lock.RLock()
		_, isMsgPolicy := assoc.pendingQueue.policy.(*messagePendingQueuePolicy)
		assert.True(t, isMsgPolicy)
		assert.False(t, assoc.pendingQueue.interleaving)
		assert.Zero(t, assoc.pendingQueue.interleavingCapacity)
		assoc.lock.RUnlock()
	})
}
