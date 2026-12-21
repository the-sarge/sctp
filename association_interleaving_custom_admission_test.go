// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type customPushRecord struct {
	sid     uint16
	dataLen int
	isReset bool
	chunk   *chunkPayloadData
}

type inspectingFactoryScheduler struct {
	InterleavingStreamScheduler
	pushes []customPushRecord
	resets int
}

func (s *inspectingFactoryScheduler) Reset() {
	s.resets++
	s.InterleavingStreamScheduler.Reset()
}

func (s *inspectingFactoryScheduler) Push(chunk StreamSchedulerChunk) {
	s.pushes = append(s.pushes, customPushRecord{
		sid:     chunk.StreamIdentifier(),
		dataLen: chunk.UserDataLen(),
		isReset: chunk.IsStreamReset(),
		chunk:   chunk.chunkPayloadData(),
	})
	s.InterleavingStreamScheduler.Push(chunk)
}

func (s *inspectingFactoryScheduler) hasSeenStream(sid uint16) bool {
	for _, p := range s.pushes {
		if p.sid == sid {
			return true
		}
	}

	return false
}

// priorityStreamScheduler always selects the lowest-numbered stream ID among
// exposed chunks, preserving FIFO order within each stream.
type priorityStreamScheduler struct {
	streams map[uint16][]*chunkPayloadData
}

func (s *priorityStreamScheduler) Reset() {
	s.streams = map[uint16][]*chunkPayloadData{}
}

func (s *priorityStreamScheduler) Push(chunk StreamSchedulerChunk) {
	if s.streams == nil {
		s.streams = map[uint16][]*chunkPayloadData{}
	}
	sid := chunk.StreamIdentifier()
	s.streams[sid] = append(s.streams[sid], chunk.chunkPayloadData())
}

func (s *priorityStreamScheduler) Peek() StreamSchedulerChunk {
	var (
		bestSID uint16
		found   bool
	)
	for sid, q := range s.streams {
		if len(q) == 0 {
			continue
		}
		if !found || sid < bestSID {
			bestSID = sid
			found = true
		}
	}
	if !found {
		return nil
	}

	return s.streams[bestSID][0]
}

func (s *priorityStreamScheduler) Pop(chunk StreamSchedulerChunk) error {
	c := chunk.chunkPayloadData()
	q := s.streams[c.streamIdentifier]
	if len(q) == 0 || q[0] != c {
		return ErrUnexpectedChunkPoppedStream
	}
	q[0] = nil
	q = q[1:]
	if len(q) == 0 {
		delete(s.streams, c.streamIdentifier)
	} else {
		s.streams[c.streamIdentifier] = q
	}

	return nil
}

func newCustomInterleavingDriver(
	t *testing.T,
	mtu, peerCredit uint32,
	factory InterleavingStreamSchedulerFactory,
	extraOpts ...AssociationOption,
) *Association {
	t.Helper()

	opts := []AssociationOption{
		WithEnableInterleaving(true),
		WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(factory)),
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

func gatherCustomDataAndResetRequests(
	t *testing.T,
	assoc *Association,
) ([]*chunkPayloadData, []*paramOutgoingResetRequest) {
	t.Helper()

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)

	var (
		dataChunks    []*chunkPayloadData
		resetRequests []*paramOutgoingResetRequest
	)
	for _, raw := range rawPackets {
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(true, raw))
		for _, chk := range pkt.chunks {
			switch typed := chk.(type) {
			case *chunkPayloadData:
				dataChunks = append(dataChunks, typed)
			case *chunkReconfig:
				if req, ok := typed.paramA.(*paramOutgoingResetRequest); ok {
					resetRequests = append(resetRequests, req)
				}
			}
		}
	}

	return dataChunks, resetRequests
}

func TestInterleavingCustomAdmission_InspectingFactoryScarceAndSufficientCapacity(t *testing.T) {
	t.Run("scarce capacity 4096 hides competing 3072-byte message until first completes", func(t *testing.T) {
		spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		assoc := newCustomInterleavingDriver(t, 1056, 4096, func() InterleavingStreamScheduler {
			return spy
		})

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
		require.NoError(t, err)

		// Only stream 1's 3 fragments fit at B=4096; stream 2 stays hidden,
		// while pendingQueue counts all 6 fragments and 6144 bytes.
		require.Len(t, spy.pushes, 3)
		assert.False(t, spy.hasSeenStream(2))
		assoc.lock.RLock()
		assert.Equal(t, 6, assoc.pendingQueue.size())
		assert.Equal(t, 6144, assoc.pendingQueue.getNumBytes())
		assoc.lock.RUnlock()

		msgLens := map[[2]uint32]uint64{{1, 0}: 3072, {2, 0}: 3072}
		var assignments []recordedIDataAssignment
		var sids []uint16
		for i := range 6 {
			c := gatherOneIData(t, assoc)
			sids = append(sids, c.streamIdentifier)
			assignments = append(assignments, recordedIDataAssignment{
				tsn: c.tsn, sid: c.streamIdentifier, mid: c.messageIdentifier,
				fsn: c.fragmentSequenceNumber, len: len(c.userData),
				begin: c.beginningFragment, end: c.endingFragment,
			})
			if i < 2 {
				assert.False(t, spy.hasSeenStream(2), "stream 2 must remain hidden before stream 1's last assignment")
			} else {
				assert.True(t, spy.hasSeenStream(2), "stream 2 must become visible once stream 1 finishes assignment")
			}
			ackCumulative(t, assoc, c.tsn, 65536)
		}

		assert.Equal(t, []uint16{1, 1, 1, 2, 2, 2}, sids)
		assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(4096))
		assoc.lock.RLock()
		assert.Zero(t, assoc.pendingQueue.size())
		assert.Zero(t, assoc.pendingQueue.getNumBytes())
		assoc.lock.RUnlock()
	})

	t.Run("sufficient capacity 6144 exposes both fitting messages and honors custom choice", func(t *testing.T) {
		spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		assoc := newCustomInterleavingDriver(t, 1056, 6144, func() InterleavingStreamScheduler {
			return spy
		})

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
		require.NoError(t, err)

		// Both 3072-byte messages fit simultaneously (3072+3072 <= 6144).
		require.Len(t, spy.pushes, 6)
		assert.True(t, spy.hasSeenStream(1))
		assert.True(t, spy.hasSeenStream(2))

		// LIFO selects stream 2's chunks first, then stream 1's chunks.
		msgLens := map[[2]uint32]uint64{{1, 0}: 3072, {2, 0}: 3072}
		var assignments []recordedIDataAssignment
		var sids []uint16
		for range 6 {
			c := gatherOneIData(t, assoc)
			sids = append(sids, c.streamIdentifier)
			assignments = append(assignments, recordedIDataAssignment{
				tsn: c.tsn, sid: c.streamIdentifier, mid: c.messageIdentifier,
				fsn: c.fragmentSequenceNumber, len: len(c.userData),
				begin: c.beginningFragment, end: c.endingFragment,
			})
			ackCumulative(t, assoc, c.tsn, 65536)
		}

		assert.Equal(t, []uint16{2, 2, 2, 1, 1, 1}, sids)
		assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(6144))
	})
}

func TestInterleavingCustomAdmission_ReliableOutOfOrderEndingBeforeMiddle(t *testing.T) {
	// Reuses endingBeforeMiddleScheduler (first, ending, middle order) in a reliable case:
	// verify wire order, overlap bound, and exact whole-message payloads.
	spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &endingBeforeMiddleScheduler{}}
	assoc := newCustomInterleavingDriver(t, 36, 10, func() InterleavingStreamScheduler {
		return spy
	})

	s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	_, err = s1.Write([]byte("0123456789")) // 4 + 4 + 2 bytes
	require.NoError(t, err)
	_, err = s2.Write([]byte("abcd")) // 4 bytes (competing, hidden while s1 holds 10/10)
	require.NoError(t, err)

	require.Len(t, spy.pushes, 3)
	assert.False(t, spy.hasSeenStream(2))

	msgLens := map[[2]uint32]uint64{{1, 0}: 10, {2, 0}: 4}
	var (
		assignments []recordedIDataAssignment
		chunks      []*chunkPayloadData
	)
	for range 4 {
		c := gatherOneIData(t, assoc)
		chunks = append(chunks, c)
		assignments = append(assignments, recordedIDataAssignment{
			tsn: c.tsn, sid: c.streamIdentifier, mid: c.messageIdentifier,
			fsn: c.fragmentSequenceNumber, len: len(c.userData),
			begin: c.beginningFragment, end: c.endingFragment,
		})
		ackCumulative(t, assoc, c.tsn, 4096)
	}

	require.Len(t, assignments, 4)
	// First fragment (FSN 0), ending fragment (FSN 2), middle fragment (FSN 1), then stream 2.
	assert.Equal(t, uint16(1), assignments[0].sid)
	assert.True(t, assignments[0].begin)
	assert.Equal(t, uint32(0), assignments[0].fsn)
	assert.Equal(t, []byte("0123"), chunks[0].userData)

	assert.Equal(t, uint16(1), assignments[1].sid)
	assert.True(t, assignments[1].end)
	assert.Equal(t, uint32(2), assignments[1].fsn)
	assert.Equal(t, []byte("89"), chunks[1].userData)

	assert.Equal(t, uint16(1), assignments[2].sid)
	assert.False(t, assignments[2].begin)
	assert.False(t, assignments[2].end)
	assert.Equal(t, uint32(1), assignments[2].fsn)
	assert.Equal(t, []byte("4567"), chunks[2].userData)

	reassembledS1 := append(append(append([]byte(nil), chunks[0].userData...), chunks[2].userData...), chunks[1].userData...)
	assert.Equal(t, []byte("0123456789"), reassembledS1)

	assert.Equal(t, uint16(2), assignments[3].sid)
	assert.True(t, assignments[3].begin)
	assert.True(t, assignments[3].end)
	assert.Equal(t, []byte("abcd"), chunks[3].userData)
	assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(10))
}

func TestInterleavingCustomAdmission_AssignmentCheckpoint(t *testing.T) {
	// Assignment checkpoint (A1.5):
	// Negotiate I-DATA through the out-of-band driver with B = 10 and 4-byte fragments (MTU = 36).
	// Set live sender credit to 6 independently.
	// Queue 10 bytes on stream 1 and competing 4 bytes on stream 2 (either fits alone).
	// Expect first (4B) and ending (2B) to receive TSNs with middle (4B) unassigned.
	// Cumulative ACK first TSN with no gaps and a_rwnd = 2 -> ending TSN stays retained, live rwnd = 0.
	// Competitor must NEVER have been seen by custom scheduler; middle still has no TSN.
	// Raise a_rwnd to 6 with same cumulative point -> middle receives TSN, and competitor becomes
	// visible immediately at that assignment, BEFORE acknowledgement of the rest and before wire placement.
	spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &endingBeforeMiddleScheduler{}}
	assoc := newCustomInterleavingDriver(t, 36, 10, func() InterleavingStreamScheduler {
		return spy
	})
	require.Equal(t, uint32(4), assoc.maxPayloadSize)

	assoc.lock.Lock()
	assoc.setRWND(6)
	firstTSN := assoc.outboundTSNLedger.nextTSN()
	assoc.lock.Unlock()

	s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	_, err = s1.Write([]byte("0123456789"))
	require.NoError(t, err)
	_, err = s2.Write([]byte("WXYZ"))
	require.NoError(t, err)

	require.Len(t, spy.pushes, 3, "only the 10-byte message's 3 fragments may be visible initially")
	assert.False(t, spy.hasSeenStream(2))

	// Gather 1 (live rwnd = 6): first (4B) and ending (2B) receive TSNs; middle (4B) stays unassigned.
	raw1, ok := assoc.gatherOutbound()
	require.True(t, ok)
	g1 := decodeGatheredPackets(t, raw1)
	require.Len(t, g1.data, 2)
	assert.Equal(t, firstTSN, g1.data[0].tsn)
	assert.True(t, g1.data[0].beginningFragment)
	assert.Equal(t, []byte("0123"), g1.data[0].userData)
	assert.Equal(t, firstTSN+1, g1.data[1].tsn)
	assert.True(t, g1.data[1].endingFragment)
	assert.Equal(t, []byte("89"), g1.data[1].userData)

	assert.False(t, spy.hasSeenStream(2), "early ending fragment must not release capacity or expose competitor")

	// Cumulative ACK of first TSN only with a_rwnd = 2 -> ending TSN (2 bytes) stays retained,
	// so live rwnd becomes 2 - 2 = 0.
	ackCumulative(t, assoc, firstTSN, 2)
	assoc.lock.RLock()
	assert.Zero(t, assoc.RWND(), "live credit must be zero while 2-byte ending TSN remains retained")
	assert.Equal(t, 1, assoc.outboundTSNLedger.retainedCount())
	assert.Equal(t, firstTSN+2, assoc.outboundTSNLedger.nextTSN(), "middle fragment must still have no TSN")
	assoc.lock.RUnlock()

	rawZero, _ := assoc.gatherOutbound()
	assert.Empty(t, decodeGatheredPackets(t, rawZero).data, "no fresh DATA may be placed at live credit 0 with flight retained")
	assert.False(t, spy.hasSeenStream(2), "custom scheduler must never have seen competitor yet")
	assoc.lock.RLock()
	assert.Equal(t, firstTSN+2, assoc.outboundTSNLedger.nextTSN(), "middle fragment still has no TSN")
	assoc.lock.RUnlock()

	// Raise advertised credit to 6 with the same cumulative point -> live rwnd becomes 6 - 2 = 4.
	ackCumulative(t, assoc, firstTSN, 6)
	assoc.lock.RLock()
	assert.Equal(t, uint32(4), assoc.RWND())
	assoc.lock.RUnlock()

	// Gather 2: middle (4B) receives TSN firstTSN+2 and exhausts live rwnd (4 -> 0).
	// Competitor becomes VISIBLE to the custom scheduler right upon middle's assignment,
	// BEFORE acknowledgement of ending/middle and BEFORE competitor is placed on the wire!
	raw2, ok := assoc.gatherOutbound()
	require.True(t, ok)
	g2 := decodeGatheredPackets(t, raw2)
	require.Len(t, g2.data, 1, "only middle fragment fits live rwnd 4; competitor is not yet placed on wire")
	assert.Equal(t, firstTSN+2, g2.data[0].tsn)
	assert.Equal(t, uint16(1), g2.data[0].streamIdentifier)
	assert.False(t, g2.data[0].beginningFragment)
	assert.False(t, g2.data[0].endingFragment)
	assert.Equal(t, []byte("4567"), g2.data[0].userData)

	assert.True(t, spy.hasSeenStream(2), "competitor must become visible on middle assignment before rest is acknowledged")
	require.Len(t, spy.pushes, 4)
	assert.Equal(t, uint16(2), spy.pushes[3].sid)
	assert.Equal(t, 4, spy.pushes[3].dataLen)
	assoc.lock.RLock()
	assert.Equal(t, 1, assoc.pendingQueue.size(), "competitor is published to scheduler but not yet placed on wire")
	assert.Equal(t, 2, assoc.outboundTSNLedger.retainedCount(), "ending and middle TSNs remain unacknowledged")
	assoc.lock.RUnlock()

	// Restore credit (still without acknowledging ending/middle) -> competitor drains to wire cleanly.
	ackCumulative(t, assoc, firstTSN, 100)
	raw3, ok := assoc.gatherOutbound()
	require.True(t, ok)
	g3 := decodeGatheredPackets(t, raw3)
	require.Len(t, g3.data, 1)
	assert.Equal(t, firstTSN+3, g3.data[0].tsn)
	assert.Equal(t, uint16(2), g3.data[0].streamIdentifier)
	assert.Equal(t, []byte("WXYZ"), g3.data[0].userData)

	assoc.lock.RLock()
	assert.Zero(t, assoc.pendingQueue.size())
	assert.Zero(t, assoc.pendingQueue.getNumBytes())
	assoc.lock.RUnlock()
}

func TestInterleavingCustomAdmission_RetryAndFairness(t *testing.T) {
	t.Run("refusal consumes neither chunk nor charge and stack scheduler re-peeks B then A with no double assign", func(t *testing.T) {
		spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		assoc := newCustomInterleavingDriver(t, 1056, 2048, func() InterleavingStreamScheduler {
			return spy
		})

		sA, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sB, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Single-fragment fitting A (512 bytes) arrives and is exposed (reserved 512).
		_, err = sA.Write(bytes.Repeat([]byte{'A'}, 512))
		require.NoError(t, err)

		// Exhaust burst allowance so A is peeked and refused.
		assoc.lock.Lock()
		rwndBefore := assoc.RWND()
		policy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, policy.admission)
		assert.Equal(t, uint64(512), policy.admission.activeOverlap)

		exhausted := dataBurstAllowance{enabled: true, remaining: 0, used: true}
		groups, _ := assoc.popPendingDataChunksToSend(&exhausted)
		require.Empty(t, groups)
		assert.Equal(t, rwndBefore, assoc.RWND(), "refusal must not debit RWND")
		assert.Equal(t, 1, assoc.pendingQueue.size(), "refusal must not consume chunk")
		assert.Equal(t, 512, assoc.pendingQueue.getNumBytes())
		assert.Equal(t, uint64(512), policy.admission.activeOverlap, "refusal must keep reservation intact")
		assert.Zero(t, assoc.outboundTSNLedger.retainedCount())
		assoc.lock.Unlock()

		// Fitting single-fragment B (512 bytes) arrives while A is still in the stack scheduler.
		// Because 512+512 <= 2048, B is exposed immediately on top of A (reserved 1024).
		_, err = sB.Write(bytes.Repeat([]byte{'B'}, 512))
		require.NoError(t, err)
		require.Len(t, spy.pushes, 2)

		// Retry must re-peek live (no cached obsolete A!), pop B then A, and assign each exactly once.
		c0 := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(2), c0.streamIdentifier, "LIFO re-peek must pick newly pushed B first")
		c1 := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(1), c1.streamIdentifier, "LIFO must then pick A")
		assert.NotEqual(t, c0.tsn, c1.tsn)

		rawEmpty, _ := assoc.gatherOutbound()
		assert.Empty(t, decodeGatheredPackets(t, rawEmpty).data, "neither A nor B may be assigned twice")
		assoc.lock.RLock()
		assert.Zero(t, assoc.pendingQueue.size())
		assert.Zero(t, policy.admission.activeOverlap)
		assoc.lock.RUnlock()
	})

	t.Run("reset marker pushed after refusal changes stack choice without caching obsolete head", func(t *testing.T) {
		spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		assoc := newCustomInterleavingDriver(t, 1056, 2048, func() InterleavingStreamScheduler {
			return spy
		})

		sA, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sM, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = sA.Write(bytes.Repeat([]byte{'A'}, 512))
		require.NoError(t, err)

		// Refuse A via exhausted burst allowance (zero-window probe also refused).
		assoc.lock.Lock()
		exhausted := dataBurstAllowance{enabled: true, remaining: 0, used: true}
		groups, resets := assoc.popPendingDataChunksToSend(&exhausted)
		assoc.lock.Unlock()
		assert.Empty(t, groups)
		assert.Empty(t, resets)

		// Close sM -> zero-cost marker pushed on top of LIFO stack.
		require.NoError(t, sM.Close())

		// Even with burst allowance still exhausted (cannot place DATA A),
		// re-peek sees sM's marker on top of the stack and pops it without caching obsolete A!
		assoc.lock.Lock()
		exhausted2 := dataBurstAllowance{enabled: true, remaining: 0, used: true}
		groups2, resets2 := assoc.popPendingDataChunksToSend(&exhausted2)
		assoc.lock.Unlock()
		assert.Empty(t, groups2)
		require.Len(t, resets2, 1)
		assert.Equal(t, uint16(2), resets2[0].streamIdentifier)

		// Now with burst room, A drains cleanly.
		c := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(1), c.streamIdentifier)
	})

	t.Run("sustained small arrivals cannot bypass an older capacity-blocked start", func(t *testing.T) {
		spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &priorityStreamScheduler{}}
		assoc := newCustomInterleavingDriver(t, 1056, 4096, func() InterleavingStreamScheduler {
			return spy
		})

		// Stream 10: 2048 (active, holds 2048).
		// Stream 20: 3072 (capacity-blocked: 2048+3072 > 4096).
		// Streams 1, 2, 3 (higher priority in priorityStreamScheduler, small 1024 bytes each):
		// arrive repeatedly while stream 20 is blocked -> MUST NOT bypass stream 20!
		sActive, err := assoc.OpenStream(10, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sBlocked, err := assoc.OpenStream(20, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sSmall1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sSmall2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sSmall3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = sActive.Write(bytes.Repeat([]byte{'a'}, 2048)) // 2x1024
		require.NoError(t, err)
		_, err = sBlocked.Write(bytes.Repeat([]byte{'b'}, 3072)) // 3x1024
		require.NoError(t, err)
		_, err = sSmall1.Write(bytes.Repeat([]byte{'1'}, 1024))
		require.NoError(t, err)
		_, err = sSmall2.Write(bytes.Repeat([]byte{'2'}, 1024))
		require.NoError(t, err)

		assert.False(t, spy.hasSeenStream(20))
		assert.False(t, spy.hasSeenStream(1), "small arrival must not bypass older blocked stream 20")
		assert.False(t, spy.hasSeenStream(2), "small arrival must not bypass older blocked stream 20")

		// Assign first fragment of stream 10, then enqueue yet another small arrival (stream 3).
		c0 := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(10), c0.streamIdentifier)
		ackCumulative(t, assoc, c0.tsn, 65536)

		_, err = sSmall3.Write(bytes.Repeat([]byte{'3'}, 1024))
		require.NoError(t, err)
		assert.False(t, spy.hasSeenStream(3), "sustained small arrival must not bypass blocked stream 20")

		// Assign final fragment of stream 10 -> activeOverlap drops to 0.
		// Stream 20 (3072) MUST be exposed first, and then stream 1 (1024) ALSO fits alongside it (3072+1024 == 4096),
		// while streams 2 and 3 remain hidden (4096 full).
		c1 := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(10), c1.streamIdentifier)
		ackCumulative(t, assoc, c1.tsn, 65536)

		require.True(t, spy.hasSeenStream(20), "blocked stream 20 must be exposed at first sufficient opening")
		assert.True(t, spy.hasSeenStream(1), "fitting stream 1 behind stream 20 may be offered once stream 20 is offered")
		assert.False(t, spy.hasSeenStream(2), "stream 2 exceeds remaining capacity alongside stream 20 + stream 1")
		assert.False(t, spy.hasSeenStream(3))

		// Verify custom priority scheduler's choice among eligible streams (1 vs 20):
		// stream 1 has lower SID than stream 20 so priorityStreamScheduler serves 1 first,
		// then stream 2 fits alongside stream 20, etc., while keeping peak overlap <= 4096!
		msgLens := map[[2]uint32]uint64{
			{10, 0}: 2048,
			{20, 0}: 3072,
			{1, 0}:  1024,
			{2, 0}:  1024,
			{3, 0}:  1024,
		}
		assignments := []recordedIDataAssignment{
			{tsn: c0.tsn, sid: c0.streamIdentifier, mid: c0.messageIdentifier, len: len(c0.userData)},
			{tsn: c1.tsn, sid: c1.streamIdentifier, mid: c1.messageIdentifier, len: len(c1.userData)},
		}
		firstAfterRelease := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(1), firstAfterRelease.streamIdentifier, "custom scheduler choice among eligible streams must be honored")
		assignments = append(assignments, recordedIDataAssignment{
			tsn: firstAfterRelease.tsn, sid: firstAfterRelease.streamIdentifier,
			mid: firstAfterRelease.messageIdentifier, len: len(firstAfterRelease.userData),
		})
		ackCumulative(t, assoc, firstAfterRelease.tsn, 65536)

		// Assigning stream 1 drops activeOverlap from 4096 to 3072 while stream 20 still has
		// all 3 fragments unassigned: fitting stream 2 must promote immediately without waiting
		// for all active work to clear!
		assert.True(t, spy.hasSeenStream(2), "fitting stream 2 must promote alongside unfinished stream 20")
		assert.False(t, spy.hasSeenStream(3), "stream 3 still exceeds remaining capacity alongside stream 20 + stream 2")

		secondAfterRelease := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(2), secondAfterRelease.streamIdentifier, "newly promoted stream 2 must run ahead of stream 20's completion")
		assignments = append(assignments, recordedIDataAssignment{
			tsn: secondAfterRelease.tsn, sid: secondAfterRelease.streamIdentifier,
			mid: secondAfterRelease.messageIdentifier, len: len(secondAfterRelease.userData),
		})
		ackCumulative(t, assoc, secondAfterRelease.tsn, 65536)
		assert.True(t, spy.hasSeenStream(3), "fitting stream 3 must promote alongside unfinished stream 20")

		for range 4 {
			c := gatherOneIData(t, assoc)
			assignments = append(assignments, recordedIDataAssignment{
				tsn: c.tsn, sid: c.streamIdentifier, mid: c.messageIdentifier, len: len(c.userData),
			})
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.LessOrEqual(t, peakMessageOverlap(t, assignments, msgLens), uint64(4096))
	})

	t.Run("oversized message runs alone and excludes competing starts at positive and zero B", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			peerCredit uint32
			bigSize    int
			smallSize  int
		}{
			{name: "5120 at B=4096", peerCredit: 4096, bigSize: 5120, smallSize: 1024},
			{name: "positive writes at B=0", peerCredit: 0, bigSize: 2048, smallSize: 1024},
		} {
			t.Run(tc.name, func(t *testing.T) {
				spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
				assoc := newCustomInterleavingDriver(t, 1056, tc.peerCredit, func() InterleavingStreamScheduler {
					return spy
				})

				sBig, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				sSmall, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
				require.NoError(t, err)

				_, err = sBig.Write(bytes.Repeat([]byte{'X'}, tc.bigSize))
				require.NoError(t, err)
				_, err = sSmall.Write(bytes.Repeat([]byte{'Y'}, tc.smallSize))
				require.NoError(t, err)

				// Big message runs alone; small message stays hidden until big finishes final assignment.
				bigFrags := tc.bigSize / 1024
				require.Len(t, spy.pushes, bigFrags)
				assert.False(t, spy.hasSeenStream(2))

				for i := range bigFrags {
					c := gatherOneIData(t, assoc)
					assert.Equal(t, uint16(1), c.streamIdentifier)
					if i < bigFrags-1 {
						assert.False(t, spy.hasSeenStream(2))
					} else {
						assert.True(t, spy.hasSeenStream(2), "competing write must be exposed once oversized message finishes")
					}
					ackCumulative(t, assoc, c.tsn, 65536)
				}

				cSmall := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(2), cSmall.streamIdentifier)
			})
		}

		t.Run("oversized arrival behind active fitting write waits until idle and blocks trailing small bypass", func(t *testing.T) {
			spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &priorityStreamScheduler{}}
			assoc := newCustomInterleavingDriver(t, 1056, 4096, func() InterleavingStreamScheduler {
				return spy
			})

			sActive, err := assoc.OpenStream(10, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			sBig, err := assoc.OpenStream(20, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			sSmall, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			_, err = sActive.Write(bytes.Repeat([]byte{'a'}, 2048)) // active (2048 <= 4096)
			require.NoError(t, err)
			_, err = sBig.Write(bytes.Repeat([]byte{'X'}, 5120)) // oversized (> 4096), blocked while sActive active
			require.NoError(t, err)
			_, err = sSmall.Write(bytes.Repeat([]byte{'1'}, 1024)) // would fit alongside sActive, must NOT bypass sBig!
			require.NoError(t, err)

			assert.False(t, spy.hasSeenStream(20))
			assert.False(t, spy.hasSeenStream(1), "trailing small write must not bypass blocked oversized start")

			// Finish sActive -> sBig is exposed alone while sSmall remains hidden until sBig finishes.
			for range 2 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(10), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			assert.True(t, spy.hasSeenStream(20))
			assert.False(t, spy.hasSeenStream(1), "oversized message must exclude trailing small start until finished")

			for range 5 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(20), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			assert.True(t, spy.hasSeenStream(1))
			cSmall := gatherOneIData(t, assoc)
			assert.Equal(t, uint16(1), cSmall.streamIdentifier)
		})
	})
}

func TestInterleavingCustomAdmission_RecoveryCrossingResetRestartAndDetach(t *testing.T) {
	t.Run("DATA, same-ID waiting DATA, close, crossing reset, replacement, parked release, and unrelated service", func(t *testing.T) {
		spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		assoc := newCustomInterleavingDriver(t, 256, 2048, func() InterleavingStreamScheduler {
			return spy
		})

		const (
			sid        uint16 = 1
			otherSID   uint16 = 2
			markerSID  uint16 = 3
			initialTSN uint32 = 1000
		)

		// At MTU 256, I-DATA max payload is 224 bytes; 500-byte writes fragment into 3 chunks (224+224+52).
		closing, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		unrelated, err := assoc.OpenStream(otherSID, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		markerOnly, err := assoc.OpenStream(markerSID, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Queue M1 (500B), same-ID waiting M2 (500B), and Close() on sid 1.
		_, err = closing.Write(bytes.Repeat([]byte{0x11}, 500))
		require.NoError(t, err)
		_, err = closing.Write(bytes.Repeat([]byte{0x22}, 500))
		require.NoError(t, err)
		require.NoError(t, closing.Close())

		// Verify: no exposure past M1, immediate suspension, single count in pendingQueue.
		require.Len(t, spy.pushes, 3, "neither waiting M2 nor reset marker may be exposed past M1")
		for _, p := range spy.pushes {
			assert.Equal(t, sid, p.sid)
			assert.False(t, p.isReset)
		}
		assoc.lock.RLock()
		assert.True(t, assoc.outgoingResets.pending(sid), "close must suspend sid immediately even while marker is hidden")
		assert.Equal(t, 7, assoc.pendingQueue.size(), "3 M1 + 3 M2 + 1 marker counted once")
		assert.Equal(t, 1000, assoc.pendingQueue.getNumBytes())
		assoc.lock.RUnlock()
		assert.Equal(t, 1000, assoc.BufferedAmount())

		// Crossing peer reset detaches closing; replacement opens on same sid and parks M3, M4, and its Close().
		assoc.lock.Lock()
		replies, err := assoc.handleReconfig(&chunkReconfig{
			paramA: &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: 1,
				senderLastTSN:                 assoc.peerLastTSN(),
				streamIdentifiers:             []uint16{sid},
			},
		})
		assoc.lock.Unlock()
		require.NoError(t, err)
		require.Len(t, replies, 1)

		replacement, err := assoc.OpenStream(sid, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.NotSame(t, closing, replacement)

		_, err = replacement.Write(bytes.Repeat([]byte{0x33}, 500))
		require.NoError(t, err)
		_, err = replacement.Write(bytes.Repeat([]byte{0x44}, 500))
		require.NoError(t, err)
		require.NoError(t, replacement.Close())

		replacement.lock.RLock()
		assert.Zero(t, replacement.nextOrderedMID, "parked replacement writes must stay unnumbered")
		replacement.lock.RUnlock()
		assert.Equal(t, 2000, assoc.BufferedAmount(), "BufferedAmount must count pending + parked bytes once")

		// Unrelated service preserved: fitting DATA on otherSID and zero-cost marker on markerSID
		// are exposed immediately even while sid 1 is active/suspended!
		_, err = unrelated.Write(bytes.Repeat([]byte{0x99}, 200))
		require.NoError(t, err)
		require.NoError(t, markerOnly.Close())
		require.Len(t, spy.pushes, 5)
		assert.Equal(t, otherSID, spy.pushes[3].sid)
		assert.Equal(t, markerSID, spy.pushes[4].sid)
		assert.True(t, spy.pushes[4].isReset)

		// Gather drains unrelated marker + DATA, M1, exposes & drains M2, then exposes & pops closing's marker.
		data1, resets1 := gatherCustomDataAndResetRequests(t, assoc)
		require.Len(t, data1, 7, "1 unrelated + 3 M1 + 3 M2 fragments")
		require.Len(t, resets1, 1)
		assert.Equal(t, []uint16{markerSID, sid}, resets1[0].streamIdentifiers)
		assert.Equal(t, initialTSN+6, resets1[0].senderLastTSN, "senderLastTSN must cover every earlier DATA fragment on sid 1")
		closingRSN := resets1[0].reconfigRequestSequenceNumber

		// Verify spy saw M2 only after M1 and closing's marker only after M2.
		require.Len(t, spy.pushes, 9)
		assert.Equal(t, sid, spy.pushes[8].sid)
		assert.True(t, spy.pushes[8].isReset)

		// Success Performed completes against closing (identity) and releases replacement's M3, M4, and marker.
		assoc.lock.Lock()
		respPackets, err := assoc.handleReconfig(&chunkReconfig{
			paramA: &paramReconfigResponse{
				reconfigResponseSequenceNumber: closingRSN,
				result:                         reconfigResultSuccessPerformed,
			},
		})
		assoc.lock.Unlock()
		require.NoError(t, err)
		assert.Empty(t, respPackets)

		closing.lock.RLock()
		assert.Zero(t, closing.nextOrderedMID, "Success Performed must zero closing instance's MID cursor")
		closing.lock.RUnlock()
		replacement.lock.RLock()
		assert.Equal(t, uint32(2), replacement.nextOrderedMID, "replacement's two released writes numbered 0 and 1")
		replacement.lock.RUnlock()

		// Only M3 (3 fragments) exposed immediately; M4 and replacement's marker stay hidden behind M3!
		require.Len(t, spy.pushes, 12)
		assoc.lock.RLock()
		assert.True(t, assoc.outgoingResets.pending(sid), "released marker must keep sid 1 suspended")
		assert.Equal(t, 7, assoc.pendingQueue.size())
		assert.Equal(t, 1000, assoc.pendingQueue.getNumBytes())
		assoc.lock.RUnlock()

		// Acknowledge data1 so live rwnd has room for M3 + M4.
		ackCumulative(t, assoc, data1[len(data1)-1].tsn, 4096)

		// Gather drains M3, exposes & drains M4, then exposes & pops replacement's marker.
		data2, resets2 := gatherCustomDataAndResetRequests(t, assoc)
		require.Len(t, data2, 6)
		require.Len(t, resets2, 1)
		assert.Equal(t, []uint16{sid}, resets2[0].streamIdentifiers)
		assert.Equal(t, initialTSN+12, resets2[0].senderLastTSN, "senderLastTSN must cover all of M3 and M4")
		assert.Equal(t, uint32(0), data2[0].messageIdentifier)
		assert.Equal(t, uint32(1), data2[3].messageIdentifier)

		assoc.lock.RLock()
		assert.Zero(t, assoc.pendingQueue.size())
		assert.Zero(t, assoc.pendingQueue.getNumBytes())
		assoc.lock.RUnlock()
	})

	t.Run("restart and detach clear hidden references and do not leak choice or reset state", func(t *testing.T) {
		var schedulers []*inspectingFactoryScheduler
		factory := func() InterleavingStreamScheduler {
			s := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
			schedulers = append(schedulers, s)

			return s
		}

		// Establish generation 0 with interleaving and scarce credit B = 4096.
		assoc := newCustomInterleavingDriver(t, 1056, 4096, factory)
		require.Len(t, schedulers, 1)
		sched0 := schedulers[0]

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Queue exposed DATA on s1, hidden competing DATA on s2, and hidden reset marker on s1.
		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
		require.NoError(t, err)
		require.NoError(t, s1.Close())
		assert.False(t, sched0.hasSeenStream(2))

		assoc.lock.RLock()
		oldPolicy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, oldPolicy.opaque)
		assert.NotEmpty(t, oldPolicy.opaque.streamQueues)
		assoc.lock.RUnlock()

		// Accepted restart with larger credit B = 8192 -> fresh scheduler, no leaked hidden data or reset state!
		gen1Init := restartTestInit(0x33333333, &paramSupportedExtensions{
			ChunkTypes: []chunkType{ctIData},
		})
		gen1Init.advertisedReceiverWindowCredit = 8192
		assoc.lock.Lock()
		ack1, cookie1 := issueRestartCookie(t, assoc, gen1Init)
		replies1 := echoRestartCookiePacket(assoc, ack1.initiateTag, cookie1)
		assoc.lock.Unlock()
		require.Len(t, replies1, 1)
		require.Len(t, schedulers, 2)
		sched1 := schedulers[1]
		assert.Equal(t, 2, sched0.resets, "accepted restart must call Reset() on detached generation-0 scheduler")
		assert.Empty(t, oldPolicy.opaque.streamQueues, "accepted restart must clear old hidden stream queues")
		assert.Nil(t, oldPolicy.opaque.availableHead)
		assert.Nil(t, oldPolicy.opaque.availableTail)
		assert.Zero(t, oldPolicy.admission.activeOverlap)
		assert.Empty(t, oldPolicy.admission.activeByStream)
		assert.Equal(t, 1, sched1.resets)
		assert.Empty(t, sched1.pushes, "restarted scheduler must not receive stale hidden choices or markers")

		assoc.lock.RLock()
		assert.Zero(t, assoc.pendingQueue.size())
		assert.Zero(t, assoc.pendingQueue.getNumBytes())
		assert.False(t, assoc.outgoingResets.pending(1), "old hidden reset marker suspension must not leak across restart")
		newPolicy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, newPolicy.admission)
		assert.Equal(t, uint64(8192), newPolicy.admission.capacity)
		assert.Zero(t, newPolicy.admission.activeOverlap)
		assoc.lock.RUnlock()

		// Surviving open stream s2 and fresh s3 on new generation both fit at B = 8192!
		s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{'C'}, 3072))
		require.NoError(t, err)
		_, err = s3.Write(bytes.Repeat([]byte{'D'}, 3072))
		require.NoError(t, err)
		assert.True(t, sched1.hasSeenStream(2))
		assert.True(t, sched1.hasSeenStream(3), "new generation capacity 8192 must admit both 3072-byte messages")

		// Queue hidden work on s4 (6144+3072 > 8192).
		s4, err := assoc.OpenStream(4, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = s4.Write(bytes.Repeat([]byte{'E'}, 3072))
		require.NoError(t, err)
		assert.False(t, sched1.hasSeenStream(4))

		// Failed restart (factory returns nil) must preserve existing generation's hidden waiting work
		// and allow s2, s3, and hidden s4 to drain cleanly under B = 8192.
		failInit := restartTestInit(0x44444444, &paramSupportedExtensions{
			ChunkTypes: []chunkType{ctIData},
		})
		assoc.lock.Lock()
		savedFactory := assoc.pendingQueue.newStreamScheduler
		assoc.pendingQueue.newStreamScheduler = func() InterleavingStreamScheduler { return nil }
		failAck, failCookie := issueRestartCookie(t, assoc, failInit)
		failReplies := echoRestartCookiePacket(assoc, failAck.initiateTag, failCookie)
		assoc.pendingQueue.newStreamScheduler = savedFactory
		assert.Nil(t, failReplies)
		assert.Equal(t, 9, assoc.pendingQueue.size(), "failed restart must preserve queued and hidden chunks")
		assoc.lock.Unlock()

		msgLens := map[[2]uint32]uint64{{2, 0}: 3072, {3, 0}: 3072, {4, 0}: 3072}
		var drained []recordedIDataAssignment
		for i := range 9 {
			c := gatherOneIData(t, assoc)
			drained = append(drained, recordedIDataAssignment{
				tsn: c.tsn, sid: c.streamIdentifier, mid: c.messageIdentifier, len: len(c.userData),
			})
			ackCumulative(t, assoc, c.tsn, 65536)
			if i == 2 {
				// LIFO finished s3 (3 fragments) while s2 still holds 3072/8192:
				// hidden s4 (3072) must promote immediately alongside unfinished s2!
				assert.True(t, sched1.hasSeenStream(4), "hidden s4 must promote alongside unfinished s2 after failed restart")
			}
		}
		assert.True(t, sched1.hasSeenStream(4), "hidden s4 must promote and drain after failed restart")
		assert.LessOrEqual(t, peakMessageOverlap(t, drained, msgLens), uint64(8192))

		// Accepted restart from interleaving to classic DATA (no ctIData extension) must also
		// reset sched1 and clear any hidden waiting references.
		_, err = s2.Write(bytes.Repeat([]byte{'F'}, 6144))
		require.NoError(t, err)
		_, err = s4.Write(bytes.Repeat([]byte{'G'}, 3072)) // hidden (6144+3072 > 8192)
		require.NoError(t, err)

		classicInit := restartTestInit(0x55555555)
		assoc.lock.Lock()
		classicAck, classicCookie := issueRestartCookie(t, assoc, classicInit)
		classicReplies := echoRestartCookiePacket(assoc, classicAck.initiateTag, classicCookie)
		_, isMsgPolicy := assoc.pendingQueue.policy.(*messagePendingQueuePolicy)
		assoc.lock.Unlock()
		require.Len(t, classicReplies, 1)
		assert.True(t, isMsgPolicy, "restart without ctIData must switch to messagePendingQueuePolicy")
		assert.Equal(t, 2, sched1.resets, "restart to classic DATA must call Reset() on detached custom scheduler")
		assert.Empty(t, newPolicy.opaque.streamQueues, "restart to classic DATA must clear hidden stream queues")
		assert.Nil(t, newPolicy.opaque.availableHead)
		assert.Nil(t, newPolicy.opaque.availableTail)
		assert.Zero(t, newPolicy.admission.activeOverlap)
		assert.Empty(t, newPolicy.admission.activeByStream)
	})
}
