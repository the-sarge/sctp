// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type gatheredChunks struct {
	data        []*chunkPayloadData
	forwardTSN  []*chunkForwardTSN
	iForwardTSN []*chunkIForwardTSN
	shutdown    []*chunkShutdown
}

func decodeGatheredPackets(t *testing.T, rawPackets [][]byte) gatheredChunks {
	t.Helper()

	var result gatheredChunks
	for _, raw := range rawPackets {
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(true, raw))
		for _, ch := range pkt.chunks {
			switch typed := ch.(type) {
			case *chunkPayloadData:
				result.data = append(result.data, typed)
			case *chunkForwardTSN:
				result.forwardTSN = append(result.forwardTSN, typed)
			case *chunkIForwardTSN:
				result.iForwardTSN = append(result.iForwardTSN, typed)
			case *chunkShutdown:
				result.shutdown = append(result.shutdown, typed)
			}
		}
	}

	return result
}

func newTimedAbandonmentTestAssociation(t *testing.T) *Association {
	t.Helper()

	assoc := newTimerTestAssociation(t, Config{})
	assoc.useForwardTSN = true

	return assoc
}

func TestTimedAbandonmentMeasuresStableLifetime(t *testing.T) {
	t.Run("retransmission_timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimedAbandonmentTestAssociation(t)
			firstTSN := assoc.outboundTSNLedger.nextTSN()

			stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			stream.SetReliabilityParams(false, ReliabilityTypeTimed, 1500)

			_, err = stream.WriteSCTP([]byte("timed-rto"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			rawInitial, _ := assoc.gatherOutbound()
			initial := decodeGatheredPackets(t, rawInitial)
			require.Len(t, initial.data, 1)
			assert.Equal(t, firstTSN, initial.data[0].tsn)
			assert.Empty(t, initial.forwardTSN)

			// First T3-rtx at 1 s: message lifetime (1,000 ms) < 1,500 ms limit -> retransmit.
			time.Sleep(1 * time.Second)
			synctest.Wait()
			require.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts())

			rawFirstRtx, _ := assoc.gatherOutbound()
			firstRtx := decodeGatheredPackets(t, rawFirstRtx)
			require.Len(t, firstRtx.data, 1)
			assert.Equal(t, firstTSN, firstRtx.data[0].tsn)
			assert.Empty(t, firstRtx.forwardTSN)

			// Second T3-rtx at 3 s (1 s + 2 s backoff): message lifetime (3,000 ms) >= 1,500 ms -> abandon.
			time.Sleep(2 * time.Second)
			synctest.Wait()
			require.Equal(t, uint64(2), assoc.stats.getNumT3Timeouts())

			rawSecondRtx, _ := assoc.gatherOutbound()
			secondRtx := decodeGatheredPackets(t, rawSecondRtx)
			assert.Empty(t, secondRtx.data, "expired timed chunk must not be placed on wire")
			require.Len(t, secondRtx.forwardTSN, 1, "same gather must emit FORWARD-TSN")
			assert.Equal(t, firstTSN, secondRtx.forwardTSN[0].newCumulativeTSN)
			assert.Equal(t, []chunkForwardTSNStream{{identifier: 1, sequence: 0}}, secondRtx.forwardTSN[0].streams)

			assoc.lock.RLock()
			chunk, ok := assoc.outboundTSNLedger.retained(firstTSN)
			assoc.lock.RUnlock()
			require.True(t, ok)
			assert.Equal(t, uint32(2), chunk.nSent, "abandoned attempt must not increment nSent")
			assert.False(t, chunk.retransmit, "abandoned chunk must lose retransmission mark")
		})
	})

	t.Run("fast_retransmission", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimedAbandonmentTestAssociation(t)
			firstTSN := assoc.outboundTSNLedger.nextTSN()

			timedStream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			timedStream.SetReliabilityParams(false, ReliabilityTypeTimed, 200)

			reliableStream, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			reliableStream.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

			_, err = timedStream.WriteSCTP([]byte("timed-fast"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			for range 3 {
				_, err = reliableStream.WriteSCTP([]byte("rel"), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
			}

			// Send all four chunks at the same virtual instant so RACK does not mark TSN 100.
			rawInitial, _ := assoc.gatherOutbound()
			initial := decodeGatheredPackets(t, rawInitial)
			require.Len(t, initial.data, 4)
			assert.Equal(t, firstTSN, initial.data[0].tsn)
			assert.Empty(t, initial.forwardTSN)

			// Advance past the 200 ms timed limit while staying before the 1 s T3-rtx timeout.
			time.Sleep(300 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, uint64(0), assoc.stats.getNumT3Timeouts())

			// Three SACKs each newly acknowledging a later reliable chunk produce three miss indications.
			assoc.lock.Lock()
			for gapEnd := uint16(2); gapEnd <= 4; gapEnd++ {
				err = assoc.handleSack(&chunkSelectiveAck{
					cumulativeTSNAck:               firstTSN - 1,
					advertisedReceiverWindowCredit: 4096,
					gapAckBlocks:                   []gapAckBlock{{start: 2, end: gapEnd}},
				})
				require.NoError(t, err)
			}
			timedChunk, ok := assoc.outboundTSNLedger.retained(firstTSN)
			require.True(t, ok)
			require.False(t, timedChunk.retransmit, "must exercise fast-retransmission selector, not RACK/T3")
			require.True(t, assoc.willRetransmitFast)
			assoc.lock.Unlock()

			rawFastRtx, _ := assoc.gatherOutbound()
			fastRtx := decodeGatheredPackets(t, rawFastRtx)
			assert.Empty(t, fastRtx.data, "expired fast-retransmit candidate must not be placed")
			require.Len(t, fastRtx.forwardTSN, 1, "same gather must emit FORWARD-TSN")
			assert.Equal(t, firstTSN, fastRtx.forwardTSN[0].newCumulativeTSN)
			assert.Equal(t, []chunkForwardTSNStream{{identifier: 1, sequence: 0}}, fastRtx.forwardTSN[0].streams)
			assert.Equal(t, uint64(0), assoc.stats.getNumFastRetrans(), "expired candidate must not update fast-retransmit stats")

			assoc.lock.RLock()
			assert.Equal(t, uint32(1), timedChunk.nSent, "abandoned attempt must not increment nSent")
			assoc.lock.RUnlock()
		})
	})
}

func TestTimedAbandonmentOfPartlySentMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newTimedAbandonmentTestAssociation(t)
		firstTSN := assoc.outboundTSNLedger.nextTSN()
		assoc.maxPayloadSize = 4
		assoc.setRWND(4)

		stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.SetReliabilityParams(false, ReliabilityTypeTimed, 500)

		// Twelve bytes split into three 4-byte fragments; peer's receive credit of 4 admits only the first.
		_, err = stream.WriteSCTP([]byte("abcdefghijkl"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		rawInitial, _ := assoc.gatherOutbound()
		initial := decodeGatheredPackets(t, rawInitial)
		require.Len(t, initial.data, 1)
		assert.Equal(t, firstTSN, initial.data[0].tsn)
		assert.True(t, initial.data[0].beginningFragment)
		assert.False(t, initial.data[0].endingFragment)
		assert.Empty(t, initial.forwardTSN)

		// Phase 1: T3-rtx at 1 s exceeds the 500 ms limit, but the message is partly sent -> retransmit first fragment.
		time.Sleep(1 * time.Second)
		synctest.Wait()
		require.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts())

		rawPhase1, _ := assoc.gatherOutbound()
		phase1 := decodeGatheredPackets(t, rawPhase1)
		require.Len(t, phase1.data, 1)
		assert.Equal(t, firstTSN, phase1.data[0].tsn)
		assert.Empty(t, phase1.forwardTSN)

		// Phase 2: SACK cumulatively acknowledges the first fragment and opens peer's receive credit -> both remaining fragments are sent.
		assoc.lock.Lock()
		err = assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN,
			advertisedReceiverWindowCredit: 4096,
		})
		assoc.lock.Unlock()
		require.NoError(t, err)

		rawPhase2, _ := assoc.gatherOutbound()
		phase2 := decodeGatheredPackets(t, rawPhase2)
		require.Len(t, phase2.data, 2)
		assert.Equal(t, firstTSN+1, phase2.data[0].tsn)
		assert.Equal(t, firstTSN+2, phase2.data[1].tsn)
		assert.True(t, phase2.data[1].endingFragment)
		assert.Empty(t, phase2.forwardTSN)

		// Phase 3: next T3-rtx expiry finds the message fully assigned and expired -> no DATA, FORWARD-TSN covers tail with SSN 0.
		nextRTO := time.Duration(assoc.rtoMgr.getRTO()) * time.Millisecond
		time.Sleep(nextRTO)
		synctest.Wait()
		require.Equal(t, uint64(2), assoc.stats.getNumT3Timeouts())

		rawPhase3, _ := assoc.gatherOutbound()
		phase3 := decodeGatheredPackets(t, rawPhase3)
		assert.Empty(t, phase3.data, "expired tail fragments must not be retransmitted")
		require.Len(t, phase3.forwardTSN, 1, "same gather must emit FORWARD-TSN covering tail")
		assert.Equal(t, firstTSN+2, phase3.forwardTSN[0].newCumulativeTSN)
		assert.Equal(t, []chunkForwardTSNStream{{identifier: 1, sequence: 0}}, phase3.forwardTSN[0].streams)

		// Cumulative acknowledgement of the abandoned tail (nSent == 1) must not sample RTT.
		srttBefore := assoc.SRTT()
		assoc.lock.Lock()
		err = assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN + 2,
			advertisedReceiverWindowCredit: 4096,
		})
		assoc.lock.Unlock()
		require.NoError(t, err)
		assert.InDelta(t, srttBefore, assoc.SRTT(), 1e-9, "abandoned chunk must not produce an RTT sample")
	})
}

func TestRetransmissionSkipsCountAbandonedFragment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newTimedAbandonmentTestAssociation(t)
		firstTSN := assoc.outboundTSNLedger.nextTSN()
		// Keep both 4-byte fragments well within the one-MTU cwnd after T3-rtx.
		assoc.maxPayloadSize = 4

		stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.SetReliabilityParams(false, ReliabilityTypeRexmit, 1)

		_, err = stream.WriteSCTP([]byte("abcdefgh"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		rawInitial, _ := assoc.gatherOutbound()
		initial := decodeGatheredPackets(t, rawInitial)
		require.Len(t, initial.data, 2)
		assert.Equal(t, firstTSN, initial.data[0].tsn)
		assert.Equal(t, firstTSN+1, initial.data[1].tsn)

		// T3-rtx marks both fragments for retransmission.
		time.Sleep(1 * time.Second)
		synctest.Wait()
		require.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts())

		// Retransmitting the first fragment abandons the message by count; the second must not be placed.
		rawRtx, _ := assoc.gatherOutbound()
		rtx := decodeGatheredPackets(t, rawRtx)
		require.Len(t, rtx.data, 1, "second fragment of count-abandoned message must not be placed")
		assert.Equal(t, firstTSN, rtx.data[0].tsn)

		assoc.lock.RLock()
		secondChunk, ok := assoc.outboundTSNLedger.retained(firstTSN + 1)
		assoc.lock.RUnlock()
		require.True(t, ok)
		assert.Equal(t, uint32(1), secondChunk.nSent)
		assert.False(t, secondChunk.retransmit)
	})
}

func TestTimedAbandonmentFastRetransmissionSendTimestampOrder(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state uint32
	}{
		{name: "established_state", state: established},
		{name: "shutdown_pending_state", state: shutdownPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				assoc := newTimedAbandonmentTestAssociation(t)
				firstTSN := assoc.outboundTSNLedger.nextTSN()

				stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				stream.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

				_, err = stream.WriteSCTP([]byte("fast"), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				rawInitial, _ := assoc.gatherOutbound()
				require.Len(t, decodeGatheredPackets(t, rawInitial).data, 1)

				// Queue a new DATA chunk and arm fast retransmission for firstTSN.
				_, err = stream.WriteSCTP([]byte("new"), PayloadTypeWebRTCBinary)
				require.NoError(t, err)

				assoc.lock.Lock()
				fastChunk, ok := assoc.outboundTSNLedger.retained(firstTSN)
				require.True(t, ok)
				fastChunk.missIndicator = 3
				assoc.willRetransmitFast = true
				assoc.setState(tc.state)
				assoc.lock.Unlock()

				rawMixed, _ := assoc.gatherOutbound()
				mixed := decodeGatheredPackets(t, rawMixed)
				require.Len(t, mixed.data, 2)

				assoc.lock.RLock()
				newChunk, ok := assoc.outboundTSNLedger.retained(firstTSN + 1)
				require.True(t, ok)
				assert.False(t, fastChunk.since.Before(newChunk.since),
					"fast retransmission send time must not precede new DATA sent earlier in the same gather")
				assoc.lock.RUnlock()
			})
		})
	}

	t.Run("rack_marks_lost_new_data_when_fast_retransmission_is_acked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimedAbandonmentTestAssociation(t)
			firstTSN := assoc.outboundTSNLedger.nextTSN()

			stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			stream.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

			// Send firstTSN initially.
			_, err = stream.WriteSCTP([]byte("fast"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			rawInitial, _ := assoc.gatherOutbound()
			require.Len(t, decodeGatheredPackets(t, rawInitial).data, 1)

			// Simulate a gather eligibility snapshot taken before Stage 2 stamps new DATA.
			eligibilityNow := time.Now()
			time.Sleep(2 * time.Millisecond)

			_, err = stream.WriteSCTP([]byte("new"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			assoc.lock.Lock()
			allowance := dataBurstAllowance{}
			groups, _ := assoc.popPendingDataChunksToSend(&allowance)
			require.Len(t, groups, 1)
			newChunk, ok := assoc.outboundTSNLedger.retained(firstTSN + 1)
			require.True(t, ok)

			time.Sleep(2 * time.Millisecond)

			fastChunk, ok := assoc.outboundTSNLedger.retained(firstTSN)
			require.True(t, ok)
			fastChunk.missIndicator = 3
			assoc.willRetransmitFast = true

			selected := assoc.selectFastRetransmissions(&allowance, eligibilityNow, &writerRecovery{})
			published := assoc.outboundTSNLedger.cumulativeTSN()
			rawFast := assoc.marshalSelectedData(nil, selected, &published)
			require.Len(t, decodeGatheredPackets(t, rawFast).data, 1)
			require.True(t, fastChunk.since.After(newChunk.since),
				"fast retransmission must record a fresh send time after new DATA")

			// Acknowledge firstTSN with zero reordering window (no RTT samples yet) while newChunk remains lost.
			err = assoc.handleSack(&chunkSelectiveAck{
				cumulativeTSNAck:               firstTSN,
				advertisedReceiverWindowCredit: 4096,
			})
			require.NoError(t, err)
			assert.True(t, newChunk.retransmit, "RACK must mark lost new DATA for retransmission")
			assoc.lock.Unlock()
		})
	})
}

var errCustomSchedulerPop = errors.New("unexpected chunk popped from custom scheduler")

// endingBeforeMiddleScheduler returns the first fragment, then the ending
// fragment, then the middle fragment to exercise out-of-order custom I-DATA scheduling.
type endingBeforeMiddleScheduler struct {
	chunks []StreamSchedulerChunk
}

func (s *endingBeforeMiddleScheduler) Reset() {
	s.chunks = nil
}

func (s *endingBeforeMiddleScheduler) Push(chunk StreamSchedulerChunk) {
	s.chunks = append(s.chunks, chunk)
}

func (s *endingBeforeMiddleScheduler) Peek() StreamSchedulerChunk {
	if len(s.chunks) == 0 {
		return nil
	}
	if len(s.chunks) == 2 {
		// After fragment 0 is popped, prefer the ending fragment (index 1) ahead of the middle (index 0).
		return s.chunks[1]
	}

	return s.chunks[0]
}

func (s *endingBeforeMiddleScheduler) Pop(chunk StreamSchedulerChunk) error {
	for idx, candidate := range s.chunks {
		if candidate == chunk {
			s.chunks = append(s.chunks[:idx], s.chunks[idx+1:]...)

			return nil
		}
	}

	return errCustomSchedulerPop
}

func TestTimedAbandonmentOfOutOfOrderInterleavedMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := Config{}
		opt := WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler {
			return &endingBeforeMiddleScheduler{}
		}))
		require.NoError(t, opt.applyClient(&cfg))

		assoc := newTimerTestAssociation(t, cfg)
		assoc.useInterleaving = true
		assoc.useIForwardTSN = true
		require.NoError(t, assoc.pendingQueue.setInterleaving(true))
		assoc.maxPayloadSize = 4
		assoc.congestionWindow = newCongestionWindow(0, 0, 4096)
		// Peer's receive credit of 6 admits fragment 0 (4 bytes) and fragment 2 (2 bytes),
		// leaving middle fragment 1 (4 bytes) pending without a TSN.
		assoc.setRWND(6)

		firstTSN := assoc.outboundTSNLedger.nextTSN()
		stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.SetReliabilityParams(false, ReliabilityTypeTimed, 500)

		_, err = stream.WriteSCTP([]byte("0123456789"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		rawInitial, _ := assoc.gatherOutbound()
		initial := decodeGatheredPackets(t, rawInitial)
		require.Len(t, initial.data, 2)
		assert.Equal(t, firstTSN, initial.data[0].tsn)
		assert.True(t, initial.data[0].beginningFragment)
		assert.Equal(t, firstTSN+1, initial.data[1].tsn)
		assert.True(t, initial.data[1].endingFragment)
		assert.Empty(t, initial.iForwardTSN)

		// T3-rtx at 1 s exceeds the 500 ms limit, but middle fragment 1 still has no TSN ->
		// both assigned fragments remain eligible and no I-FORWARD-TSN is emitted.
		time.Sleep(1 * time.Second)
		synctest.Wait()
		require.Equal(t, uint64(1), assoc.stats.getNumT3Timeouts())

		rawPhase1, _ := assoc.gatherOutbound()
		phase1 := decodeGatheredPackets(t, rawPhase1)
		require.Len(t, phase1.data, 1, "assigned fragment must be retransmitted while middle fragment has no TSN")
		assert.Equal(t, firstTSN, phase1.data[0].tsn)
		assert.Empty(t, phase1.iForwardTSN, "must not emit I-FORWARD-TSN while middle fragment has no TSN")

		assoc.lock.RLock()
		chunk0, ok0 := assoc.outboundTSNLedger.retained(firstTSN)
		chunk2, ok2 := assoc.outboundTSNLedger.retained(firstTSN + 1)
		require.True(t, ok0 && ok2)
		assert.False(t, chunk0.abandoned(), "first fragment must remain eligible while middle fragment is pending")
		assert.False(t, chunk2.abandoned(), "ending fragment must remain eligible while middle fragment is pending")
		assoc.lock.RUnlock()

		// Restore peer's receive credit -> remaining eligible retransmit (TSN 101, ending fragment)
		// and pending middle fragment (TSN 102, first transmission) are sent with no I-FORWARD-TSN.
		assoc.lock.Lock()
		err = assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN - 1,
			advertisedReceiverWindowCredit: 4096,
		})
		assoc.lock.Unlock()
		require.NoError(t, err)

		rawPhase2, _ := assoc.gatherOutbound()
		phase2 := decodeGatheredPackets(t, rawPhase2)
		require.Len(t, phase2.data, 2)
		assert.Equal(t, firstTSN+1, phase2.data[0].tsn)
		assert.True(t, phase2.data[0].endingFragment)
		assert.Equal(t, firstTSN+2, phase2.data[1].tsn)
		assert.False(t, phase2.data[1].beginningFragment)
		assert.False(t, phase2.data[1].endingFragment)
		assert.Empty(t, phase2.iForwardTSN)

		// Next T3-rtx finds all fragments assigned and lifetime expired -> no DATA, same-gather I-FORWARD-TSN.
		nextRTO := time.Duration(assoc.rtoMgr.getRTO()) * time.Millisecond
		time.Sleep(nextRTO)
		synctest.Wait()
		require.Equal(t, uint64(2), assoc.stats.getNumT3Timeouts())

		rawPhase3, _ := assoc.gatherOutbound()
		phase3 := decodeGatheredPackets(t, rawPhase3)
		assert.Empty(t, phase3.data, "expired fully-assigned I-DATA fragments must not be retransmitted")
		require.Len(t, phase3.iForwardTSN, 1, "same gather must emit I-FORWARD-TSN")
		assert.Equal(t, firstTSN+2, phase3.iForwardTSN[0].newCumulativeTSN)
		assert.Equal(t, []chunkIForwardTSNStream{{
			identifier:        1,
			unordered:         false,
			messageIdentifier: 0,
		}}, phase3.iForwardTSN[0].streams)

		// Cumulative SACK releases all retained chunks and allows SHUTDOWN to drain cleanly.
		assoc.lock.Lock()
		assoc.setState(shutdownPending)
		err = assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN + 2,
			advertisedReceiverWindowCredit: 4096,
		})
		require.NoError(t, err)
		assert.Zero(t, assoc.outboundTSNLedger.retainedCount())
		assoc.lock.Unlock()

		rawDrain, _ := assoc.gatherOutbound()
		drain := decodeGatheredPackets(t, rawDrain)
		assert.Empty(t, drain.data)
		require.Len(t, drain.shutdown, 1, "shutdownPending must drain to SHUTDOWN after cumulative SACK")
	})
}
