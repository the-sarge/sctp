// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type gatheredChunks struct {
	data       []*chunkPayloadData
	forwardTSN []*chunkForwardTSN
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
			firstTSN := assoc.myNextTSN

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
			chunk, ok := assoc.inflightQueue.get(firstTSN)
			assoc.lock.RUnlock()
			require.True(t, ok)
			assert.Equal(t, uint32(2), chunk.nSent, "abandoned attempt must not increment nSent")
			assert.False(t, chunk.retransmit, "abandoned chunk must lose retransmission mark")
		})
	})

	t.Run("fast_retransmission", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimedAbandonmentTestAssociation(t)
			firstTSN := assoc.myNextTSN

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
			timedChunk, ok := assoc.inflightQueue.get(firstTSN)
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
		firstTSN := assoc.myNextTSN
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
		assert.Equal(t, srttBefore, assoc.SRTT(), "abandoned chunk must not produce an RTT sample")
	})
}

func TestRetransmissionSkipsCountAbandonedFragment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newTimedAbandonmentTestAssociation(t)
		firstTSN := assoc.myNextTSN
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
		secondChunk, ok := assoc.inflightQueue.get(firstTSN + 1)
		assoc.lock.RUnlock()
		require.True(t, ok)
		assert.Equal(t, uint32(1), secondChunk.nSent)
		assert.False(t, secondChunk.retransmit)
	})
}
