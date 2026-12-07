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

func TestAdvancedPeerAckPointBoundInCumulativeTransition(t *testing.T) {
	t.Run("t3_during_buffered_amount_callback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{})
			assoc.useForwardTSN = true

			reliableStream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			unreliableStream, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			unreliableStream.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)

			var (
				callbackRan             bool
				observedAdvanced        uint32
				observedWillSendForward bool
				observedT3Timeouts      uint64
			)
			reliableStream.OnBufferedAmountLow(func() {
				callbackRan = true
				rto := time.Duration(assoc.rtoMgr.getRTO()) * time.Millisecond
				time.Sleep(rto + time.Millisecond)
				synctest.Wait()

				assoc.lock.RLock()
				observedAdvanced = assoc.outboundTSNLedger.advancedPeerAckPoint()
				observedWillSendForward = assoc.willSendForwardTSN
				observedT3Timeouts = assoc.stats.getNumT3Timeouts()
				assoc.lock.RUnlock()
			})

			_, err = reliableStream.WriteSCTP([]byte("tsn-100"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			packets, _ := assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			_, err = unreliableStream.WriteSCTP([]byte("tsn-101"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = unreliableStream.WriteSCTP([]byte("tsn-102"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			packets, _ = assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			assoc.lock.RLock()
			require.Equal(t, uint32(103), assoc.outboundTSNLedger.nextTSN())
			assoc.lock.RUnlock()

			assoc.lock.Lock()
			err = assoc.handleSack(&chunkSelectiveAck{
				cumulativeTSNAck:               100,
				advertisedReceiverWindowCredit: 4096,
			})
			assoc.lock.Unlock()
			require.NoError(t, err)

			require.True(t, callbackRan, "buffered-amount-low callback should run during SACK processing")
			require.Equal(t, uint64(1), observedT3Timeouts, "T3-rtx should expire during callback window")
			assert.Equal(t, uint32(102), observedAdvanced, "advanced peer ack point should advance over abandoned TSNs 101 and 102")
			assert.True(t, observedWillSendForward, "T3-rtx inside callback window should schedule FORWARD-TSN")
		})
	})

	t.Run("gap_acknowledged_only_stops_walk", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newTimerTestAssociation(t, Config{})
			assoc.useForwardTSN = true

			reliableStream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			unreliableStream, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			unreliableStream.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)

			_, err = reliableStream.WriteSCTP([]byte("tsn-100"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			packets, _ := assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			_, err = unreliableStream.WriteSCTP([]byte("tsn-101"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			packets, _ = assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			_, err = reliableStream.WriteSCTP([]byte("tsn-102"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			packets, _ = assoc.gatherOutbound()
			require.NotEmpty(t, packets)

			assoc.lock.Lock()
			require.Equal(t, uint32(103), assoc.outboundTSNLedger.nextTSN())

			err = assoc.handleSack(&chunkSelectiveAck{
				cumulativeTSNAck:               100,
				advertisedReceiverWindowCredit: 4096,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			require.NoError(t, err)

			assert.Equal(t, uint32(100), assoc.outboundTSNLedger.cumulativeTSN())
			assert.Equal(t, uint32(101), assoc.outboundTSNLedger.advancedPeerAckPoint())
			assert.True(t, assoc.willSendForwardTSN)

			chunk102, ok := assoc.outboundTSNLedger.retained(102)
			require.True(t, ok)
			assert.True(t, chunk102.acked)
			assert.False(t, chunk102.abandoned())
			assoc.lock.Unlock()
		})
	})
}
