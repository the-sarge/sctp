// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js && go1.25

package sctp

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssociationPassiveSideStartsInSlowStart(t *testing.T) {
	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	bridge := test.NewBridge()
	client, server, err := createNewAssociationPair(bridge, ackModeNoDelay, 0)
	require.NoError(t, err, "failed to create association pair")
	defer closeAssociationPair(t, bridge, client, server)

	server.lock.RLock()
	serverSSThresh := server.congestionWindow.slowStartThreshold()
	serverRWND := server.RWND()
	serverCWND := server.CWND()
	server.lock.RUnlock()

	assert.Equal(t, serverRWND, serverSSThresh, "passive endpoint ssthresh should equal peer receive credit")
	assert.GreaterOrEqual(t, serverSSThresh, serverCWND, "passive endpoint should start in slow start")

	client.lock.RLock()
	clientSSThresh := client.congestionWindow.slowStartThreshold()
	clientRWND := client.RWND()
	clientCWND := client.CWND()
	client.lock.RUnlock()

	assert.Equal(t, clientRWND, clientSSThresh, "active endpoint ssthresh should equal peer receive credit")
	assert.GreaterOrEqual(t, clientSSThresh, clientCWND, "active endpoint should start in slow start")
}

func TestT3TimeoutResetsPartialBytesAckedOutsideFastRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newTimerTestAssociation(t, Config{})

		assoc.lock.Lock()
		// Use a valid peer receive credit smaller than the initial congestion window
		// so the association enters congestion avoidance without seeding fields directly.
		assoc.setPeerInit(&chunkInitCommon{
			initiateTag:                    1,
			advertisedReceiverWindowCredit: 2000,
			numOutboundStreams:             1,
			numInboundStreams:              1,
			initialTSN:                     1,
		})
		require.Greater(t, assoc.CWND(), assoc.congestionWindow.slowStartThreshold(), "association should be in congestion avoidance")
		require.False(t, assoc.congestionWindow.inFastRecovery())
		assoc.lock.Unlock()

		stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		firstTSN := assoc.outboundTSNLedger.nextTSN()
		_, err = stream.WriteSCTP([]byte("a"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = stream.WriteSCTP([]byte("b"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		packets, _ := assoc.gatherOutbound()
		require.NotEmpty(t, packets)

		assoc.lock.Lock()
		err = assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN,
			advertisedReceiverWindowCredit: 4096,
		})
		require.NoError(t, err)
		require.False(t, assoc.congestionWindow.inFastRecovery())
		require.Equal(t, uint32(1), assoc.congestionWindow.partialBytesAcked, "congestion-avoidance SACK should accumulate partial_bytes_acked")
		require.True(t, assoc.t3RTX.isRunning(), "T3-rtx should stay armed while second chunk remains outstanding")
		rto := time.Duration(assoc.rtoMgr.getRTO()) * time.Millisecond
		assoc.lock.Unlock()

		time.Sleep(rto)
		synctest.Wait()

		assoc.lock.RLock()
		t3Timeouts := assoc.stats.getNumT3Timeouts()
		inFastRecovery := assoc.congestionWindow.inFastRecovery()
		partialBytesAcked := assoc.congestionWindow.partialBytesAcked
		cwnd := assoc.CWND()
		mtu := assoc.MTU()
		assoc.lock.RUnlock()

		require.Equal(t, uint64(1), t3Timeouts, "validated T3-rtx expiry should be delivered")
		assert.False(t, inFastRecovery)
		assert.Equal(t, uint32(0), partialBytesAcked, "T3-rtx timeout outside Fast Recovery should reset partial_bytes_acked")
		assert.Equal(t, mtu, cwnd, "T3-rtx timeout should reset cwnd to MTU")
	})
}
