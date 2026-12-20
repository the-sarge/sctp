// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type streamReadResult struct {
	data []byte
	ppi  PayloadProtocolIdentifier
	err  error
}

func tickBridgeUntil(br *test.Bridge, timeout time.Duration, condition func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		br.Tick()
		if condition() {
			return true
		}
		time.Sleep(time.Millisecond)
	}

	return condition()
}

func startSingleRead(stream *Stream) <-chan streamReadResult {
	resCh := make(chan streamReadResult, 1)
	go func() {
		buf := make([]byte, 256)
		n, ppi, err := stream.ReadSCTP(buf)
		resCh <- streamReadResult{data: append([]byte(nil), buf[:n]...), ppi: ppi, err: err}
	}()

	return resCh
}

func waitForSingleRead(br *test.Bridge, resCh <-chan streamReadResult) (streamReadResult, bool) {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		br.Tick()
		select {
		case res := <-resCh:
			return res, true
		default:
			time.Sleep(time.Millisecond)
		}
	}

	return streamReadResult{}, false
}

func detachStreamByPeerReset(t *testing.T, br *test.Bridge, localStream, peerStream *Stream) {
	t.Helper()

	eofCh := startSingleRead(localStream)
	require.NoError(t, peerStream.Close())

	res, ok := waitForSingleRead(br, eofCh)
	require.True(t, ok, "timed out waiting for peer reset to detach stream instance")
	require.ErrorIs(t, res.err, io.EOF, "expected peer reset to close read direction with EOF")
}

func inflightPayloadNSent(assoc *Association, payload []byte) (uint32, bool) {
	for tsn := assoc.outboundTSNLedger.cumulativeTSN() + 1; ; tsn++ {
		chunk, ok := assoc.outboundTSNLedger.retained(tsn)
		if !ok {
			return 0, false
		}
		if bytes.Equal(chunk.userData, payload) {
			return chunk.nSent, true
		}
	}
}

func testDetachedRexmitLimitAbandonsBeforeAndAfter(t *testing.T) {
	t.Helper()

	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	require.NoError(t, err)
	defer closeAssociationPair(t, br, a0, a1)

	s0, s1, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	other0, other1, err := establishSessionPair(br, a0, a1, 2)
	require.NoError(t, err)

	a0.rtoMgr.setRTO(100.0, true)
	s0.SetReliabilityParams(false, ReliabilityTypeRexmit, 1)

	beforePayload := []byte("before-detach-payload")
	afterPayload := []byte("after-detach-payload")
	otherPayload := []byte("other-stream-payload")

	var (
		mu          sync.Mutex
		beforeSends int
		afterSends  int
		forwardTSNs int
	)
	br.Filter(0, func(raw []byte) bool {
		pkt := &packet{}
		if pkt.unmarshal(true, raw) != nil {
			return true
		}

		mu.Lock()
		defer mu.Unlock()

		drop := false
		for _, chunk := range pkt.chunks {
			switch typed := chunk.(type) {
			case *chunkForwardTSN:
				forwardTSNs++
			case *chunkPayloadData:
				switch {
				case bytes.Equal(typed.userData, beforePayload):
					beforeSends++
					drop = true
				case bytes.Equal(typed.userData, afterPayload):
					afterSends++
					drop = true
				}
			}
		}

		return !drop
	})
	counts := func() (int, int, int) {
		mu.Lock()
		defer mu.Unlock()

		return beforeSends, afterSends, forwardTSNs
	}

	_, err = s0.WriteSCTP(beforePayload, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.True(t, tickBridgeUntil(br, 2*time.Second, func() bool {
		beforeCount, _, _ := counts()

		return beforeCount >= 1
	}), "expected initial transmission before detachment")

	detachStreamByPeerReset(t, br, s0, s1)

	beforeCount, _, _ := counts()
	require.Equal(t, 1, beforeCount, "expected peer reset to detach before first retransmission")

	_, err = s0.WriteSCTP(afterPayload, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	drained := tickBridgeUntil(br, 2*time.Second, func() bool {
		_, afterCount, fwdCount := counts()

		return afterCount >= 2 && fwdCount >= 1 && a0.BufferedAmount() == 0
	})
	beforeCount, afterCount, fwdCount := counts()
	require.True(
		t,
		drained,
		"expected both detached messages abandoned and sender drained (beforeSends=%d afterSends=%d forwardTSNs=%d buffered=%d)",
		beforeCount,
		afterCount,
		fwdCount,
		a0.BufferedAmount(),
	)
	assert.Equal(t, 2, beforeCount, "message written before detachment must stop after two transmissions")
	assert.Equal(t, 2, afterCount, "message written after detachment must stop after two transmissions")
	assert.GreaterOrEqual(t, fwdCount, 1, "FORWARD-TSN must follow abandonment of detached instance messages")

	otherCh := startSingleRead(other1)
	_, err = other0.WriteSCTP(otherPayload, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	res, delivered := waitForSingleRead(br, otherCh)
	require.True(t, delivered, "message on another stream identifier must be delivered after FORWARD-TSN")
	require.NoError(t, res.err)
	assert.Equal(t, PayloadTypeWebRTCBinary, res.ppi)
	assert.Equal(t, otherPayload, res.data)

	beforeCount, afterCount, _ = counts()
	assert.Equal(t, 2, beforeCount, "no further retransmissions expected for message written before detachment")
	assert.Equal(t, 2, afterCount, "no further retransmissions expected for message written after detachment")
}

func testReplacementLimitDoesNotAbandonPredecessor(t *testing.T) {
	t.Helper()

	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	require.NoError(t, err)
	defer closeAssociationPair(t, br, a0, a1)

	s0, s1, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	a0.rtoMgr.setRTO(100.0, true)
	s0.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

	reliablePayload := []byte("predecessor-reliable-payload")

	var (
		mu          sync.Mutex
		sends       int
		forwardTSNs int
		dropUntil   int
		hasCutoff   bool
	)
	// Keep dropping copies of reliablePayload until the replacement's limit-0
	// policy is installed and one subsequent retransmission evaluated under
	// that policy has been dropped, so post-placement abandonment under the
	// replacement's policy would prevent delivery on the baseline.
	br.Filter(0, func(raw []byte) bool {
		pkt := &packet{}
		if pkt.unmarshal(true, raw) != nil {
			return true
		}

		mu.Lock()
		defer mu.Unlock()

		drop := false
		for _, chunk := range pkt.chunks {
			switch typed := chunk.(type) {
			case *chunkForwardTSN:
				forwardTSNs++
			case *chunkPayloadData:
				if bytes.Equal(typed.userData, reliablePayload) {
					sends++
					if !hasCutoff || sends <= dropUntil {
						drop = true
					}
				}
			}
		}

		return !drop
	})
	counts := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()

		return sends, forwardTSNs
	}

	_, err = s0.WriteSCTP(reliablePayload, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.True(t, tickBridgeUntil(br, 2*time.Second, func() bool {
		sendCount, _ := counts()

		return sendCount >= 1
	}), "expected initial transmission before detachment")

	detachStreamByPeerReset(t, br, s0, s1)

	replacement, err := a0.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.NotSame(t, s0, replacement, "expected a fresh replacement stream instance")

	a0.lock.Lock()
	replacement.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
	nSent, found := inflightPayloadNSent(a0, reliablePayload)
	cutoff := int(nSent) + 1
	mu.Lock()
	dropUntil = cutoff
	hasCutoff = true
	mu.Unlock()
	a0.lock.Unlock()
	require.True(t, found, "expected predecessor reliable chunk still in flight")

	recvCh := startSingleRead(s1)
	res, delivered := waitForSingleRead(br, recvCh)

	sendCount, fwdCount := counts()
	assert.True(t, delivered, "reliable predecessor message must still be delivered")
	if delivered {
		require.NoError(t, res.err)
		assert.Equal(t, PayloadTypeWebRTCBinary, res.ppi)
		assert.Equal(t, reliablePayload, res.data)
	}
	assert.GreaterOrEqual(t, sendCount, cutoff+1, "expected retransmission past replacement limit 0")
	assert.Zero(t, fwdCount, "reliable predecessor message must not trigger FORWARD-TSN")
}

func testDetachedLimitZeroDCEPStaysReliable(t *testing.T) {
	t.Helper()

	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	require.NoError(t, err)
	defer closeAssociationPair(t, br, a0, a1)

	s0, s1, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	a0.rtoMgr.setRTO(100.0, true)
	s0.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)

	detachStreamByPeerReset(t, br, s0, s1)

	dcepPayload := []byte("dcep-detached-payload")

	var (
		mu          sync.Mutex
		sends       int
		forwardTSNs int
	)
	br.Filter(0, func(raw []byte) bool {
		pkt := &packet{}
		if pkt.unmarshal(true, raw) != nil {
			return true
		}

		mu.Lock()
		defer mu.Unlock()

		drop := false
		for _, chunk := range pkt.chunks {
			switch typed := chunk.(type) {
			case *chunkForwardTSN:
				forwardTSNs++
			case *chunkPayloadData:
				if typed.payloadType == PayloadTypeWebRTCDCEP && bytes.Equal(typed.userData, dcepPayload) {
					sends++
					if sends == 1 {
						drop = true
					}
				}
			}
		}

		return !drop
	})
	counts := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()

		return sends, forwardTSNs
	}

	recvCh := startSingleRead(s1)
	_, err = s0.WriteSCTP(dcepPayload, PayloadTypeWebRTCDCEP)
	require.NoError(t, err)

	res, delivered := waitForSingleRead(br, recvCh)

	sendCount, fwdCount := counts()
	assert.True(t, delivered, "DCEP message on detached limit-0 instance must still be delivered")
	if delivered {
		require.NoError(t, res.err)
		assert.Equal(t, PayloadTypeWebRTCDCEP, res.ppi)
		assert.Equal(t, dcepPayload, res.data)
	}
	assert.GreaterOrEqual(t, sendCount, 2, "expected DCEP message to be retransmitted after first drop")
	assert.Zero(t, fwdCount, "DCEP message must not trigger FORWARD-TSN")
}

func TestAssociationAbandonmentFollowsProducingInstance(t *testing.T) {
	t.Run("detached rexmit-limit instance abandons earlier and later messages", testDetachedRexmitLimitAbandonsBeforeAndAfter)
	t.Run("replacement limit 0 does not abandon predecessor reliable message", testReplacementLimitDoesNotAbandonPredecessor)
	t.Run("dcep on detached limit 0 instance stays reliable", testDetachedLimitZeroDCEPStaysReliable)
}
