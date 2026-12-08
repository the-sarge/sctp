// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

package sctp

import (
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type delayRACKTraceLogger struct {
	logging.LeveledLogger
	delay   time.Duration
	delayed bool
}

func (l *delayRACKTraceLogger) Tracef(format string, args ...any) {
	if !l.delayed && strings.Contains(format, "RACK: mark lost") {
		l.delayed = true
		time.Sleep(l.delay)
	}
	l.LeveledLogger.Tracef(format, args...)
}

func newRACKTimerTestAssociation(t *testing.T, opts ...AssociationOption) *Association {
	t.Helper()

	serverOpts := make([]ServerOption, 0, len(opts)+1)
	serverOpts = append(serverOpts, WithNetConn(struct{ net.Conn }{}))
	for _, opt := range opts {
		serverOpts = append(serverOpts, opt)
	}
	cfg, err := resolveServerSettings(serverOpts...)
	require.NoError(t, err)

	assoc := newAssociationFromSettingsWithTSN(cfg, 100)
	t.Cleanup(func() {
		assoc.closeAllTimers()
		assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
		synctest.Wait()
	})

	assoc.setState(established)
	assoc.inboundTSNLedger.reset(0)
	assoc.setRWND(65536)

	return assoc
}

func TestRACKTimerMarksLossByElapsedTime(t *testing.T) {
	sendChunk := func(t *testing.T, assoc *Association) uint32 {
		t.Helper()

		tsn := assoc.outboundTSNLedger.nextTSN()
		assoc.pendingQueue.push(&chunkPayloadData{
			beginningFragment: true,
			endingFragment:    true,
			userData:          []byte("rack-data"),
		})
		packets, _ := assoc.gatherOutbound()
		require.NotEmpty(t, packets)

		return tsn
	}

	deliverSACK := func(t *testing.T, assoc *Association, sack *chunkSelectiveAck) {
		t.Helper()

		assoc.lock.Lock()
		err := assoc.handleSack(sack)
		assoc.lock.Unlock()
		require.NoError(t, err)
	}

	// Establish a positive reordering window (30ms floor > 100ms/4 minRTT)
	// through real acknowledgements: a gap ACK of W2 records minRTT and SRTT
	// (100ms), then cumulative ACK of W1 records reordering observed.
	establishReorderingWindow := func(t *testing.T, assoc *Association) uint32 {
		t.Helper()

		firstTSN := sendChunk(t, assoc)
		secondTSN := sendChunk(t, assoc)

		time.Sleep(100 * time.Millisecond)
		synctest.Wait()

		deliverSACK(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN - 1,
			advertisedReceiverWindowCredit: 65536,
			gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
		})
		deliverSACK(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck:               secondTSN,
			advertisedReceiverWindowCredit: 65536,
		})
		synctest.Wait()

		return secondTSN
	}

	isMarkedRetransmit := func(t *testing.T, assoc *Association, tsn uint32) bool {
		t.Helper()

		assoc.lock.Lock()
		defer assoc.lock.Unlock()

		chunk, ok := assoc.outboundTSNLedger.retained(tsn)
		require.True(t, ok, "TSN %d should remain in outbound TSN ledger", tsn)
		require.NotNil(t, chunk)

		return chunk.retransmit
	}

	t.Run("marks candidate at elapsed deadline and leaves post-delivered chunk unmarked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const reorderingWindow = 30 * time.Millisecond
			assoc := newRACKTimerTestAssociation(t, WithRACKOptions(WithRackReoWndFloor(reorderingWindow)))

			cumAck := establishReorderingWindow(t, assoc)

			// Send A, then B within the reordering window (10ms later), then C after B (10ms later).
			tsnA := sendChunk(t, assoc)
			time.Sleep(10 * time.Millisecond)
			_ = sendChunk(t, assoc) // B
			time.Sleep(10 * time.Millisecond)
			tsnC := sendChunk(t, assoc)

			// Deliver B 100ms after B's send (newest delivered RTT = 100ms).
			// A's deadline is A.since + 100ms + 30ms = 20ms after this SACK.
			time.Sleep(90 * time.Millisecond)
			synctest.Wait()

			deliverSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			synctest.Wait()

			assert.False(t, isMarkedRetransmit(t, assoc, tsnA), "ACK pass must leave A unmarked within the reordering window")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnC), "chunk C sent after B must stay unmarked")

			// Just before A.since + newest delivered RTT + reordering window (19ms elapsed of 20ms remaining).
			time.Sleep(19 * time.Millisecond)
			synctest.Wait()

			assert.False(t, isMarkedRetransmit(t, assoc, tsnA), "A must stay unmarked just before its elapsed deadline")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnC), "C must stay unmarked before A's deadline")

			// At A.since + newest delivered RTT + reordering window (20ms elapsed).
			time.Sleep(1 * time.Millisecond)
			synctest.Wait()

			assert.True(t, isMarkedRetransmit(t, assoc, tsnA), "RACK timer must mark A at send time + newest delivered RTT + reordering window")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnC), "C sent after newest delivered send time must stay unmarked")

			// Past C.since + newest delivered RTT + reordering window (40ms later, still before PTO at 202ms).
			time.Sleep(40 * time.Millisecond)
			synctest.Wait()

			assert.False(t, isMarkedRetransmit(t, assoc, tsnC), "C must never be marked by RACK even after newest delivered RTT + reordering window")
		})
	})

	t.Run("arms for latest remaining candidate and later ACK marks overdue candidate", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const reorderingWindow = 30 * time.Millisecond
			assoc := newRACKTimerTestAssociation(t, WithRACKOptions(WithRackReoWndFloor(reorderingWindow)))

			cumAck := establishReorderingWindow(t, assoc)

			// Send A1 (t=0), A2 (t=5ms), B (t=15ms).
			tsnA1 := sendChunk(t, assoc)
			time.Sleep(5 * time.Millisecond)
			tsnA2 := sendChunk(t, assoc)
			time.Sleep(10 * time.Millisecond)
			_ = sendChunk(t, assoc) // B

			// Deliver B 100ms after B's send (t=115ms, newest delivered RTT = 100ms).
			// A1 deadline = t+130ms (15ms remaining); A2 deadline = t+135ms (20ms remaining).
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			sack := &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 3, end: 3}},
			}
			deliverSACK(t, assoc, sack)
			synctest.Wait()

			assert.False(t, isMarkedRetransmit(t, assoc, tsnA1), "A1 unmarked on delivering ACK")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnA2), "A2 unmarked on delivering ACK")

			// At A1's deadline (15ms later), timer is armed for A2 (latest candidate, 20ms).
			time.Sleep(15 * time.Millisecond)
			synctest.Wait()

			assert.False(t, isMarkedRetransmit(t, assoc, tsnA1), "timer waits for latest remaining candidate A2")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnA2), "A2 unmarked before its deadline")

			// A later ACK delivering nothing newer marks overdue A1 and keeps A2 armed for 5ms.
			deliverSACK(t, assoc, sack)
			synctest.Wait()

			assert.True(t, isMarkedRetransmit(t, assoc, tsnA1), "later ACK must mark overdue candidate A1")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnA2), "A2 remains unmarked until its own deadline")

			time.Sleep(4 * time.Millisecond)
			synctest.Wait()
			assert.False(t, isMarkedRetransmit(t, assoc, tsnA2), "A2 remains unmarked 1ms before its deadline")

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			assert.True(t, isMarkedRetransmit(t, assoc, tsnA2), "RACK timer must mark A2 at its elapsed deadline")
		})
	})

	t.Run("measures newest delivered RTT at ACK receipt across buffered-amount callback", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			callbackDelay    time.Duration
			markedOnACKPass  bool
			remainingOnTimer time.Duration
		}{
			{
				name:             "callback returns before deadline",
				callbackDelay:    10 * time.Millisecond,
				markedOnACKPass:  false,
				remainingOnTimer: 10 * time.Millisecond,
			},
			{
				name:            "callback crosses deadline",
				callbackDelay:   25 * time.Millisecond,
				markedOnACKPass: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const reorderingWindow = 30 * time.Millisecond
					assoc := newRACKTimerTestAssociation(t, WithRACKOptions(WithRackReoWndFloor(reorderingWindow)))

					cumAck := establishReorderingWindow(t, assoc)

					stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
					require.NoError(t, err)

					payload := []byte("rack-data")
					stream.SetBufferedAmountLowThreshold(uint64(len(payload)))

					sendOnStream := func() uint32 {
						tsn := assoc.outboundTSNLedger.nextTSN()
						_, writeErr := stream.Write(payload)
						require.NoError(t, writeErr)
						packets, _ := assoc.gatherOutbound()
						require.NotEmpty(t, packets)

						return tsn
					}

					// Send A (t=0) and B (t=10ms); bufferedAmount becomes 2*len(payload).
					tsnA := sendOnStream()
					time.Sleep(10 * time.Millisecond)
					_ = sendOnStream() // B

					// Deliver B 100ms after B's send (newest delivered RTT = 100ms).
					// A's deadline is A.since + 100ms + 30ms = 20ms after ACK receipt.
					time.Sleep(100 * time.Millisecond)
					synctest.Wait()

					callbackRan := false
					stream.OnBufferedAmountLow(func() {
						callbackRan = true
						time.Sleep(tc.callbackDelay)
					})

					deliverSACK(t, assoc, &chunkSelectiveAck{
						cumulativeTSNAck:               cumAck,
						advertisedReceiverWindowCredit: 65536,
						gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
					})
					synctest.Wait()

					assert.True(t, callbackRan, "buffered-amount-low callback must run synchronously")

					assoc.lock.Lock()
					gotRTT := assoc.rackDetector.newestRTT()
					assoc.lock.Unlock()
					assert.Equal(t, 100*time.Millisecond, gotRTT, "newest delivered RTT must exclude callback latency")

					if tc.markedOnACKPass {
						assert.True(t, isMarkedRetransmit(t, assoc, tsnA), "ACK pass must mark A when callback crossed its deadline")

						return
					}

					assert.False(t, isMarkedRetransmit(t, assoc, tsnA), "ACK pass must leave A unmarked before its deadline")

					time.Sleep(tc.remainingOnTimer - time.Millisecond)
					synctest.Wait()
					assert.False(t, isMarkedRetransmit(t, assoc, tsnA), "A must stay unmarked 1ms before its unshifted deadline")

					time.Sleep(time.Millisecond)
					synctest.Wait()
					assert.True(t, isMarkedRetransmit(t, assoc, tsnA), "RACK timer must mark A at send time + newest delivered RTT + reordering window")
				})
			})
		}
	})

	t.Run("arms at exact absolute deadline despite in-pass logging delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const reorderingWindow = 30 * time.Millisecond
			assoc := newRACKTimerTestAssociation(t, WithRACKOptions(WithRackReoWndFloor(reorderingWindow)))

			cumAck := establishReorderingWindow(t, assoc)

			// Send A1 (t=0), A2 (t=7ms), B (t=35ms), C (t=40ms).
			tsnA1 := sendChunk(t, assoc)
			time.Sleep(7 * time.Millisecond)
			tsnA2 := sendChunk(t, assoc)
			assoc.lock.Lock()
			chunkA2, ok := assoc.outboundTSNLedger.retained(tsnA2)
			require.True(t, ok)
			sentA2 := chunkA2.since
			assoc.lock.Unlock()
			time.Sleep(28 * time.Millisecond)
			_ = sendChunk(t, assoc) // B
			time.Sleep(5 * time.Millisecond)
			tsnC := sendChunk(t, assoc)

			// Deliver B 100ms after B's send (t=135ms, newest delivered RTT = 100ms).
			// A1 deadline = t+130ms (overdue, triggers RACK trace log);
			// A2 deadline = sentA2 + 100ms + 30ms = t+137ms (2ms remaining at pass start).
			time.Sleep(95 * time.Millisecond)
			synctest.Wait()

			logger := &delayRACKTraceLogger{
				LeveledLogger: assoc.log,
				delay:         3 * time.Millisecond,
			}
			assoc.lock.Lock()
			assoc.log = logger
			err := assoc.handleSack(&chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 3, end: 3}},
			})
			assoc.lock.Unlock()
			require.NoError(t, err)

			assert.True(t, logger.delayed, "RACK mark trace log must inject the in-pass delay")
			assert.True(t, isMarkedRetransmit(t, assoc, tsnA1), "overdue A1 must be marked on ACK pass")

			wantDeadline := sentA2.Add(100*time.Millisecond + reorderingWindow)
			assoc.timerMu.Lock()
			gotDeadline := assoc.rackDeadline
			assoc.timerMu.Unlock()
			assert.True(t, gotDeadline.Equal(wantDeadline), "stored deadline must equal A2's exact absolute deadline (got=%v want=%v)", gotDeadline, wantDeadline)

			// Because the 3ms in-pass delay moved time 1ms past A2's deadline,
			// timerLoop must dispatch promptly rather than waiting another 2ms.
			time.Sleep(time.Nanosecond)
			synctest.Wait()

			assert.True(t, isMarkedRetransmit(t, assoc, tsnA2), "A2 must be marked promptly at next timerLoop dispatch")
			assert.False(t, isMarkedRetransmit(t, assoc, tsnC), "C sent after newest delivered send time must stay unmarked")

			assoc.timerMu.Lock()
			deadlineAfter := assoc.rackDeadline
			assoc.timerMu.Unlock()
			assert.True(t, deadlineAfter.IsZero(), "RACK timer must stop when no eligible candidate remains")
		})
	})
}

func TestRACK_ZeroLimitPartialFragmentTrackedUntilAllInflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		assoc := newRACKTimerTestAssociation(t)
		assoc.useInterleaving = true
		assoc.useIForwardTSN = true
		require.NoError(t, assoc.pendingQueue.setInterleaving(true))
		assoc.maxPayloadSize = 4
		assoc.setRWND(4)

		firstTSN := assoc.outboundTSNLedger.nextTSN()

		zeroLimitStream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		zeroLimitStream.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)

		reliableStream, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		reliableStream.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

		// Queue an 8-byte fragmented I-DATA message on zeroLimitStream (2 x 4-byte fragments)
		// and a 4-byte I-DATA message on reliableStream so round-robin interleaving sends
		// zeroLimitStream fragment 0 first and reliableStream next while fragment 1 stays pending.
		_, err = zeroLimitStream.WriteSCTP([]byte("01234567"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = reliableStream.WriteSCTP([]byte("abcd"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		rawFirst, _ := assoc.gatherOutbound()
		require.NotEmpty(t, rawFirst)

		assoc.lock.RLock()
		frag0, ok := assoc.outboundTSNLedger.retained(firstTSN)
		pendingAfterFirst := assoc.pendingQueue.size()
		assoc.lock.RUnlock()
		require.True(t, ok, "fragment 0 should be retained in outbound TSN ledger")
		require.Equal(t, uint16(1), frag0.streamIdentifier, "first sent chunk should be zeroLimitStream fragment 0")
		require.Equal(t, 2, pendingAfterFirst, "final fragment and reliableStream chunk must stay pending")
		require.False(t, frag0.abandoned(), "fragment 0 must not be effectively abandoned while final fragment is pending")

		// Send the reliableStream chunk 10ms later while fragment 1 of zeroLimitStream stays pending.
		time.Sleep(10 * time.Millisecond)

		assoc.lock.Lock()
		assoc.setRWND(4)
		assoc.lock.Unlock()

		rawSecond, _ := assoc.gatherOutbound()
		require.NotEmpty(t, rawSecond)

		assoc.lock.RLock()
		laterChunk, okSecond := assoc.outboundTSNLedger.retained(firstTSN + 1)
		pendingAfterSecond := assoc.pendingQueue.size()
		assoc.lock.RUnlock()
		require.True(t, okSecond, "later chunk on reliableStream should be assigned firstTSN+1")
		require.Equal(t, uint16(2), laterChunk.streamIdentifier, "second sent chunk should be from reliableStream")
		require.Equal(t, 1, pendingAfterSecond, "final fragment of zeroLimitStream must remain pending")
		require.False(t, frag0.abandoned(), "fragment 0 must remain not abandoned while final fragment is pending")

		// Gap-acknowledge the later chunk after fragment 0's RACK deadline (reordering window is 0).
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()

		assoc.lock.Lock()
		err = assoc.handleSack(&chunkSelectiveAck{
			cumulativeTSNAck:               firstTSN - 1,
			advertisedReceiverWindowCredit: 4,
			gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
		})
		marked := frag0.retransmit
		stillNotAbandoned := !frag0.abandoned()
		assoc.lock.Unlock()

		require.NoError(t, err)
		assert.True(t, stillNotAbandoned, "fragment 0 must still not be effectively abandoned")
		assert.True(t, marked, "RACK ACK pass must mark fragment 0 lost while final fragment stays pending")
	})
}
