// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRACKTestChunk(tsn uint32, since time.Time) *chunkPayloadData {
	return &chunkPayloadData{
		streamIdentifier:     1,
		streamSequenceNumber: 1,
		beginningFragment:    true,
		endingFragment:       true,
		userData:             []byte("x"),
		tsn:                  tsn,
		since:                since,
		nSent:                1,
	}
}

func TestRACKDetector(t *testing.T) {
	baseTime := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)

	t.Run("ACK pass marks overdue original transmission and skips ineligible chunks", func(t *testing.T) {
		detector := newRACKDetector(rackSettings{})
		detector.rttSample(40*time.Millisecond, baseTime)

		olderSend := baseTime.Add(-50 * time.Millisecond)
		retransSend := baseTime.Add(-45 * time.Millisecond)
		alreadyMarkedSend := baseTime.Add(-40 * time.Millisecond)
		abandonedSend := baseTime.Add(-35 * time.Millisecond)
		newerSend := baseTime.Add(-1 * time.Millisecond)
		afterSend := baseTime

		cOld := newRACKTestChunk(100, olderSend)
		cRetrans := newRACKTestChunk(101, retransSend)
		cRetrans.nSent = 2
		cMarked := newRACKTestChunk(102, alreadyMarkedSend)
		cMarked.retransmit = true
		cAbandoned := newRACKTestChunk(103, abandonedSend)
		cAbandoned.setAbandoned(true)
		cAbandoned._allInflight = true
		cDelivered := newRACKTestChunk(104, newerSend)
		cAfter := newRACKTestChunk(105, afterSend)

		for _, chunk := range []*chunkPayloadData{cOld, cRetrans, cMarked, cAbandoned, cDelivered, cAfter} {
			detector.sent(chunk)
		}
		detector.delivered(cDelivered)

		lost, deadline := detector.onAck(
			baseTime,
			rackDeliveredNewest{
				found:          true,
				sendTime:       newerSend,
				origTSN:        104,
				ackReceiptTime: baseTime,
			},
			false,
			rackRecoveryInput{},
			100.0,
		)

		require.Len(t, lost, 1, "only the overdue original transmission before newest delivered send time should be marked")
		assert.Same(t, cOld, lost[0])
		assert.False(t, cOld.retransmit, "detector must not mutate chunk.retransmit; Association owns marking")
		assert.True(t, deadline.IsZero(), "no remaining candidate should leave deadline zero")
		assert.Equal(t, 10*time.Millisecond, detector.reorderingWindow())
		assert.Equal(t, time.Millisecond, detector.newestRTT())

		// Calling onTimer again must not re-report cOld since it was removed from the list.
		lostAgain, deadlineAgain := detector.onTimer(baseTime.Add(time.Second))
		assert.Empty(t, lostAgain)
		assert.True(t, deadlineAgain.IsZero())
	})

	t.Run("timer pass marks candidate at elapsed deadline and arms for latest remaining candidate", func(t *testing.T) {
		detector := newRACKDetector(rackSettings{rackReoWndFloor: 30 * time.Millisecond})

		// Establish 100ms minRTT and reordering observed.
		detector.rttSample(100*time.Millisecond, baseTime)
		_, _ = detector.onAck(
			baseTime,
			rackDeliveredNewest{found: true, sendTime: baseTime.Add(-100 * time.Millisecond), origTSN: 101},
			false,
			rackRecoveryInput{},
			100.0,
		)
		_, _ = detector.onAck(
			baseTime,
			rackDeliveredNewest{found: true, sendTime: baseTime.Add(-100 * time.Millisecond), origTSN: 100},
			false,
			rackRecoveryInput{},
			100.0,
		)
		require.True(t, detector.reorderingObserved())
		require.Equal(t, 30*time.Millisecond, detector.reorderingWindow())

		// Send A1 (t+0), A2 (t+5ms), B (t+15ms), C (t+20ms).
		sendA1 := baseTime.Add(10 * time.Millisecond)
		sendA2 := sendA1.Add(5 * time.Millisecond)
		sendB := sendA1.Add(15 * time.Millisecond)
		sendC := sendA1.Add(20 * time.Millisecond)

		cA1 := newRACKTestChunk(102, sendA1)
		cA2 := newRACKTestChunk(103, sendA2)
		cB := newRACKTestChunk(104, sendB)
		cC := newRACKTestChunk(105, sendC)

		detector.sent(cA1)
		detector.sent(cA2)
		detector.sent(cB)
		detector.sent(cC)
		detector.delivered(cB)

		// Deliver B at sendB + 100ms (receiptTime) with 5ms callback delay before onAck runs (now = receiptTime + 5ms).
		// Newest delivered RTT = 100ms; A1 deadline = sendA1 + 130ms; A2 deadline = sendA2 + 130ms.
		receiptTime := sendB.Add(100 * time.Millisecond)
		now := receiptTime.Add(5 * time.Millisecond)

		lost, deadline := detector.onAck(
			now,
			rackDeliveredNewest{found: true, sendTime: sendB, origTSN: 104, ackReceiptTime: receiptTime},
			false,
			rackRecoveryInput{},
			100.0,
		)

		assert.Empty(t, lost, "neither A1 nor A2 has reached its elapsed deadline yet")
		assert.Equal(t, 100*time.Millisecond, detector.newestRTT(), "newest delivered RTT must be measured against acknowledgement receipt time")
		wantA1Deadline := sendA1.Add(100*time.Millisecond + 30*time.Millisecond)
		wantA2Deadline := sendA2.Add(100*time.Millisecond + 30*time.Millisecond)
		assert.True(t, deadline.Equal(wantA2Deadline), "must arm for latest remaining candidate A2")

		// Just before A1's deadline: nothing lost, deadline stays A2.
		lost, deadline = detector.onTimer(wantA1Deadline.Add(-time.Millisecond))
		assert.Empty(t, lost)
		assert.True(t, deadline.Equal(wantA2Deadline))

		// At A1's deadline: A1 is lost, timer re-arms for A2.
		lost, deadline = detector.onTimer(wantA1Deadline)
		require.Len(t, lost, 1)
		assert.Same(t, cA1, lost[0])
		assert.True(t, deadline.Equal(wantA2Deadline))

		// At A2's deadline: A2 is lost, C (sent after B) stays unmarked, timer stops.
		lost, deadline = detector.onTimer(wantA2Deadline)
		require.Len(t, lost, 1)
		assert.Same(t, cA2, lost[0])
		assert.True(t, deadline.IsZero(), "timer must stop when only post-delivered chunks remain")

		// Well past C's send time + newest delivered RTT + reordering window: C is still never marked.
		lost, deadline = detector.onTimer(sendC.Add(500 * time.Millisecond))
		assert.Empty(t, lost)
		assert.True(t, deadline.IsZero())
	})

	t.Run("reordering window initialization, suppression, and SRTT cap", func(t *testing.T) {
		detector := newRACKDetector(rackSettings{rackReoWndFloor: 15 * time.Millisecond})

		// No RTT samples yet -> reordering window stays 0.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, time.Duration(0), detector.reorderingWindow())

		// Push minRTT = 40ms -> base = max(10ms, 15ms floor) = 15ms.
		detector.rttSample(40*time.Millisecond, baseTime)
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 15*time.Millisecond, detector.reorderingWindow(), "reordering window should initialize to max(minRTT/4, floor)")

		// Without reordering observed, Fast Recovery suppresses reordering window to 0.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{inFastRecovery: true}, 100.0)
		assert.Equal(t, time.Duration(0), detector.reorderingWindow(), "Fast Recovery without reordering must suppress reordering window")

		// Leaving Fast Recovery with T3-rtx still running keeps reordering window suppressed.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{t3Running: true}, 100.0)
		assert.Equal(t, time.Duration(0), detector.reorderingWindow(), "running T3-rtx without reordering must suppress reordering window")

		// Leaving both recovery conditions re-initializes to base (15ms), and a later higher minRTT sample
		// after window expiry updates minRTT.
		later := baseTime.Add(31 * time.Second)
		detector.rttSample(120*time.Millisecond, later)
		_, _ = detector.onAck(later, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 30*time.Millisecond, detector.reorderingWindow(), "reordering window should re-initialize to minRTT/4 after recovery")

		// Reordering window must be bounded by SRTT.
		_, _ = detector.onAck(later, rackDeliveredNewest{}, false, rackRecoveryInput{}, 10.0)
		assert.Equal(t, 10*time.Millisecond, detector.reorderingWindow(), "reordering window must be bounded by SRTT")

		// Once reordering is observed, Fast Recovery and running T3-rtx do NOT suppress reordering window.
		_, _ = detector.onAck(later, rackDeliveredNewest{found: true, sendTime: later, origTSN: 20}, false, rackRecoveryInput{}, 100.0)
		_, _ = detector.onAck(later, rackDeliveredNewest{found: true, sendTime: later, origTSN: 19}, false, rackRecoveryInput{inFastRecovery: true, t3Running: true}, 100.0)
		assert.True(t, detector.reorderingObserved())
		assert.Equal(t, 10*time.Millisecond, detector.reorderingWindow(), "reordering window must not be suppressed once reordering is observed")
	})

	t.Run("DSACK inflation and persistence decay count completed recoveries", func(t *testing.T) {
		detector := newRACKDetector(rackSettings{})
		detector.rttSample(100*time.Millisecond, baseTime)

		// Observe reordering so recovery state does not suppress the window.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{found: true, sendTime: baseTime, origTSN: 10}, false, rackRecoveryInput{}, 100.0)
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{found: true, sendTime: baseTime, origTSN: 9}, false, rackRecoveryInput{}, 100.0)
		require.Equal(t, 25*time.Millisecond, detector.reorderingWindow())

		// Qualifying duplicate report inflates from 25ms to 50ms and sets persistence to 16.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, true, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 50*time.Millisecond, detector.reorderingWindow())
		assert.Equal(t, 16, detector.remainingInflatedRecoveries())

		// Ordinary ACKs and onTimer passes consume zero persistence.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		_, _ = detector.onTimer(baseTime.Add(5 * time.Millisecond))
		assert.Equal(t, 16, detector.remainingInflatedRecoveries())
		assert.Equal(t, 50*time.Millisecond, detector.reorderingWindow())

		// Completed recoveries queued via recordCompletedRecovery decrement persistence on the next ACK pass.
		for range 3 {
			detector.recordCompletedRecovery()
		}
		assert.Equal(t, 3, detector.pendingCompletedRecoveries())
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 0, detector.pendingCompletedRecoveries())
		assert.Equal(t, 13, detector.remainingInflatedRecoveries())
		assert.Equal(t, 50*time.Millisecond, detector.reorderingWindow())

		// DSACK takes precedence over unconsumed completed recoveries and refreshes persistence to 16.
		detector.recordCompletedRecovery()
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, true, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 0, detector.pendingCompletedRecoveries())
		assert.Equal(t, 16, detector.remainingInflatedRecoveries())
		assert.Equal(t, 75*time.Millisecond, detector.reorderingWindow())

		// 15 completed recoveries leave persistence at 1 and window still inflated.
		for range 15 {
			detector.recordCompletedRecovery()
		}
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 1, detector.remainingInflatedRecoveries())
		assert.Equal(t, 75*time.Millisecond, detector.reorderingWindow())

		// 16th completed recovery resets persistence to 0 and returns window to baseline (minRTT/4 = 25ms).
		detector.recordCompletedRecovery()
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 0, detector.remainingInflatedRecoveries())
		assert.Equal(t, 25*time.Millisecond, detector.reorderingWindow())

		// Further completed recoveries stay floored at zero.
		for range 3 {
			detector.recordCompletedRecovery()
		}
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		assert.Equal(t, 0, detector.remainingInflatedRecoveries())
		assert.Equal(t, 25*time.Millisecond, detector.reorderingWindow())
	})

	t.Run("ptoDuration handles zero, one, and multiple outstanding chunks", func(t *testing.T) {
		defaultDetector := newRACKDetector(rackSettings{})
		assert.Equal(t, time.Duration(0), defaultDetector.ptoDuration(50.0, 0))
		assert.Equal(t, time.Second, defaultDetector.ptoDuration(0, 1))
		assert.Equal(t, time.Second, defaultDetector.ptoDuration(0, 3))
		assert.Equal(t, 2*50*time.Millisecond+200*time.Millisecond, defaultDetector.ptoDuration(50.0, 1))
		assert.Equal(t, 2*50*time.Millisecond+2*time.Millisecond, defaultDetector.ptoDuration(50.0, 2))
		assert.Equal(t, 2*50*time.Millisecond+2*time.Millisecond, defaultDetector.ptoDuration(50.0, 5))

		customDetector := newRACKDetector(rackSettings{rackWCDelAck: 75 * time.Millisecond})
		assert.Equal(t, 2*40*time.Millisecond+75*time.Millisecond, customDetector.ptoDuration(40.0, 1))
		assert.Equal(t, 2*40*time.Millisecond+2*time.Millisecond, customDetector.ptoDuration(40.0, 2))
	})

	t.Run("sub-nanosecond positive SRTT preserves reordering-window cap and PTO branches", func(t *testing.T) {
		rtoMgr := newRTOManager(0, 0, 0)
		_ = rtoMgr.setNewRTT(0.000001) // 1 ns in ms
		srttMs := rtoMgr.setNewRTT(0)  // 0.875 ns in ms (> 0, truncates to 0ns)
		require.Greater(t, srttMs, 0.0)
		require.Equal(t, time.Duration(0), time.Duration(srttMs*1e6))

		detector := newRACKDetector(rackSettings{rackWCDelAck: 75 * time.Millisecond})
		detector.rttSample(40*time.Millisecond, baseTime)
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, 100.0)
		require.Equal(t, 10*time.Millisecond, detector.reorderingWindow())

		// Positive sub-nanosecond SRTT caps the reordering window to 0 outside suppression.
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, false, rackRecoveryInput{}, srttMs)
		assert.Equal(t, time.Duration(0), detector.reorderingWindow(), "positive sub-nanosecond SRTT must cap reordering window to 0")

		// Positive sub-nanosecond SRTT uses flight-size-specific PTO delays, while 0 SRTT keeps the 1s fallback.
		assert.Equal(t, 75*time.Millisecond, detector.ptoDuration(srttMs, 1))
		assert.Equal(t, 2*time.Millisecond, detector.ptoDuration(srttMs, 2))
		assert.Equal(t, time.Second, detector.ptoDuration(0, 1))
	})

	t.Run("retransmitted, abandoned, and reset maintain transmission-order list and policy", func(t *testing.T) {
		detector := newRACKDetector(rackSettings{
			rackMinRTTWnd:   newWindowedMin(5 * time.Second),
			rackReoWndFloor: 3 * time.Millisecond,
			rackWCDelAck:    75 * time.Millisecond,
		})

		c1 := newRACKTestChunk(10, baseTime)
		c2 := newRACKTestChunk(11, baseTime.Add(2*time.Millisecond))
		c3 := newRACKTestChunk(12, baseTime.Add(3*time.Millisecond))
		detector.sent(c1)
		detector.sent(c2)
		detector.sent(c3)
		assert.Equal(t, []*chunkPayloadData{c1, c2, c3}, detector.transmissionOrder())

		// Abandon c3 so it is removed from the list immediately.
		detector.abandoned(c3)
		assert.Equal(t, []*chunkPayloadData{c1, c2}, detector.transmissionOrder())

		// Fast-retransmit c1 at a newer send time and move it to the tail.
		c1.nSent = 2
		c1.since = baseTime.Add(4 * time.Millisecond)
		detector.retransmitted(c1)
		assert.Equal(t, []*chunkPayloadData{c2, c1}, detector.transmissionOrder())

		// Deliver retransmitted c1 with zero reordering window: c2 (original send before c1's new send time) is lost.
		detector.delivered(c1)
		lost, deadline := detector.onAck(
			baseTime.Add(5*time.Millisecond),
			rackDeliveredNewest{found: true, sendTime: c1.since, origTSN: c1.tsn},
			false,
			rackRecoveryInput{},
			0,
		)
		require.Len(t, lost, 1)
		assert.Same(t, c2, lost[0])
		assert.True(t, deadline.IsZero())
		assert.Empty(t, detector.transmissionOrder())

		// Seed dynamic state and verify reset clears it while preserving configured policy.
		detector.rttSample(80*time.Millisecond, baseTime)
		detector.recordCompletedRecovery()
		_, _ = detector.onAck(baseTime, rackDeliveredNewest{}, true, rackRecoveryInput{}, 100.0)
		c4 := newRACKTestChunk(13, baseTime.Add(10*time.Millisecond))
		detector.sent(c4)

		detector.reset()
		assert.Empty(t, detector.transmissionOrder())

		assert.Equal(t, 5*time.Second, detector.minRTTWindow())
		assert.Equal(t, 3*time.Millisecond, detector.reorderingWindowFloor())
		assert.Equal(t, 75*time.Millisecond, detector.worstCaseDelAck())
		assert.Equal(t, time.Duration(0), detector.reorderingWindow())
		assert.Equal(t, time.Duration(0), detector.minObservedRTT())
		assert.Equal(t, time.Duration(0), detector.newestRTT())
		assert.True(t, detector.newestDeliveredSendTime().IsZero())
		assert.False(t, detector.reorderingObserved())
		assert.Equal(t, 0, detector.remainingInflatedRecoveries())
		assert.Equal(t, 0, detector.pendingCompletedRecoveries())

		// Re-inserting c4 after reset works cleanly because reset unlinked it.
		detector.sent(c4)
		ordered := detector.transmissionOrder()
		require.Len(t, ordered, 1)
		require.Same(t, c4, ordered[0])

		lost, deadline = detector.onTimer(baseTime.Add(time.Second))
		assert.Empty(t, lost)
		assert.True(t, deadline.IsZero())
	})
}

func TestRACKFirstDelivery(t *testing.T) {
	now := time.Unix(100, 0)
	detector := newRACKDetector(rackSettings{})
	recovery := rackRecoveryInput{inFastRecovery: true}
	ack := func(tsn uint32) {
		detector.onAck(now, rackDeliveredNewest{
			found: true, origTSN: tsn, sendTime: now.Add(-40 * time.Millisecond),
		}, false, recovery, 100)
	}

	for _, first := range []uint32{0, 0x80000000, 0xffffffff} {
		detector.rttSample(40*time.Millisecond, now)
		detector.onAck(now, rackDeliveredNewest{}, false, recovery, 100)
		ack(first)
		require.False(t, detector.reorderingObserved(), "first delivery %#x", first)
		require.Zero(t, detector.reorderingWindow())
		require.Equal(t, first, detector.highestDeliveredTSN)

		ack(first + 1) // Includes advancement across uint32 wrap.
		require.False(t, detector.reorderingObserved())
		require.Equal(t, first+1, detector.highestDeliveredTSN)
		ack(first - 1)
		require.True(t, detector.reorderingObserved())
		require.Equal(t, first+1, detector.highestDeliveredTSN)
		detector.reset()
	}
}
