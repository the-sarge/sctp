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

func sendRACKTestChunk(t *testing.T, assoc *Association) uint32 {
	t.Helper()

	assoc.lock.Lock()
	tsn := assoc.outboundTSNLedger.nextTSN()
	assoc.pendingQueue.pushMessage([]*chunkPayloadData{{
		beginningFragment: true,
		endingFragment:    true,
		userData:          []byte("rack-data"),
	}})
	assoc.lock.Unlock()

	packets, _ := assoc.gatherOutbound()
	require.NotEmpty(t, packets)

	return tsn
}

func deliverRACKTestSACK(t *testing.T, assoc *Association, sack *chunkSelectiveAck) {
	t.Helper()

	assoc.lock.Lock()
	err := assoc.handleSack(sack)
	assoc.lock.Unlock()
	require.NoError(t, err)
}

// establishRACKReorderingWithMinRTT establishes reordering observed, a 100ms
// minimum RTT, and SRTT >= 50ms (100ms) through real acknowledgements so the
// baseline reordering window is 25ms and a qualifying duplicate-TSN report
// inflates it to 50ms.
func establishRACKReorderingWithMinRTT(t *testing.T, assoc *Association) uint32 {
	t.Helper()

	firstTSN := sendRACKTestChunk(t, assoc)
	secondTSN := sendRACKTestChunk(t, assoc)

	time.Sleep(100 * time.Millisecond)
	synctest.Wait()

	deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
		cumulativeTSNAck:               firstTSN - 1,
		advertisedReceiverWindowCredit: 65536,
		gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
	})
	deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
		cumulativeTSNAck:               secondTSN,
		advertisedReceiverWindowCredit: 65536,
	})
	synctest.Wait()

	assoc.lock.Lock()
	reorderingSeen := assoc.rackDetector.reorderingObserved()
	minRTT := assoc.rackDetector.minObservedRTT()
	reorderingWindow := assoc.rackDetector.reorderingWindow()
	srttMs := assoc.SRTT()
	assoc.lock.Unlock()

	require.True(t, reorderingSeen, "reordering must be observed")
	require.Equal(t, 100*time.Millisecond, minRTT, "minimum RTT must be 100ms")
	require.GreaterOrEqual(t, srttMs, 50.0, "SRTT must be at least 50ms")
	require.Equal(t, 25*time.Millisecond, reorderingWindow, "baseline reordering window must be 25ms")

	return secondTSN
}

// enterRACKTestFastRecovery sends four chunks (A, B, C, D) and delivers three
// gap acknowledgements for B, B..C, and B..D so A reaches three miss
// indications and the association enters Fast Recovery with exit point A (the
// highest outstanding TSN). It returns D as the draining cumulative TSN ack.
func enterRACKTestFastRecovery(t *testing.T, assoc *Association, cumAck uint32) uint32 {
	t.Helper()

	firstTSN := sendRACKTestChunk(t, assoc)
	_ = sendRACKTestChunk(t, assoc)
	_ = sendRACKTestChunk(t, assoc)
	drainTSN := sendRACKTestChunk(t, assoc)

	time.Sleep(100 * time.Millisecond)
	synctest.Wait()

	for gapEnd := uint16(2); gapEnd <= 4; gapEnd++ {
		deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck:               cumAck,
			advertisedReceiverWindowCredit: 65536,
			gapAckBlocks:                   []gapAckBlock{{start: 2, end: gapEnd}},
		})
	}
	synctest.Wait()

	assoc.lock.Lock()
	inFR := assoc.congestionWindow.inFastRecovery()
	exitPoint := assoc.congestionWindow.exitPoint()
	assoc.lock.Unlock()

	require.True(t, inFR, "association must enter Fast Recovery after 3 miss indications")
	require.Equal(t, firstTSN, exitPoint, "Fast Recovery exit point must match highest outstanding TSN")

	return drainTSN
}

func rackPersistenceState(assoc *Association) (int, time.Duration, bool) {
	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	return assoc.rackDetector.remainingInflatedRecoveries(), assoc.rackDetector.reorderingWindow(), assoc.congestionWindow.inFastRecovery()
}

func TestRACKReorderingPersistenceCountsCompletedRecoveries(t *testing.T) {
	t.Run("qualifying duplicate report sets persistence to 16 and refreshes on recovery completion", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)

			// Qualifying duplicate report inflates reordering window from 25ms to 50ms
			// and leaves persistence at 16 (no decrement on the inflating SACK).
			tsn := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{cumAck},
			})
			synctest.Wait()
			cumAck = tsn

			persist, reorderingWindow, inFR := rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 16, persist, "qualifying duplicate report must leave persistence at 16")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow, "qualifying duplicate report must inflate reordering window to 50ms")

			// Complete two Fast Recovery periods so persistence drops from 16 to 14,
			// then enter Fast Recovery and complete it with a qualifying duplicate
			// report on the completing SACK: refresh takes precedence.
			cumAck = decayRACKPersistenceThroughRecoveries(t, assoc, cumAck, 2)
			persist, _, _ = rackPersistenceState(assoc)
			require.Equal(t, 14, persist)

			exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{exitTSN},
			})
			synctest.Wait()

			persist, reorderingWindow, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR, "completing SACK must exit Fast Recovery")
			assert.Equal(t, 16, persist, "qualifying duplicate report on completing SACK must refresh persistence to 16")
			assert.Equal(t, 75*time.Millisecond, reorderingWindow, "qualifying duplicate report must inflate reordering window")

			// A follow-up ordinary SACK confirms the duplicate report discarded the unconsumed completion.
			followUpTSN := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               followUpTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, _ = rackPersistenceState(assoc)
			assert.Equal(t, 16, persist, "follow-up ordinary SACK must observe persistence 16 because duplicate report discarded the completion")
			assert.Equal(t, 75*time.Millisecond, reorderingWindow)
		})
	})

	t.Run("ordinary SACKs, partial acknowledgements, and RACK timer passes consume zero", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)

			// Inflate reordering window to 50ms with persistence 16.
			tsn := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{cumAck},
			})
			synctest.Wait()
			cumAck = tsn

			// Ordinary SACKs outside Fast Recovery consume zero.
			for range 3 {
				nextTSN := sendRACKTestChunk(t, assoc)
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
					cumulativeTSNAck:               nextTSN,
					advertisedReceiverWindowCredit: 65536,
				})
				synctest.Wait()
				cumAck = nextTSN
			}

			persist, reorderingWindow, _ := rackPersistenceState(assoc)
			assert.Equal(t, 16, persist, "ordinary SACKs must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow, "reordering window must stay inflated across ordinary SACKs")

			// Real RACK timer pass consumes zero.
			tsnA := sendRACKTestChunk(t, assoc)
			time.Sleep(10 * time.Millisecond)
			tsnB := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			synctest.Wait()

			// A's deadline is A.since + 100ms + 50ms = 40ms after this SACK.
			time.Sleep(40 * time.Millisecond)
			synctest.Wait()

			assoc.lock.Lock()
			chunkA, ok := assoc.outboundTSNLedger.retained(tsnA)
			require.True(t, ok)
			markedByTimer := chunkA.retransmit
			assoc.lock.Unlock()
			require.True(t, markedByTimer, "RACK timer pass must have fired and marked A")

			persist, reorderingWindow, _ = rackPersistenceState(assoc)
			assert.Equal(t, 16, persist, "RACK timer pass must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)

			// Acknowledge A and B cleanly.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsnB,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()
			cumAck = tsnB

			// Partial acknowledgements during Fast Recovery consume zero; completing consumes one.
			tsn0 := sendRACKTestChunk(t, assoc)
			_ = sendRACKTestChunk(t, assoc) // tsn1
			_ = sendRACKTestChunk(t, assoc) // tsn2
			_ = sendRACKTestChunk(t, assoc) // tsn3
			tsn4 := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			for gapEnd := uint16(3); gapEnd <= 5; gapEnd++ {
				deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
					cumulativeTSNAck:               cumAck,
					advertisedReceiverWindowCredit: 65536,
					gapAckBlocks:                   []gapAckBlock{{start: 3, end: gapEnd}},
				})
			}
			synctest.Wait()

			// Partial acknowledgement advancing cumulative TSN ack point to tsn0 (exit point is tsn1).
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn0,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 4}},
			})
			synctest.Wait()

			persist, reorderingWindow, inFR := rackPersistenceState(assoc)
			assert.True(t, inFR, "partial acknowledgement must keep Fast Recovery active")
			assert.Equal(t, 16, persist, "partial acknowledgement must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)

			// Completing SACK crosses exit point tsn1, drains through tsn4, and consumes one.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn4,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR, "completing SACK must exit Fast Recovery")
			assert.Equal(t, 15, persist, "completed Fast Recovery must consume one persistence")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)
		})
	})

	t.Run("exit followed by re-entry in one SACK consumes one", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)

			// Inflate reordering window to 50ms with persistence 16.
			tsn := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{cumAck},
			})
			synctest.Wait()
			cumAck = tsn

			// Send 6 chunks (tsn0..tsn5) and enter Fast Recovery with exit point tsn2
			// (the highest outstanding TSN once tsn3..tsn5 are gap-acknowledged).
			tsn0 := sendRACKTestChunk(t, assoc)
			tsn1 := sendRACKTestChunk(t, assoc)
			tsn2 := sendRACKTestChunk(t, assoc)
			_ = sendRACKTestChunk(t, assoc) // tsn3
			_ = sendRACKTestChunk(t, assoc) // tsn4
			tsn5 := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			for gapEnd := uint16(4); gapEnd <= 6; gapEnd++ {
				deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
					cumulativeTSNAck:               cumAck,
					advertisedReceiverWindowCredit: 65536,
					gapAckBlocks:                   []gapAckBlock{{start: 4, end: gapEnd}},
				})
			}
			synctest.Wait()

			assoc.lock.Lock()
			require.True(t, assoc.congestionWindow.inFastRecovery())
			require.Equal(t, tsn2, assoc.congestionWindow.exitPoint())
			assoc.lock.Unlock()

			// Send tsn6 and tsn7 while in Fast Recovery.
			tsn6 := sendRACKTestChunk(t, assoc)
			tsn7 := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			// Two partial acknowledgements give tsn6 two miss indications while Fast Recovery stays active.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn0,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks: []gapAckBlock{
					{start: 3, end: 5}, // tsn3..tsn5
					{start: 7, end: 7}, // tsn7
				},
			})
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn1,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks: []gapAckBlock{
					{start: 2, end: 4}, // tsn3..tsn5
					{start: 6, end: 6}, // tsn7
				},
			})
			synctest.Wait()

			persist, _, inFR := rackPersistenceState(assoc)
			assert.True(t, inFR)
			assert.Equal(t, 16, persist, "partial acknowledgements must consume zero")

			// This SACK cumulatively acks through tsn5 (crossing exit point tsn2 to exit
			// the first Fast Recovery) and gives tsn6 its third miss indication (immediately
			// re-entering Fast Recovery with exit point tsn6, the highest outstanding TSN).
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn5,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}}, // tsn7
			})
			synctest.Wait()

			assoc.lock.Lock()
			inFR = assoc.congestionWindow.inFastRecovery()
			exitPoint := assoc.congestionWindow.exitPoint()
			persist = assoc.rackDetector.remainingInflatedRecoveries()
			reorderingWindow := assoc.rackDetector.reorderingWindow()
			assoc.lock.Unlock()

			assert.True(t, inFR, "third miss indication for tsn6 must re-enter Fast Recovery")
			assert.Equal(t, tsn6, exitPoint, "re-entered Fast Recovery must track new exit point tsn6")
			assert.Equal(t, 15, persist, "exit followed by re-entry in one SACK must consume one persistence")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)

			// Complete the re-entered Fast Recovery and verify it consumes one more.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn7,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 14, persist, "completing re-entered Fast Recovery must consume one more")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)
		})
	})

	t.Run("T3-rtx expiry ending Fast Recovery consumes one at the next ACK pass", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)

			// Inflate reordering window to 50ms with persistence 16.
			tsn := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{cumAck},
			})
			synctest.Wait()
			cumAck = tsn

			// Enter Fast Recovery and let the real T3-rtx timer expire.
			exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)

			assoc.lock.Lock()
			rtoMs := assoc.rtoMgr.getRTO()
			timeoutsBefore := assoc.stats.getNumT3Timeouts()
			assoc.lock.Unlock()

			time.Sleep(time.Duration(rtoMs)*time.Millisecond + 10*time.Millisecond)
			synctest.Wait()

			assoc.lock.Lock()
			timeoutsAfter := assoc.stats.getNumT3Timeouts()
			assoc.lock.Unlock()
			require.Greater(t, timeoutsAfter, timeoutsBefore, "real T3-rtx timer must expire")

			persist, reorderingWindow, inFR := rackPersistenceState(assoc)
			assert.False(t, inFR, "T3-rtx expiry must exit Fast Recovery")
			assert.Equal(t, 16, persist, "T3-rtx completion must wait for the next ACK pass to be consumed")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)

			// Next ACK pass consumes the completion recorded at T3-rtx expiry.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, _ = rackPersistenceState(assoc)
			assert.Equal(t, 15, persist, "next ACK pass must consume the T3-rtx-ended Fast Recovery")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)

			// A T3-rtx expiry outside Fast Recovery must not consume persistence.
			nonFRTSN := sendRACKTestChunk(t, assoc)
			assoc.lock.Lock()
			rtoMs = assoc.rtoMgr.getRTO()
			timeoutsBefore = assoc.stats.getNumT3Timeouts()
			assoc.lock.Unlock()

			time.Sleep(time.Duration(rtoMs)*time.Millisecond + 10*time.Millisecond)
			synctest.Wait()

			assoc.lock.Lock()
			timeoutsAfter = assoc.stats.getNumT3Timeouts()
			assoc.lock.Unlock()
			require.Greater(t, timeoutsAfter, timeoutsBefore, "T3-rtx outside Fast Recovery must expire")

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               nonFRTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, _ = rackPersistenceState(assoc)
			assert.Equal(t, 15, persist, "T3-rtx expiry outside Fast Recovery must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reorderingWindow)

			// A T3-rtx expiry ending Fast Recovery followed by a qualifying duplicate report
			// refreshes persistence to 16 and discards the unconsumed completion.
			assoc.lock.Lock()
			armedRTOMs := assoc.rtoMgr.getRTO()
			timeoutsBefore = assoc.stats.getNumT3Timeouts()
			assoc.lock.Unlock()

			exitTSN = enterRACKTestFastRecovery(t, assoc, nonFRTSN)

			time.Sleep(time.Duration(armedRTOMs)*time.Millisecond + 10*time.Millisecond)
			synctest.Wait()

			assoc.lock.Lock()
			timeoutsAfter = assoc.stats.getNumT3Timeouts()
			assoc.lock.Unlock()
			require.Greater(t, timeoutsAfter, timeoutsBefore, "second T3-rtx must expire")

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{exitTSN},
			})
			synctest.Wait()

			persist, reorderingWindow, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 16, persist, "qualifying duplicate report must refresh persistence to 16 and discard T3-rtx completion")
			assert.Equal(t, 75*time.Millisecond, reorderingWindow)

			// A follow-up ordinary SACK confirms the duplicate report discarded the T3-rtx completion.
			followUpTSN := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               followUpTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, _ = rackPersistenceState(assoc)
			assert.Equal(t, 16, persist, "follow-up ordinary SACK must observe persistence 16 after T3-rtx completion was discarded")
			assert.Equal(t, 75*time.Millisecond, reorderingWindow)
		})
	})

	t.Run("window stays inflated until persistence reaches zero, resets to baseline, and further completions leave zero", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)

			// Inflate reordering window to 50ms with persistence 16.
			tsn := sendRACKTestChunk(t, assoc)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{cumAck},
			})
			synctest.Wait()
			cumAck = tsn

			// Complete 15 Fast Recovery periods: persistence drops to 1 and window stays inflated at 50ms.
			for expectedRemaining := 15; expectedRemaining >= 1; expectedRemaining-- {
				exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)
				deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
					cumulativeTSNAck:               exitTSN,
					advertisedReceiverWindowCredit: 65536,
				})
				synctest.Wait()
				cumAck = exitTSN

				persist, reorderingWindow, inFR := rackPersistenceState(assoc)
				assert.False(t, inFR)
				assert.Equal(t, expectedRemaining, persist)
				assert.Equal(t, 50*time.Millisecond, reorderingWindow, "reordering window must stay inflated while persistence > 0")
			}

			// 16th completed Fast Recovery drops persistence to 0 and resets window to baseline (minRTT/4 = 25ms).
			exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()
			cumAck = exitTSN

			persist, reorderingWindow, inFR := rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 0, persist, "16th completed recovery must exhaust persistence")
			assert.Equal(t, 25*time.Millisecond, reorderingWindow, "reordering window must return to baseline (minRTT/4) at zero")

			// Further completed recoveries leave persistence at zero and window at baseline.
			exitTSN = enterRACKTestFastRecovery(t, assoc, cumAck)
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reorderingWindow, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 0, persist, "further completions must leave persistence at zero")
			assert.Equal(t, 25*time.Millisecond, reorderingWindow, "reordering window must stay at baseline")
		})
	})
}

func isChunkMarkedRetransmit(t *testing.T, assoc *Association, tsn uint32) bool {
	t.Helper()

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	chunk, ok := assoc.outboundTSNLedger.retained(tsn)
	require.True(t, ok, "TSN %d should remain in outbound TSN ledger", tsn)
	require.NotNil(t, chunk)

	return chunk.retransmit
}

func decayRACKPersistenceThroughRecoveries(t *testing.T, assoc *Association, cumAck uint32, count int) uint32 {
	t.Helper()

	for range count {
		exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)
		deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck:               exitTSN,
			advertisedReceiverWindowCredit: 65536,
		})
		synctest.Wait()
		cumAck = exitTSN
	}

	return cumAck
}

func TestRACKDecayedReorderingWindowInBothPaths(t *testing.T) {
	inflateWindow := func(t *testing.T, assoc *Association, cumAck uint32) uint32 {
		t.Helper()

		tsn := sendRACKTestChunk(t, assoc)
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()

		deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck:               tsn,
			advertisedReceiverWindowCredit: 65536,
			duplicateTSN:                   []uint32{cumAck},
		})
		synctest.Wait()

		persist, reorderingWindow, _ := rackPersistenceState(assoc)
		require.Equal(t, 16, persist)
		require.Equal(t, 50*time.Millisecond, reorderingWindow)

		return tsn
	}

	t.Run("ACK path leaves hole outstanding while inflated and marks it once decayed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)
			cumAck = inflateWindow(t, assoc, cumAck)

			// While inflated to 50ms: 35ms between hole and successor leaves hole outstanding on ACK pass.
			holeTSN := sendRACKTestChunk(t, assoc)
			time.Sleep(35 * time.Millisecond)
			successorTSN := sendRACKTestChunk(t, assoc)

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			synctest.Wait()

			assert.False(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "ACK path must leave hole outstanding with inflated 50ms reordering window")

			// Acknowledge both chunks before decaying persistence.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               successorTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()
			cumAck = successorTSN

			// Decay through 16 completed Fast Recovery periods back to 25ms baseline.
			cumAck = decayRACKPersistenceThroughRecoveries(t, assoc, cumAck, 16)
			persist, reorderingWindow, _ := rackPersistenceState(assoc)
			require.Equal(t, 0, persist)
			require.Equal(t, 25*time.Millisecond, reorderingWindow)

			// Once decayed to 25ms: the same 35ms gap marks the hole on the ACK pass.
			holeTSN = sendRACKTestChunk(t, assoc)
			time.Sleep(35 * time.Millisecond)
			_ = sendRACKTestChunk(t, assoc) // successor

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			synctest.Wait()

			assert.True(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "ACK path must mark hole once reordering window decays to 25ms")
		})
	})

	t.Run("timer path leaves hole outstanding at newest delivered RTT plus 25ms while inflated and marks it there once decayed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRACKTimerTestAssociation(t)
			cumAck := establishRACKReorderingWithMinRTT(t, assoc)
			cumAck = inflateWindow(t, assoc, cumAck)

			// Send hole (t=0) and successor (t=10ms), then deliver successor at t=110ms (newest delivered RTT = 100ms).
			// While inflated to 50ms: ACK pass leaves hole unmarked and arms timer for t=150ms (40ms remaining).
			holeTSN := sendRACKTestChunk(t, assoc)
			time.Sleep(10 * time.Millisecond)
			successorTSN := sendRACKTestChunk(t, assoc)

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			synctest.Wait()

			assert.False(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "ACK pass must leave hole unmarked")

			// At hole.since + newest delivered RTT + 25ms (15ms after SACK), hole stays outstanding while inflated.
			time.Sleep(15 * time.Millisecond)
			synctest.Wait()
			assert.False(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "timer path must leave hole outstanding at newest delivered RTT plus 25ms while inflated")

			// At hole.since + newest delivered RTT + 50ms (25ms later), real RACK timer marks hole.
			time.Sleep(25 * time.Millisecond)
			synctest.Wait()
			assert.True(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "timer path must mark hole at inflated newest delivered RTT plus 50ms deadline")

			// Acknowledge both chunks before decaying persistence.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               successorTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()
			cumAck = successorTSN

			// Decay through 16 completed Fast Recovery periods back to 25ms baseline.
			cumAck = decayRACKPersistenceThroughRecoveries(t, assoc, cumAck, 16)
			persist, reorderingWindow, _ := rackPersistenceState(assoc)
			require.Equal(t, 0, persist)
			require.Equal(t, 25*time.Millisecond, reorderingWindow)

			// Once decayed to 25ms: same 10ms gap arms RACK timer for hole.since + 100ms + 25ms (15ms after SACK).
			holeTSN = sendRACKTestChunk(t, assoc)
			time.Sleep(10 * time.Millisecond)
			_ = sendRACKTestChunk(t, assoc) // successor

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               cumAck,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}},
			})
			synctest.Wait()

			assert.False(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "ACK pass must leave hole unmarked before decayed deadline")

			time.Sleep(14 * time.Millisecond)
			synctest.Wait()
			assert.False(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "hole must stay unmarked 1ms before decayed newest delivered RTT plus 25ms deadline")

			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			assert.True(t, isChunkMarkedRetransmit(t, assoc, holeTSN), "timer path must mark hole at decayed newest delivered RTT plus 25ms deadline")
		})
	})
}
