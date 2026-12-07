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
	tsn := assoc.myNextTSN
	assoc.pendingQueue.push(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		userData:          []byte("rack-data"),
	})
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
	reorderingSeen := assoc.rackReorderingSeen
	minRTT := assoc.rackMinRTT
	reoWnd := assoc.rackReoWnd
	srttMs := assoc.SRTT()
	assoc.lock.Unlock()

	require.True(t, reorderingSeen, "reordering must be observed")
	require.Equal(t, 100*time.Millisecond, minRTT, "minimum RTT must be 100ms")
	require.GreaterOrEqual(t, srttMs, 50.0, "SRTT must be at least 50ms")
	require.Equal(t, 25*time.Millisecond, reoWnd, "baseline reordering window must be 25ms")

	return secondTSN
}

// enterRACKTestFastRecovery sends four chunks (A, B, C, D) and delivers three
// gap acknowledgements for B, B..C, and B..D so A reaches three miss
// indications and the association enters Fast Recovery with exit point D.
func enterRACKTestFastRecovery(t *testing.T, assoc *Association, cumAck uint32) (uint32, uint32) {
	t.Helper()

	firstTSN := sendRACKTestChunk(t, assoc)
	_ = sendRACKTestChunk(t, assoc)
	_ = sendRACKTestChunk(t, assoc)
	exitTSN := sendRACKTestChunk(t, assoc)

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
	inFR := assoc.inFastRecovery
	exitPoint := assoc.fastRecoverExitPoint
	assoc.lock.Unlock()

	require.True(t, inFR, "association must enter Fast Recovery after 3 miss indications")
	require.Equal(t, exitTSN, exitPoint, "Fast Recovery exit point must match highest sent TSN")

	return firstTSN, exitTSN
}

func rackPersistenceState(assoc *Association) (int, time.Duration, bool) {
	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	return assoc.rackKeepInflatedRecoveries, assoc.rackReoWnd, assoc.inFastRecovery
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

			persist, reoWnd, inFR := rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 16, persist, "qualifying duplicate report must leave persistence at 16")
			assert.Equal(t, 50*time.Millisecond, reoWnd, "qualifying duplicate report must inflate reordering window to 50ms")

			// Seed to a lower reachable persistence, enter Fast Recovery, and complete it
			// with a qualifying duplicate report on the completing SACK: refresh takes precedence.
			assoc.lock.Lock()
			assoc.rackKeepInflatedRecoveries = 3
			assoc.lock.Unlock()

			_, exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)

			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
				duplicateTSN:                   []uint32{exitTSN},
			})
			synctest.Wait()

			persist, reoWnd, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR, "completing SACK must exit Fast Recovery")
			assert.Equal(t, 16, persist, "qualifying duplicate report on completing SACK must refresh persistence to 16")
			assert.Equal(t, 75*time.Millisecond, reoWnd, "qualifying duplicate report must inflate reordering window")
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

			persist, reoWnd, _ := rackPersistenceState(assoc)
			assert.Equal(t, 16, persist, "ordinary SACKs must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reoWnd, "reordering window must stay inflated across ordinary SACKs")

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
			chunkA, ok := assoc.inflightQueue.get(tsnA)
			require.True(t, ok)
			markedByTimer := chunkA.retransmit
			assoc.lock.Unlock()
			require.True(t, markedByTimer, "RACK timer pass must have fired and marked A")

			persist, reoWnd, _ = rackPersistenceState(assoc)
			assert.Equal(t, 16, persist, "RACK timer pass must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reoWnd)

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

			// Partial acknowledgement advancing cumulative TSN ack point to tsn0 (exit point is tsn4).
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn0,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 4}},
			})
			synctest.Wait()

			persist, reoWnd, inFR := rackPersistenceState(assoc)
			assert.True(t, inFR, "partial acknowledgement must keep Fast Recovery active")
			assert.Equal(t, 16, persist, "partial acknowledgement must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reoWnd)

			// Completing SACK reaches exit point tsn4 and consumes one.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn4,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reoWnd, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR, "completing SACK must exit Fast Recovery")
			assert.Equal(t, 15, persist, "completed Fast Recovery must consume one persistence")
			assert.Equal(t, 50*time.Millisecond, reoWnd)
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

			// Send 6 chunks (tsn0..tsn5) and enter Fast Recovery with exit point tsn5.
			tsn0 := sendRACKTestChunk(t, assoc)
			tsn1 := sendRACKTestChunk(t, assoc)
			_ = sendRACKTestChunk(t, assoc) // tsn2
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
			require.True(t, assoc.inFastRecovery)
			require.Equal(t, tsn5, assoc.fastRecoverExitPoint)
			assoc.lock.Unlock()

			// Send tsn6 and tsn7 while in Fast Recovery.
			_ = sendRACKTestChunk(t, assoc) // tsn6 (will be missing)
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

			// This SACK cumulatively acks tsn5 (exiting the first Fast Recovery) and
			// gives tsn6 its third miss indication (immediately re-entering Fast Recovery).
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn5,
				advertisedReceiverWindowCredit: 65536,
				gapAckBlocks:                   []gapAckBlock{{start: 2, end: 2}}, // tsn7
			})
			synctest.Wait()

			assoc.lock.Lock()
			inFR = assoc.inFastRecovery
			exitPoint := assoc.fastRecoverExitPoint
			persist = assoc.rackKeepInflatedRecoveries
			reoWnd := assoc.rackReoWnd
			assoc.lock.Unlock()

			assert.True(t, inFR, "third miss indication for tsn6 must re-enter Fast Recovery")
			assert.Equal(t, tsn7, exitPoint, "re-entered Fast Recovery must track new exit point tsn7")
			assert.Equal(t, 15, persist, "exit followed by re-entry in one SACK must consume one persistence")
			assert.Equal(t, 50*time.Millisecond, reoWnd)

			// Complete the re-entered Fast Recovery and verify it consumes one more.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               tsn7,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reoWnd, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 14, persist, "completing re-entered Fast Recovery must consume one more")
			assert.Equal(t, 50*time.Millisecond, reoWnd)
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
			_, exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)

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

			persist, reoWnd, inFR := rackPersistenceState(assoc)
			assert.False(t, inFR, "T3-rtx expiry must exit Fast Recovery")
			assert.Equal(t, 16, persist, "T3-rtx completion must wait for the next ACK pass to be consumed")
			assert.Equal(t, 50*time.Millisecond, reoWnd)

			// Next ACK pass consumes the completion recorded at T3-rtx expiry.
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()
			cumAck = exitTSN

			persist, reoWnd, _ = rackPersistenceState(assoc)
			assert.Equal(t, 15, persist, "next ACK pass must consume the T3-rtx-ended Fast Recovery")
			assert.Equal(t, 50*time.Millisecond, reoWnd)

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

			persist, reoWnd, _ = rackPersistenceState(assoc)
			assert.Equal(t, 15, persist, "T3-rtx expiry outside Fast Recovery must consume zero persistence")
			assert.Equal(t, 50*time.Millisecond, reoWnd)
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
				_, exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)
				deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
					cumulativeTSNAck:               exitTSN,
					advertisedReceiverWindowCredit: 65536,
				})
				synctest.Wait()
				cumAck = exitTSN

				persist, reoWnd, inFR := rackPersistenceState(assoc)
				assert.False(t, inFR)
				assert.Equal(t, expectedRemaining, persist)
				assert.Equal(t, 50*time.Millisecond, reoWnd, "reordering window must stay inflated while persistence > 0")
			}

			// 16th completed Fast Recovery drops persistence to 0 and resets window to baseline (minRTT/4 = 25ms).
			_, exitTSN := enterRACKTestFastRecovery(t, assoc, cumAck)
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()
			cumAck = exitTSN

			persist, reoWnd, inFR := rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 0, persist, "16th completed recovery must exhaust persistence")
			assert.Equal(t, 25*time.Millisecond, reoWnd, "reordering window must return to baseline (minRTT/4) at zero")

			// Further completed recoveries leave persistence at zero and window at baseline.
			_, exitTSN = enterRACKTestFastRecovery(t, assoc, cumAck)
			deliverRACKTestSACK(t, assoc, &chunkSelectiveAck{
				cumulativeTSNAck:               exitTSN,
				advertisedReceiverWindowCredit: 65536,
			})
			synctest.Wait()

			persist, reoWnd, inFR = rackPersistenceState(assoc)
			assert.False(t, inFR)
			assert.Equal(t, 0, persist, "further completions must leave persistence at zero")
			assert.Equal(t, 25*time.Millisecond, reoWnd, "reordering window must stay at baseline")
		})
	})
}
