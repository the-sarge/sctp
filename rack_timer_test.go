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

func newRACKTimerTestAssociation(t *testing.T, opts ...AssociationOption) *Association {
	t.Helper()

	cfg := Config{}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		require.NoError(t, opt.applyServer(&cfg))
	}
	cfg.applyDefaults()

	assoc := createAssociationFromConfigWithTsn(&cfg, 100)
	t.Cleanup(func() {
		assoc.closeAllTimers()
		assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
		synctest.Wait()
	})

	assoc.setState(established)
	assoc.payloadQueue.init(0)
	assoc.setRWND(65536)

	return assoc
}

func TestRACKTimerMarksLossByElapsedTime(t *testing.T) {
	sendChunk := func(t *testing.T, assoc *Association) uint32 {
		t.Helper()

		tsn := assoc.myNextTSN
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

		chunk, ok := assoc.inflightQueue.get(tsn)
		require.True(t, ok, "TSN %d should remain in inflightQueue", tsn)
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
}
