// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	noFragment = iota
	fragBegin
	fragMiddle
	fragEnd
)

func makeDataChunk(tsn uint32, unordered bool, frag int) *chunkPayloadData {
	var begin, end bool
	switch frag {
	case noFragment:
		begin = true
		end = true
	case fragBegin:
		begin = true
	case fragEnd:
		end = true
	}

	return &chunkPayloadData{
		tsn:               tsn,
		unordered:         unordered,
		beginningFragment: begin,
		endingFragment:    end,
		userData:          make([]byte, 10), // always 10 bytes
	}
}

func makeStreamDataChunk(tsn uint32, streamID uint16) *chunkPayloadData {
	chunk := makeDataChunk(tsn, false, 0)
	chunk.streamIdentifier = streamID

	return chunk
}

type lifoStreamScheduler struct {
	chunks     []StreamSchedulerChunk
	resetCount int
}

func (s *lifoStreamScheduler) Reset() {
	s.chunks = nil
	s.resetCount++
}

func (s *lifoStreamScheduler) Push(chunk StreamSchedulerChunk) {
	s.chunks = append(s.chunks, chunk)
}

func (s *lifoStreamScheduler) Peek() StreamSchedulerChunk {
	if len(s.chunks) == 0 {
		return nil
	}

	return s.chunks[len(s.chunks)-1]
}

func (s *lifoStreamScheduler) Pop(chunk StreamSchedulerChunk) error {
	if len(s.chunks) == 0 {
		return ErrUnexpectedQState
	}
	last := len(s.chunks) - 1
	if s.chunks[last] != chunk {
		return ErrUnexpectedChunkPoppedStream
	}
	s.chunks[last] = nil
	s.chunks = s.chunks[:last]

	return nil
}

func TestPendingBaseQueue(t *testing.T) {
	t.Run("push and pop", func(t *testing.T) {
		pq := newPendingBaseQueue()
		pq.push(makeDataChunk(0, false, noFragment))
		pq.push(makeDataChunk(1, false, noFragment))
		pq.push(makeDataChunk(2, false, noFragment))

		for i := range uint32(3) {
			c := pq.get(int(i))
			assert.NotNil(t, c, "should not be nil")
			assert.Equal(t, i, c.tsn, "TSN should match")
		}

		for i := range uint32(3) {
			c := pq.pop()
			assert.NotNil(t, c, "should not be nil")
			assert.Equal(t, i, c.tsn, "TSN should match")
		}

		pq.push(makeDataChunk(3, false, noFragment))
		pq.push(makeDataChunk(4, false, noFragment))

		for i := uint32(3); i < 5; i++ {
			c := pq.pop()
			assert.NotNil(t, c, "should not be nil")
			assert.Equal(t, i, c.tsn, "TSN should match")
		}
	})

	t.Run("out of bounds", func(t *testing.T) {
		pq := newPendingBaseQueue()
		assert.Nil(t, pq.pop(), "should be nil")
		assert.Nil(t, pq.get(0), "should be nil")

		pq.push(makeDataChunk(0, false, noFragment))
		assert.Nil(t, pq.get(-1), "should be nil")
		assert.Nil(t, pq.get(1), "should be nil")
	})
}

func TestPendingQueue(t *testing.T) {
	// NOTE: TSN is not used in pendingQueue in the actual usage.
	//       Following tests use TSN field as a chunk ID.

	t.Run("push and pop", func(t *testing.T) {
		pq := newPendingQueue(nil)
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(0, false, noFragment)})
		assert.Equal(t, 10, pq.getNumBytes(), "total bytes mismatch")
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(1, false, noFragment)})
		assert.Equal(t, 20, pq.getNumBytes(), "total bytes mismatch")
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(2, false, noFragment)})
		assert.Equal(t, 30, pq.getNumBytes(), "total bytes mismatch")

		for i := range uint32(3) {
			c := pq.peek()
			err := pq.pop(c)
			require.NoError(t, err, "should not error")
			assert.Equal(t, i, c.tsn, "TSN should match")
		}

		assert.Equal(t, 0, pq.getNumBytes(), "total bytes mismatch")

		pq.pushMessage([]*chunkPayloadData{makeDataChunk(3, false, noFragment)})
		assert.Equal(t, 10, pq.getNumBytes(), "total bytes mismatch")
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(4, false, noFragment)})
		assert.Equal(t, 20, pq.getNumBytes(), "total bytes mismatch")

		for i := uint32(3); i < 5; i++ {
			c := pq.peek()
			err := pq.pop(c)
			require.NoError(t, err, "should not error")
			assert.Equal(t, i, c.tsn, "TSN should match")
		}

		assert.Equal(t, 0, pq.getNumBytes(), "total bytes mismatch")
	})

	t.Run("unordered wins", func(t *testing.T) {
		pq := newPendingQueue(nil)
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(0, false, noFragment)})
		assert.Equal(t, 10, pq.getNumBytes(), "total bytes mismatch")
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(1, true, noFragment)})
		assert.Equal(t, 20, pq.getNumBytes(), "total bytes mismatch")
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(2, false, noFragment)})
		assert.Equal(t, 30, pq.getNumBytes(), "total bytes mismatch")
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(3, true, noFragment)})
		assert.Equal(t, 40, pq.getNumBytes(), "total bytes mismatch")

		chunkPayload := pq.peek()
		err := pq.pop(chunkPayload)
		require.NoError(t, err, "should not error")
		assert.Equal(t, uint32(1), chunkPayload.tsn, "TSN should match")

		chunkPayload = pq.peek()
		err = pq.pop(chunkPayload)
		require.NoError(t, err, "should not error")
		assert.Equal(t, uint32(3), chunkPayload.tsn, "TSN should match")

		chunkPayload = pq.peek()
		err = pq.pop(chunkPayload)
		require.NoError(t, err, "should not error")
		assert.Equal(t, uint32(0), chunkPayload.tsn, "TSN should match")

		chunkPayload = pq.peek()
		err = pq.pop(chunkPayload)
		require.NoError(t, err, "should not error")
		assert.Equal(t, uint32(2), chunkPayload.tsn, "TSN should match")

		assert.Equal(t, 0, pq.getNumBytes(), "total bytes mismatch")
	})

	t.Run("fragments", func(t *testing.T) {
		pq := newPendingQueue(nil)
		pq.pushMessage([]*chunkPayloadData{
			makeDataChunk(0, false, fragBegin),
			makeDataChunk(1, false, fragMiddle),
			makeDataChunk(2, false, fragEnd),
		})
		pq.pushMessage([]*chunkPayloadData{
			makeDataChunk(3, true, fragBegin),
			makeDataChunk(4, true, fragMiddle),
			makeDataChunk(5, true, fragEnd),
		})

		expects := []uint32{3, 4, 5, 0, 1, 2}

		for _, exp := range expects {
			c := pq.peek()
			err := pq.pop(c)
			require.NoError(t, err, "should not error")
			assert.Equal(t, exp, c.tsn, "TSN should match")
		}
	})

	// Once decided ordered or unordered, the decision should persist until
	// it pops a chunk with endingFragment flags set to true.
	t.Run("selection persistence", func(t *testing.T) {
		pq := newPendingQueue(nil)
		pq.pushMessage([]*chunkPayloadData{
			makeDataChunk(0, false, fragBegin),
			makeDataChunk(2, false, fragMiddle),
			makeDataChunk(3, false, fragEnd),
		})

		chunkPayload := pq.peek()
		err := pq.pop(chunkPayload)
		require.NoError(t, err, "should not error")
		assert.Equal(t, uint32(0), chunkPayload.tsn, "TSN should match")

		pq.pushMessage([]*chunkPayloadData{makeDataChunk(1, true, noFragment)})

		expects := []uint32{2, 3, 1}

		for _, exp := range expects {
			chunkPayload = pq.peek()
			err = pq.pop(chunkPayload)
			require.NoError(t, err, "should not error")
			assert.Equal(t, exp, chunkPayload.tsn, "TSN should match")
		}
	})

	t.Run("set interleaving rejects non-empty queue", func(t *testing.T) {
		pq := newPendingQueue(nil)
		pq.pushMessage([]*chunkPayloadData{makeDataChunk(1, false, noFragment)})

		err := pq.setInterleaving(true)
		require.ErrorIs(t, err, ErrPendingQueueModeChangeNonEmpty)
		assert.False(t, pq.interleaving)

		chunkPayload := pq.peek()
		assert.NotNil(t, chunkPayload)
		assert.Equal(t, uint32(1), chunkPayload.tsn)
	})

	t.Run("set interleaving swaps policy when empty", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newWeightedFairQueueingPendingQueuePolicy(nil)
		})

		err := pq.setInterleaving(true)
		require.NoError(t, err)
		assert.True(t, pq.interleaving)

		policy, ok := pq.policy.(*interleavingStreamSchedulerPolicy)
		assert.True(t, ok)
		_, ok = policy.scheduler.(*weightedFairQueueingPendingQueuePolicy)
		assert.True(t, ok)

		err = pq.setInterleaving(true)
		require.NoError(t, err)

		err = pq.setInterleaving(false)
		require.NoError(t, err)
		assert.False(t, pq.interleaving)

		_, ok = pq.policy.(*messagePendingQueuePolicy)
		assert.True(t, ok)
	})

	t.Run("set interleaving uses configured round robin scheduler", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newRoundRobinPendingQueuePolicy()
		})

		err := pq.setInterleaving(true)
		require.NoError(t, err)

		policy, ok := pq.policy.(*interleavingStreamSchedulerPolicy)
		assert.True(t, ok)
		_, ok = policy.scheduler.(*roundRobinPendingQueuePolicy)
		assert.True(t, ok)
	})

	t.Run("set interleaving uses custom scheduler", func(t *testing.T) {
		scheduler := &lifoStreamScheduler{}
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return scheduler
		})

		err := pq.setInterleaving(true)
		require.NoError(t, err)
		pq.setInterleavingCapacity(20)
		assert.Equal(t, 1, scheduler.resetCount)

		pq.pushMessage([]*chunkPayloadData{makeStreamDataChunk(1, 1)})
		pq.pushMessage([]*chunkPayloadData{makeStreamDataChunk(2, 2)})

		chunkPayload := pq.peek()
		assert.NotNil(t, chunkPayload)
		assert.Equal(t, uint32(2), chunkPayload.tsn)
		require.NoError(t, pq.pop(chunkPayload))

		chunkPayload = pq.peek()
		assert.NotNil(t, chunkPayload)
		assert.Equal(t, uint32(1), chunkPayload.tsn)
		require.NoError(t, pq.pop(chunkPayload))

		err = pq.setInterleaving(false)
		require.NoError(t, err)
		assert.Equal(t, 2, scheduler.resetCount)
	})

	t.Run("pushMessage and pushResetMarker accounting and order", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			interleaved bool
			factory     InterleavingStreamSchedulerFactory
		}{
			{name: "message policy", interleaved: false},
			{
				name:        "round robin",
				interleaved: true,
				factory: func() InterleavingStreamScheduler {
					return newRoundRobinPendingQueuePolicy()
				},
			},
			{
				name:        "weighted fair queueing",
				interleaved: true,
				factory: func() InterleavingStreamScheduler {
					return newWeightedFairQueueingPendingQueuePolicy(nil)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pq := newPendingQueue(tc.factory)
				require.NoError(t, pq.setInterleaving(tc.interleaved))

				frag0 := makeStreamDataChunk(1, 7)
				frag0.beginningFragment = true
				frag0.endingFragment = false
				frag0.userData = make([]byte, 12)
				frag1 := makeStreamDataChunk(2, 7)
				frag1.beginningFragment = false
				frag1.endingFragment = true
				frag1.userData = make([]byte, 8)
				marker := &chunkPayloadData{
					streamIdentifier:  7,
					beginningFragment: true,
					endingFragment:    true,
					userData:          nil,
				}

				pq.pushMessage([]*chunkPayloadData{frag0, frag1})
				assert.Equal(t, 2, pq.size())
				assert.Equal(t, 20, pq.getNumBytes())

				pq.pushResetMarker(marker)
				assert.Equal(t, 3, pq.size())
				assert.Equal(t, 20, pq.getNumBytes())

				for _, want := range []*chunkPayloadData{frag0, frag1, marker} {
					got := pq.peek()
					require.Same(t, want, got)
					require.NoError(t, pq.pop(got))
				}
				assert.Zero(t, pq.size())
				assert.Zero(t, pq.getNumBytes())
				assert.Nil(t, pq.peek())
			})
		}
	})

	t.Run("pushMessage ignores empty, nil, or non-DATA inputs atomically", func(t *testing.T) {
		valid := makeDataChunk(1, false, noFragment)
		marker := &chunkPayloadData{
			streamIdentifier:  1,
			beginningFragment: true,
			endingFragment:    true,
			userData:          nil,
		}
		emptyPayload := &chunkPayloadData{
			streamIdentifier:  1,
			beginningFragment: true,
			endingFragment:    true,
			userData:          []byte{},
		}

		for _, tc := range []struct {
			name   string
			chunks []*chunkPayloadData
		}{
			{name: "nil slice", chunks: nil},
			{name: "empty slice", chunks: []*chunkPayloadData{}},
			{name: "nil chunk", chunks: []*chunkPayloadData{nil}},
			{name: "reset marker", chunks: []*chunkPayloadData{marker}},
			{name: "empty payload", chunks: []*chunkPayloadData{emptyPayload}},
			{name: "valid followed by marker", chunks: []*chunkPayloadData{valid, marker}},
			{name: "valid followed by nil", chunks: []*chunkPayloadData{valid, nil}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pq := newPendingQueue(nil)
				pq.pushMessage(tc.chunks)
				assert.Zero(t, pq.size())
				assert.Zero(t, pq.getNumBytes())
				assert.Nil(t, pq.peek())
			})
		}
	})

	t.Run("pushResetMarker ignores nil and DATA chunks", func(t *testing.T) {
		pq := newPendingQueue(nil)
		pq.pushResetMarker(nil)
		pq.pushResetMarker(makeDataChunk(1, false, noFragment))
		pq.pushResetMarker(&chunkPayloadData{
			streamIdentifier:  1,
			beginningFragment: true,
			endingFragment:    true,
			userData:          []byte{},
		})

		assert.Zero(t, pq.size())
		assert.Zero(t, pq.getNumBytes())
		assert.Nil(t, pq.peek())
	})
}

func TestRoundRobinPendingQueuePolicy(t *testing.T) {
	t.Run("round robin across streams", func(t *testing.T) {
		pq := newRoundRobinPendingQueuePolicy()
		pq.Push(makeStreamDataChunk(1, 1))
		pq.Push(makeStreamDataChunk(2, 2))
		pq.Push(makeStreamDataChunk(3, 1))

		expects := []uint32{1, 2, 3}
		for _, exp := range expects {
			chunkPayload := pq.Peek()
			assert.NotNil(t, chunkPayload)
			assert.Equal(t, exp, chunkPayload.chunkPayloadData().tsn)

			err := pq.Pop(chunkPayload)
			require.NoError(t, err)
		}

		assert.Nil(t, pq.Peek())
	})

	t.Run("peek keeps the selected stream until pop", func(t *testing.T) {
		pq := newRoundRobinPendingQueuePolicy()
		pq.Push(makeStreamDataChunk(10, 1))
		pq.Push(makeStreamDataChunk(20, 2))

		first := pq.Peek()
		second := pq.Peek()

		assert.Same(t, first, second)
		assert.Equal(t, uint16(1), pq.selectedStream)

		err := pq.Pop(first)
		require.NoError(t, err)

		next := pq.Peek()
		assert.NotNil(t, next)
		assert.Equal(t, uint32(20), next.chunkPayloadData().tsn)
	})

	t.Run("pop errors", func(t *testing.T) {
		t.Run("requires selection", func(t *testing.T) {
			pq := newRoundRobinPendingQueuePolicy()
			err := pq.Pop(makeStreamDataChunk(30, 1))
			assert.ErrorIs(t, err, ErrUnexpectedQState)
		})

		t.Run("validates popped chunk", func(t *testing.T) {
			pq := newRoundRobinPendingQueuePolicy()
			first := makeStreamDataChunk(40, 1)
			second := makeStreamDataChunk(41, 1)
			pq.Push(first)
			pq.Push(second)

			assert.Same(t, first, pq.Peek())

			err := pq.Pop(second)
			assert.ErrorIs(t, err, ErrUnexpectedChunkPoppedStream)
		})
	})
}

func TestWeightedFairQueueingPendingQueuePolicy(t *testing.T) {
	t.Run("selects lowest virtual finish time", func(t *testing.T) {
		pq := newWeightedFairQueueingPendingQueuePolicy(nil)
		large1 := makeStreamDataChunk(1, 1)
		large1.userData = make([]byte, 100)
		large2 := makeStreamDataChunk(2, 1)
		large2.userData = make([]byte, 100)
		small := makeStreamDataChunk(3, 2)
		small.userData = make([]byte, 10)

		pq.Push(large1)
		pq.Push(large2)
		pq.Push(small)

		expects := []uint32{3, 1, 2}
		for _, exp := range expects {
			chunkPayload := pq.Peek()
			assert.NotNil(t, chunkPayload)
			assert.Equal(t, exp, chunkPayload.chunkPayloadData().tsn)

			err := pq.Pop(chunkPayload)
			require.NoError(t, err)
		}

		assert.Nil(t, pq.Peek())
	})

	t.Run("applies stream weights", func(t *testing.T) {
		pq := newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{1: 2})
		weighted := makeStreamDataChunk(1, 1)
		weighted.userData = make([]byte, 100)
		unweighted := makeStreamDataChunk(2, 2)
		unweighted.userData = make([]byte, 60)

		pq.Push(weighted)
		pq.Push(unweighted)

		chunkPayload := pq.Peek()
		assert.NotNil(t, chunkPayload)
		assert.Equal(t, uint32(1), chunkPayload.chunkPayloadData().tsn)
		require.NoError(t, pq.Pop(chunkPayload))

		chunkPayload = pq.Peek()
		assert.NotNil(t, chunkPayload)
		assert.Equal(t, uint32(2), chunkPayload.chunkPayloadData().tsn)
		assert.NoError(t, pq.Pop(chunkPayload))
	})

	t.Run("pop errors", func(t *testing.T) {
		t.Run("requires selection", func(t *testing.T) {
			pq := newWeightedFairQueueingPendingQueuePolicy(nil)
			err := pq.Pop(makeStreamDataChunk(30, 1))
			assert.ErrorIs(t, err, ErrUnexpectedQState)
		})

		t.Run("validates popped chunk", func(t *testing.T) {
			pq := newWeightedFairQueueingPendingQueuePolicy(nil)
			first := makeStreamDataChunk(40, 1)
			second := makeStreamDataChunk(41, 1)
			pq.Push(first)
			pq.Push(second)

			assert.Same(t, first, pq.Peek())

			err := pq.Pop(second)
			assert.ErrorIs(t, err, ErrUnexpectedChunkPoppedStream)
		})
	})
}

func TestPendingQueue_PopErrors(t *testing.T) {
	t.Run("ErrUnexpectedQState when not selected and not beginningFragment", func(t *testing.T) {
		pq := newPendingQueue(nil)

		mid := makeDataChunk(100, false, fragMiddle)
		err := pq.pop(mid)
		assert.ErrorIs(t, err, ErrUnexpectedQState)
	})

	t.Run("ErrUnexpectedChunkPoppedUnordered (not selected path)", func(t *testing.T) {
		pq := newPendingQueue(nil)

		u1 := makeDataChunk(1, true, noFragment)
		u2 := makeDataChunk(2, true, noFragment)
		pq.pushMessage([]*chunkPayloadData{u1})
		pq.pushMessage([]*chunkPayloadData{u2})

		err := pq.pop(u2)
		assert.ErrorIs(t, err, ErrUnexpectedChunkPoppedUnordered)
	})

	t.Run("ErrUnexpectedChunkPoppedOrdered (not selected path)", func(t *testing.T) {
		pq := newPendingQueue(nil)

		o1 := makeDataChunk(10, false, noFragment)
		o2 := makeDataChunk(11, false, noFragment)
		pq.pushMessage([]*chunkPayloadData{o1})
		pq.pushMessage([]*chunkPayloadData{o2})

		err := pq.pop(o2)
		assert.ErrorIs(t, err, ErrUnexpectedChunkPoppedOrdered)
	})

	t.Run("ErrUnexpectedChunkPoppedUnordered (selected unordered path)", func(t *testing.T) {
		pq := newPendingQueue(nil)

		uBegin := makeDataChunk(21, true, fragBegin)
		uMid := makeDataChunk(22, true, fragMiddle)
		uEnd := makeDataChunk(23, true, fragEnd)
		pq.pushMessage([]*chunkPayloadData{uBegin, uMid, uEnd})

		err := pq.pop(uBegin)
		require.NoError(t, err)

		err = pq.pop(uEnd)
		assert.ErrorIs(t, err, ErrUnexpectedChunkPoppedUnordered)
	})

	t.Run("ErrUnexpectedChunkPoppedOrdered (selected ordered path)", func(t *testing.T) {
		pq := newPendingQueue(nil)

		oBegin := makeDataChunk(31, false, fragBegin)
		oMid := makeDataChunk(32, false, fragMiddle)
		oEnd := makeDataChunk(33, false, fragEnd)
		pq.pushMessage([]*chunkPayloadData{oBegin, oMid, oEnd})

		err := pq.pop(oBegin)
		require.NoError(t, err)

		err = pq.pop(oEnd)
		assert.ErrorIs(t, err, ErrUnexpectedChunkPoppedOrdered)
	})

	t.Run("nBytes guard clamps to zero when underflows", func(t *testing.T) {
		pq := newPendingQueue(nil)

		c := makeDataChunk(40, false, noFragment)
		pq.pushMessage([]*chunkPayloadData{c})

		pq.nBytes = 5

		peek := pq.peek()
		err := pq.pop(peek)
		require.NoError(t, err)

		assert.Equal(t, 0, pq.getNumBytes())
	})
}

func TestInterleavingAdmissionUnit(t *testing.T) {
	t.Run("wide arithmetic boundaries without overflow or underflow", func(t *testing.T) {
		// Isolate single-active-message-per-stream guard while ample capacity remains.
		admRoom := newInterleavingAdmission(4096)
		admRoom.activeByStream[1] = 1024
		admRoom.activeOverlap = 1024
		assert.False(t, admRoom.canStart(1, 1024), "same stream cannot start second active message even with ample capacity")
		assert.True(t, admRoom.canStart(2, 1024), "other stream fits within remaining capacity")

		adm := newInterleavingAdmission(math.MaxUint32)
		assert.True(t, adm.canStart(1, math.MaxUint32))

		// Simulate an active message of MaxUint32 bytes.
		adm.activeByStream[1] = math.MaxUint32
		adm.activeOverlap = math.MaxUint32
		assert.False(t, adm.canStart(1, 1))
		assert.False(t, adm.canStart(2, 1), "must not overflow uint32/uint64")
		assert.False(t, adm.canStart(2, math.MaxUint32))

		// Oversized active message with small capacity must not underflow capacity - originalLen.
		admSmall := newInterleavingAdmission(100)
		assert.True(t, admSmall.canStart(1, math.MaxUint32), "oversized fits alone when nothing active")
		admSmall.activeByStream[1] = math.MaxUint32
		admSmall.activeOverlap = math.MaxUint32
		assert.False(t, admSmall.canStart(2, 50), "small fitting write excluded while oversized is active")
		assert.False(t, admSmall.canStart(2, 200), "another oversized write excluded while oversized is active")

		// Zero capacity: any positive length runs alone only when activeOverlap == 0.
		admZero := newInterleavingAdmission(0)
		assert.True(t, admZero.canStart(1, 1))
		admZero.activeByStream[1] = 1
		admZero.activeOverlap = 1
		assert.False(t, admZero.canStart(2, 1))
	})

	t.Run("original length survives payload clearing and releases only on allInflight", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newRoundRobinPendingQueuePolicy()
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(300)

		// 3-fragment message with explicit head and _unsentFragments = 3 (total 300 bytes).
		f0 := &chunkPayloadData{
			streamIdentifier: 1, beginningFragment: true, userData: make([]byte, 100), _unsentFragments: 3,
		}
		f1 := &chunkPayloadData{
			streamIdentifier: 1, userData: make([]byte, 100), head: f0,
		}
		f2 := &chunkPayloadData{
			streamIdentifier: 1, endingFragment: true, userData: make([]byte, 100), head: f0,
		}
		pq.pushMessage([]*chunkPayloadData{f0, f1, f2})

		policy, ok := pq.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, policy.admission)

		ledger := newOutboundTSNLedger(100)

		// Assign f0: acquires 300.
		got0 := pq.peek()
		require.Same(t, f0, got0)
		require.NoError(t, pq.pop(got0))
		ledger.assign(got0)
		pq.onAssigned(got0)
		assert.Equal(t, uint64(300), policy.admission.activeOverlap)
		assert.False(t, f0.allInflight())

		// Simulate gap-ACK payload clearing on f0 before remaining fragments finish.
		f0.userData = nil

		// Verify early endingFragment alone does NOT release if _unsentFragments > 0:
		// assign f2 directly on ledger while f1 is still unassigned (_unsentFragments goes 2 -> 1).
		f2Direct := &chunkPayloadData{
			streamIdentifier: 1, endingFragment: true, userData: make([]byte, 100), head: f0,
		}
		ledger.assign(f2Direct)
		assert.False(t, f2Direct.allInflight(), "endingFragment must not mark allInflight while _unsentFragments > 0")
		pq.onAssigned(f2Direct)
		assert.Equal(t, uint64(300), policy.admission.activeOverlap, "charge must remain held until allInflight()")

		// Now assign f1 (the last remaining fragment: _unsentFragments goes 1 -> 0 -> allInflight() == true).
		got1 := pq.peek()
		require.Same(t, f1, got1)
		require.NoError(t, pq.pop(got1))
		ledger.assign(got1)
		assert.True(t, got1.allInflight())
		pq.onAssigned(got1)
		assert.Zero(t, policy.admission.activeOverlap, "full immutable original length must release on allInflight()")
	})

	t.Run("rotation preserves skipped order and appends new arrivals behind them", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newRoundRobinPendingQueuePolicy()
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(400)

		makeMsg := func(sid uint16, fragSizes ...int) []*chunkPayloadData {
			chunks := make([]*chunkPayloadData, 0, len(fragSizes))
			var head *chunkPayloadData
			for i, sz := range fragSizes {
				c := &chunkPayloadData{
					streamIdentifier:  sid,
					beginningFragment: i == 0,
					endingFragment:    i == len(fragSizes)-1,
					userData:          make([]byte, sz),
					head:              head,
				}
				if head == nil {
					head = c
					head._unsentFragments = len(fragSizes)
				}
				chunks = append(chunks, c)
			}

			return chunks
		}

		// Queue A(200), B(300), C(200) -> order [A, B, C].
		pq.pushMessage(makeMsg(1, 100, 100))
		pq.pushMessage(makeMsg(2, 150, 150))
		pq.pushMessage(makeMsg(3, 100, 100))

		ledger := newOutboundTSNLedger(1)
		step := func() uint16 {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			ledger.assign(c)
			pq.onAssigned(c)

			return c.streamIdentifier
		}

		// Step 1: A starts (200). Order becomes [B, C, A].
		assert.Equal(t, uint16(1), step())

		// Push new arrival D(200) -> appended behind [B, C, A] -> [B, C, A, D].
		pq.pushMessage(makeMsg(4, 100, 100))

		// Step 2: B(300) cannot fit alongside A(200) at 400 -> A finishes (overlap 0). Order [B, C, D].
		assert.Equal(t, uint16(1), step())

		// Step 3: B(300) fits now -> B starts (300). Order [C, D, B].
		assert.Equal(t, uint16(2), step())

		// Step 4: C(200) cannot fit alongside B(300) at 400 -> B finishes (overlap 0). Order [C, D].
		assert.Equal(t, uint16(2), step())

		// Step 5 & 6: C(200) and D(200) both fit (200+200<=400) and alternate C, D, C, D!
		assert.Equal(t, uint16(3), step())
		assert.Equal(t, uint16(4), step())
		assert.Equal(t, uint16(3), step())
		assert.Equal(t, uint16(4), step())
		assert.Nil(t, pq.peek())
	})

	t.Run("runnable list serves tail continuations and reset markers in rotation order across many waiting streams", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newRoundRobinPendingQueuePolicy()
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(4096)

		makeMsg := func(sid uint16, fragSizes ...int) []*chunkPayloadData {
			chunks := make([]*chunkPayloadData, 0, len(fragSizes))
			var head *chunkPayloadData
			for i, sz := range fragSizes {
				c := &chunkPayloadData{
					streamIdentifier:  sid,
					beginningFragment: i == 0,
					endingFragment:    i == len(fragSizes)-1,
					userData:          make([]byte, sz),
					head:              head,
				}
				if head == nil {
					head = c
					head._unsentFragments = len(fragSizes)
				}
				chunks = append(chunks, c)
			}

			return chunks
		}

		// Queue one 3072-byte (3x1024) message on each of 64 streams at B = 4096.
		// After stream 1 starts, streams 2..64 are waiting starts and stream 1 sits at the tail.
		const numStreams = 64
		for sid := uint16(1); sid <= numStreams; sid++ {
			pq.pushMessage(makeMsg(sid, 1024, 1024, 1024))
		}

		ledger := newOutboundTSNLedger(1)
		step := func() *chunkPayloadData {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			if !c.isResetMarker() {
				ledger.assign(c)
				pq.onAssigned(c)
			}

			return c
		}

		// Stream 1 starts (frag 0), leaving stream 2 blocked at orderHead and stream 1 at tail/runHead.
		c0 := step()
		assert.Equal(t, uint16(1), c0.streamIdentifier)

		// Enqueue a zero-cost reset marker on a fresh stream 100 while stream 2 is blocked at orderHead.
		pq.pushResetMarker(&chunkPayloadData{
			streamIdentifier: 100, beginningFragment: true, endingFragment: true, userData: nil,
		})

		// Stream 1's continuation (frag 1) precedes stream 100's marker in rotation order,
		// then stream 100's marker is served before stream 1's final fragment (frag 2).
		c1 := step()
		assert.Equal(t, uint16(1), c1.streamIdentifier)
		m := step()
		assert.True(t, m.isResetMarker())
		assert.Equal(t, uint16(100), m.streamIdentifier)
		c2 := step()
		assert.Equal(t, uint16(1), c2.streamIdentifier)
		assert.True(t, c2.endingFragment)

		// Remaining streams 2..64 each drain in exact rotation order 2, 2, 2, 3, 3, 3, ...
		for sid := uint16(2); sid <= numStreams; sid++ {
			for range 3 {
				c := step()
				assert.Equal(t, sid, c.streamIdentifier)
			}
		}
		assert.Nil(t, pq.peek())
		assert.Zero(t, pq.size())
	})

	t.Run("finishing an active message evicts stream from runnable list when waiting DATA follows", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newRoundRobinPendingQueuePolicy()
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(500)

		makeMsg := func(sid uint16, fragSizes ...int) []*chunkPayloadData {
			chunks := make([]*chunkPayloadData, 0, len(fragSizes))
			var head *chunkPayloadData
			for i, sz := range fragSizes {
				c := &chunkPayloadData{
					streamIdentifier:  sid,
					beginningFragment: i == 0,
					endingFragment:    i == len(fragSizes)-1,
					userData:          make([]byte, sz),
					head:              head,
				}
				if head == nil {
					head = c
					head._unsentFragments = len(fragSizes)
				}
				chunks = append(chunks, c)
			}

			return chunks
		}

		// Stream 1 has M1 (200 = 100+100) followed immediately by pre-queued waiting M2 (300 = 150+150).
		// Stream 2 has N1 (300 = 100+100+100). Stream 3 has P1 (300 = 150+150).
		pq.pushMessage(makeMsg(1, 100, 100))
		pq.pushMessage(makeMsg(1, 150, 150))
		pq.pushMessage(makeMsg(2, 100, 100, 100))
		pq.pushMessage(makeMsg(3, 150, 150))

		ledger := newOutboundTSNLedger(1)
		step := func() uint16 {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			ledger.assign(c)
			pq.onAssigned(c)

			return c.streamIdentifier
		}

		// 1. Stream 1 starts M1 (overlap 200; order [2, 3, 1], run [1]).
		assert.Equal(t, uint16(1), step())
		// 2. Stream 2 starts N1 (overlap 500; order [3, 1, 2], run [1, 2]).
		assert.Equal(t, uint16(2), step())
		// 3. Stream 3 (P1=300) cannot fit -> runHead finishes M1 (overlap 300).
		//    Stream 1's head is now waiting M2 (nextIndex==0), so stream 1 MUST be evicted from run!
		assert.Equal(t, uint16(1), step())
		// 4. Stream 3 (P1=300) still cannot fit (300+300>500) -> runHead serves N1 frag 1 (overlap 300).
		assert.Equal(t, uint16(2), step())
		// 5. Stream 3 still cannot fit -> runHead MUST serve N1 frag 2 (overlap 0), NOT stream 1's waiting M2!
		assert.Equal(t, uint16(2), step())
		// 6. Stream 3 (P1=300) now fits at overlap 0 and gets its turn ahead of stream 1's M2!
		assert.Equal(t, uint16(3), step())
		assert.Equal(t, uint16(3), step())
		// 7. Stream 1's M2 finishes last.
		assert.Equal(t, uint16(1), step())
		assert.Equal(t, uint16(1), step())
		assert.Nil(t, pq.peek())
	})
}

func TestWeightedFairQueueingAdmissionUnit(t *testing.T) {
	makeMsg := func(sid uint16, fragSizes ...int) []*chunkPayloadData {
		chunks := make([]*chunkPayloadData, 0, len(fragSizes))
		var head *chunkPayloadData
		for i, sz := range fragSizes {
			c := &chunkPayloadData{
				streamIdentifier:  sid,
				beginningFragment: i == 0,
				endingFragment:    i == len(fragSizes)-1,
				userData:          make([]byte, sz),
				head:              head,
			}
			if head == nil {
				head = c
				head._unsentFragments = len(fragSizes)
			}
			chunks = append(chunks, c)
		}

		return chunks
	}

	t.Run("queue seam 6207 vs 6208 admission boundary for high-weight small write", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			capacity uint32
			wantSids []uint16
		}{
			{
				name:     "capacity 6207 defers third stream until sixth assignment after first completion",
				capacity: 6207,
				wantSids: []uint16{1, 2, 1, 2, 1, 3, 2},
			},
			{
				name:     "capacity 6208 admits third stream on third assignment",
				capacity: 6208,
				wantSids: []uint16{1, 2, 3, 1, 2, 1, 2},
			},
			{
				name:     "ample room matches stock WFQ order",
				capacity: 65536,
				wantSids: []uint16{1, 2, 3, 1, 2, 1, 2},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pq := newPendingQueue(func() InterleavingStreamScheduler {
					return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{3: 64})
				})
				require.NoError(t, pq.setInterleaving(true))
				pq.setInterleavingCapacity(tc.capacity)

				// Start two 3072-byte messages of weight 1 on ascending identifiers 1 and 2.
				pq.pushMessage(makeMsg(1, 1024, 1024, 1024))
				pq.pushMessage(makeMsg(2, 1024, 1024, 1024))

				ledger := newOutboundTSNLedger(100)
				step := func() uint16 {
					c := pq.peek()
					require.NotNil(t, c)
					require.NoError(t, pq.pop(c))
					ledger.assign(c)
					pq.onAssigned(c)

					return c.streamIdentifier
				}

				var got []uint16
				got = append(got, step()) // A0
				got = append(got, step()) // B0

				// Insert 64-byte message of weight 64 on stream 3 before peek three.
				pq.pushMessage(makeMsg(3, 64))

				for range 5 {
					got = append(got, step())
				}
				assert.Equal(t, tc.wantSids, got)
				assert.Nil(t, pq.peek())
				assert.Zero(t, pq.size())
			})
		}
	})

	t.Run("forced tail holds virtual time, preserves earned finish, serves markers, and resumes on remembered head", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{1: 8, 2: 1, 6: 8, 7: 8})
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(4096)

		// Stream 2 (weight 1) starts a 4096-byte message (4x1024, finishes 1024, 2048, 3072, 4096).
		pq.pushMessage(makeMsg(2, 1024, 1024, 1024, 1024))

		ledger := newOutboundTSNLedger(200)
		step := func() *chunkPayloadData {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			if !c.isResetMarker() {
				ledger.assign(c)
				pq.onAssigned(c)
			}

			return c
		}

		// Stream 2 starts: finish 1024 -> virtualTime becomes 1024, overlap = 4096.
		c0 := step()
		assert.Equal(t, uint16(2), c0.streamIdentifier)

		// At virtualTime = 1024, enqueue:
		// - Stream 1 (weight 8, 1024B): finish 1024 + 128 = 1152 (remembered blocked start).
		// - Stream 7 (weight 8, 1408B): finish 1024 + 176 = 1200 (resumption comparator).
		// - Stream 5 (default weight 1, 1500B): finish 1024 + 1500 = 2524 (partial-jump comparator).
		// - Stream 3: zero-cost reset marker with finish 1024 (must run under pressure).
		pq.pushMessage(makeMsg(1, 1024))
		pq.pushMessage(makeMsg(7, 1408))
		pq.pushMessage(makeMsg(5, 1500))
		marker := &chunkPayloadData{
			streamIdentifier:  3,
			beginningFragment: true,
			endingFragment:    true,
			userData:          nil,
		}
		pq.pushResetMarker(marker)

		// Reset marker is zero-cost and has finish 1024 < stream 2's continuation 2048 -> served now.
		gotMarker := step()
		assert.Same(t, marker, gotMarker)

		// Stream 2's 3 remaining fragments (finishes 2048, 3072, 4096) are forced past remembered
		// stream 1; virtualTime must remain held at 1024 (not even jumping to 2048).
		for range 3 {
			c := step()
			assert.Equal(t, uint16(2), c.streamIdentifier)
		}

		// Stream 2 finished (overlap 0) and stream 1 (remembered head, finish 1152) is about to run.
		// Before popping stream 1:
		// - Push idle stream 4 (default weight 1, 1024B): at held virtualTime=1024 its finish is
		//   2048 (< stream 5's 2524). Even a single forced-fragment jump to 2048 would give >= 3072 (> 2524).
		// - Push fresh 1024B on stream 2 (weight 1): earned finish 4096 -> finish 5120 (> 2524).
		pq.pushMessage(makeMsg(4, 1024))
		pq.pushMessage(makeMsg(2, 1024))

		// Pop the remembered head (stream 1, finish 1152) -> virtualTime MUST resume to 1152.
		assert.Equal(t, uint16(1), step().streamIdentifier)

		// Push idle stream 6 (weight 8, 1024B) AFTER serving the remembered head:
		// - With resumed virtualTime=1152, stream 6 gets 1152 + 128 = 1280 (> stream 7's 1200).
		// - If virtualTime stayed stuck at 1024, stream 6 would get 1152 (< stream 7's 1200).
		pq.pushMessage(makeMsg(6, 1024))

		// Expected exact order:
		// stream 7 (1200) -> stream 6 (1280) -> stream 4 (2048) -> stream 5 (2524) -> stream 2 (5120).
		var rest []uint16
		for pq.peek() != nil {
			rest = append(rest, step().streamIdentifier)
		}
		assert.Equal(t, []uint16{7, 6, 4, 5, 2}, rest)
		assert.Zero(t, pq.size())
	})

	t.Run("remembered blocked start resists bypass and hole refill until it fits", func(t *testing.T) {
		t.Run("oversized blocked start is not bypassed by newly arriving small equal-weight write", func(t *testing.T) {
			pq := newPendingQueue(func() InterleavingStreamScheduler {
				return newWeightedFairQueueingPendingQueuePolicy(nil)
			})
			require.NoError(t, pq.setInterleaving(true))
			pq.setInterleavingCapacity(4096)

			ledger := newOutboundTSNLedger(250)
			step := func() uint16 {
				c := pq.peek()
				require.NotNil(t, c)
				require.NoError(t, pq.pop(c))
				ledger.assign(c)
				pq.onAssigned(c)

				return c.streamIdentifier
			}

			// Stream 2 (weight 1, 3072B) starts -> virtualTime=1024, activeOverlap=3072.
			pq.pushMessage(makeMsg(2, 1024, 1024, 1024))
			assert.Equal(t, uint16(2), step())

			// Stream 1 (weight 1, oversized 5120B = 5x1024) arrives -> finish 2048, sid 1 < sid 2.
			// On next peek, stream 1 is preferred but blocked (5120 > 4096 while overlap 3072 != 0),
			// so stream 1 is remembered and stream 2's continuation is forced (holding virtualTime=1024).
			pq.pushMessage(makeMsg(1, 1024, 1024, 1024, 1024, 1024))
			assert.Equal(t, uint16(2), step())

			// Stream 3 (weight 1, 512B) arrives while stream 1 is remembered: tagged at held virtualTime=1024
			// with finish 1536 < 2048, and 3072+512 <= 4096 would fit in the gap, yet it MUST NOT bypass
			// remembered stream 1 or advance virtualTime before stream 1 starts.
			pq.pushMessage(makeMsg(3, 512))

			// Stream 2 finishes its final fragment (overlap 0), then oversized stream 1 runs all 5 fragments
			// alone, and stream 3 runs only after stream 1 completes.
			var rest []uint16
			for pq.peek() != nil {
				rest = append(rest, step())
			}
			assert.Equal(t, []uint16{2, 1, 1, 1, 1, 1, 3}, rest)
		})

		t.Run("fitting blocked start is not bypassed by higher-weight hole-refill arrival", func(t *testing.T) {
			pq := newPendingQueue(func() InterleavingStreamScheduler {
				return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{4: 2})
			})
			require.NoError(t, pq.setInterleaving(true))
			pq.setInterleavingCapacity(6144)

			ledger := newOutboundTSNLedger(260)
			step := func() uint16 {
				c := pq.peek()
				require.NotNil(t, c)
				require.NoError(t, pq.pop(c))
				ledger.assign(c)
				pq.onAssigned(c)

				return c.streamIdentifier
			}

			// Start stream 2 (3072B) and stream 3 (3072B) -> virtualTime=1024, activeOverlap=6144.
			pq.pushMessage(makeMsg(2, 1024, 1024, 1024))
			pq.pushMessage(makeMsg(3, 1024, 1024, 1024))
			assert.Equal(t, uint16(2), step())
			assert.Equal(t, uint16(3), step())

			// Stream 1 (weight 1, fitting 4096B = 4x1024) arrives -> finish 2048, sid 1.
			// Stream 1 cannot fit alongside 6144 -> remembered! Forced service drains stream 2 (A1, B1, A2).
			pq.pushMessage(makeMsg(1, 1024, 1024, 1024, 1024))
			assert.Equal(t, uint16(2), step()) // A1
			assert.Equal(t, uint16(3), step()) // B1
			assert.Equal(t, uint16(2), step()) // A2 completes stream 2 -> overlap drops to 3072 (stream 3 still active)

			// Remaining space is 3072: stream 1 (4096) still cannot fit.
			// Stream 4 (weight 2, 3072B) arrives: tagged at held virtualTime=1024 -> finish 1536 < 2048,
			// and 3072+3072 <= 6144 would refill the hole. It MUST NOT bypass remembered stream 1!
			pq.pushMessage(makeMsg(4, 1024, 1024, 1024))

			// Next must be stream 3's final fragment (B2, overlap drops to 0), then stream 1 starts immediately!
			assert.Equal(t, uint16(3), step()) // B2 completes stream 3 -> overlap 0
			assert.Equal(t, uint16(1), step()) // Remembered stream 1 gets the first sufficient opening!

			// Drain remaining chunks cleanly.
			for pq.peek() != nil {
				_ = step()
			}
			assert.Zero(t, pq.size())
		})
	})

	t.Run("active completion evicts waiting follow-up from runnable heap and preserves ring order across wrap growth", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{1: 4, 2: 1, 3: 1})
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(500)

		policy, ok := pq.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, policy.admission)

		// Stream 1 (weight 4): M1 (200 = 100+100, finishes 25, 50) followed by waiting M2 (300 = 150+150, finishes 87.5, 125).
		// Stream 2 (weight 1): N1 (300 = 100+100+100, finishes 100, 200, 300).
		// Stream 3 (weight 1): P1 (300 = 150+150, finishes 150, 300).
		pq.pushMessage(makeMsg(1, 100, 100))
		pq.pushMessage(makeMsg(1, 150, 150))
		pq.pushMessage(makeMsg(2, 100, 100, 100))
		pq.pushMessage(makeMsg(3, 150, 150))

		ledger := newOutboundTSNLedger(300)
		step := func() *chunkPayloadData {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			ledger.assign(c)
			pq.onAssigned(c)
			require.LessOrEqual(t, policy.admission.activeOverlap, uint64(500), "active overlap must never exceed 500")

			return c
		}

		// M1 starts and finishes on stream 1 -> stream 1 advances ring head > 0 and is evicted from runHeap.
		assert.Equal(t, uint16(1), step().streamIdentifier)
		assert.Equal(t, uint16(1), step().streamIdentifier)

		// Push 5 more messages on stream 1 while head == 1 so the ring buffer wraps and grows (cap 4 -> 8).
		// First follow-up mid=2 is 300B (finishes 162.5, 200) so if stream 1 remained in runHeap after
		// M2 finished, mid=2 would violate B=500 alongside N1; mid=3..6 are 100B (finishes 225, 250, 275, 300).
		firstWrapped := makeMsg(1, 150, 150) // 300B, finishes 162.5, 200
		firstWrapped[0].messageIdentifier = 2
		pq.pushMessage(firstWrapped)
		for i := range 4 {
			msg := makeMsg(1, 100) // 100B, finishes 225, 250, 275, 300
			msg[0].messageIdentifier = uint32(i + 3)
			pq.pushMessage(msg)
		}

		// Stream 1 starts M2 (300B, finish 87.5 -> overlap 300).
		assert.Equal(t, uint16(1), step().streamIdentifier)
		// Stream 2 N1 (300B, finish 100) cannot fit alongside M2 (300+300>500) -> M2 finishes (overlap 0)
		// and stream 1 MUST be evicted from runHeap even though firstWrapped (300B) sits at its head!
		assert.Equal(t, uint16(1), step().streamIdentifier)

		// Now stream 2 N1 (300B, finish 100) starts (overlap 300).
		// Next preferred head is stream 3 P1 (300B, finish 150), which cannot fit alongside N1 (300+300>500).
		// If stream 1 were NOT evicted from runHeap, stream 1's waiting firstWrapped (finish 162.5 < N1's 200)
		// would be selected from runHeap and push activeOverlap to 600 > 500!
		assert.Equal(t, uint16(2), step().streamIdentifier) // N1 frag 0 (overlap 300)
		assert.Equal(t, uint16(2), step().streamIdentifier) // N1 frag 1 (forced continuation)
		assert.Equal(t, uint16(2), step().streamIdentifier) // N1 frag 2 (completes N1, overlap 0)
		assert.Equal(t, uint16(3), step().streamIdentifier) // P1 frag 0 (remembered stream 3 gets first opening!)

		// Drain remaining chunks and verify stream 1's wrapped messages deliver in exact MID order 2..6.
		var s1MIDs []uint32
		for pq.peek() != nil {
			c := step()
			if c.streamIdentifier == 1 && c.beginningFragment {
				s1MIDs = append(s1MIDs, c.messageIdentifier)
			}
		}
		assert.Equal(t, []uint32{2, 3, 4, 5, 6}, s1MIDs)
		assert.Zero(t, pq.size())
	})

	t.Run("reset clears populated and blocked scheduler state for fresh generation reuse", func(t *testing.T) {
		wfq := newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{2: 4})
		adm := newInterleavingAdmission(4096)

		// Stream 1 (weight 1, 3072B) starts alone first; then stream 2 (weight 4, 3072B) arrives
		// with lower finish (1024 + 256 = 1280 < stream 1's 2048) and is blocked at B=4096.
		wfq.pushMessage(makeMsg(1, 1024, 1024, 1024))

		ledger := newOutboundTSNLedger(400)
		c0 := wfq.peekWithAdmission(adm)
		require.NotNil(t, c0)
		require.NoError(t, wfq.popWithAdmission(c0, adm))
		ledger.assign(c0)
		adm.onAssigned(c0)

		wfq.pushMessage(makeMsg(2, 1024, 1024, 1024))

		// Trigger blockedNode (stream 2) and forced continuation pin (stream 1 frag 1).
		c1 := wfq.peekWithAdmission(adm)
		require.NotNil(t, c1)
		require.NotNil(t, wfq.blockedNode)
		require.NotNil(t, wfq.selectedNode)
		require.True(t, wfq.selectedForced)

		// Reset must discard all queued, blocked, pinned, and virtual-time state while keeping weights & runHeap usable.
		wfq.Reset()
		adm.reset()
		adm.setCapacity(4096)

		assert.Nil(t, wfq.blockedNode)
		assert.Nil(t, wfq.selectedNode)
		assert.False(t, wfq.selectedForced)
		assert.Zero(t, wfq.virtualTime)
		assert.Empty(t, wfq.streamNodes)
		assert.Empty(t, wfq.streamFinish)
		assert.Nil(t, wfq.peekWithAdmission(adm))

		// Subsequent generation reuse works cleanly (including retained weight {2: 4} and runHeap.isRun == true).
		wfq.pushMessage(makeMsg(1, 1024, 1024, 1024))
		wfq.pushMessage(makeMsg(2, 1024, 1024, 1024))
		var sids []uint16
		for {
			c := wfq.peekWithAdmission(adm)
			if c == nil {
				break
			}
			require.NoError(t, wfq.popWithAdmission(c, adm))
			ledger.assign(c)
			adm.onAssigned(c)
			sids = append(sids, c.streamIdentifier)
		}
		// Stream 2 (weight 4) runs all 3 fragments alone at B=4096, then stream 1 runs all 3.
		assert.Equal(t, []uint16{2, 2, 2, 1, 1, 1}, sids)
	})

	t.Run("zero-cost reset markers under remembered blockedNode use runHeap and hold virtualTime", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{3: 2})
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(6144)

		policy, ok := pq.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		wfq, ok := policy.scheduler.(*weightedFairQueueingPendingQueuePolicy)
		require.True(t, ok)

		ledger := newOutboundTSNLedger(500)
		step := func() *chunkPayloadData {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			if !c.isResetMarker() {
				ledger.assign(c)
				pq.onAssigned(c)
			}

			return c
		}

		// Stream 1 (weight 1, 3072B: finishes 1024, 2048, 3072) + queued reset marker behind its DATA (finish 3072).
		// Stream 2 (weight 1, 3072B: finishes 1024, 2048, 3072).
		pq.pushMessage(makeMsg(1, 1024, 1024, 1024))
		marker1 := &chunkPayloadData{streamIdentifier: 1, beginningFragment: true, endingFragment: true, userData: nil}
		pq.pushResetMarker(marker1)
		pq.pushMessage(makeMsg(2, 1024, 1024, 1024))

		// Start stream 1 (finish 1024 -> vt=1024, ov=3072) and stream 2 (finish 1024 -> vt=1024, ov=6144).
		assert.Equal(t, uint16(1), step().streamIdentifier)
		assert.Equal(t, uint16(2), step().streamIdentifier)

		// Enqueue stream 3 (weight 2, 4096B -> finishes 1536, 2048, 2560, 3072) and stream 5 (weight 1, 1500B -> finish 2524).
		// Stream 3 (1536 < 2048) is preferred but cannot fit alongside 6144 -> next peek sets blockedNode = stream 3
		// and forces stream 1 frag 1 (finish 2048) via runHeap while holding virtualTime = 1024.
		pq.pushMessage(makeMsg(3, 1024, 1024, 1024, 1024))
		pq.pushMessage(makeMsg(5, 1500))
		assert.Equal(t, uint16(1), step().streamIdentifier) // frag 1 forced
		require.NotNil(t, wfq.blockedNode, "stream 3 must be remembered as blockedNode")
		require.Equal(t, uint16(3), wfq.blockedNode.streamID)

		// While blockedNode == stream 3 is active, push standalone reset marker on idle stream 6
		// (finish 1024 -> enters runHeap via enqueueItem) and verify it runs via runHeap ahead of
		// stream 2's frag 1 (finish 2048).
		marker6 := &chunkPayloadData{streamIdentifier: 6, beginningFragment: true, endingFragment: true, userData: nil}
		pq.pushResetMarker(marker6)
		assert.Same(t, marker6, step(), "standalone marker pushed while blockedNode!=nil must run via runHeap")

		// Next forced continuation is stream 2 frag 1 (2048), then stream 1 frag 2 (3072 -> completes stream 1,
		// dropping overlap to 3072; stream 3 (4096B) STILL cannot fit! Stream 1's head is now marker1 at finish 3072,
		// so popWithAdmission must keep stream 1 in runHeap for marker1!).
		assert.Equal(t, uint16(2), step().streamIdentifier) // stream 2 frag 1 (2048)
		c1End := step()
		assert.Equal(t, uint16(1), c1End.streamIdentifier) // stream 1 frag 2 (3072), completes stream 1 -> overlap 3072
		assert.True(t, c1End.endingFragment)
		require.NotNil(t, wfq.blockedNode)

		// Now stream 3 (4096B) is STILL blockedNode (3072+4096>6144), and runHeap contains:
		// - stream 1's marker1 (finish 3072, sid 1)
		// - stream 2's frag 2 (finish 3072, sid 2)
		// marker1 MUST be served via runHeap ahead of stream 2's frag 2 (sid 1 < sid 2), and because
		// selectedForced==true it MUST hold virtualTime at 1024 (NOT jump virtualTime to 3072)!
		assert.Same(t, marker1, step(), "marker behind finishing DATA must stay in runHeap while blockedNode!=nil")

		// Finish stream 2 frag 2 (3072) -> overlap drops to 0.
		assert.Equal(t, uint16(2), step().streamIdentifier)

		// Before popping blockedNode (stream 3), push idle stream 8 (1024B, default weight 1):
		// - If marker1 (finish 3072) held virtualTime at 1024, stream 8 gets finish 2048 (< stream 5's 2524).
		// - If forced marker1 had advanced virtualTime to 3072, stream 8 would get 4096 (> stream 5's 2524).
		pq.pushMessage(makeMsg(8, 1024))

		// Remembered stream 3 (4096B, finish 1536) gets the first opening at overlap 0 (vt resumes to 1536),
		// then stream 3 frag 1 (finish 2048, sid 3 < sid 8), then stream 8 (finish 2048, fits alongside stream 3:
		// 4096+1024 <= 6144) MUST precede stream 5 (finish 2524).
		assert.Equal(t, uint16(3), step().streamIdentifier)
		assert.Equal(t, uint16(3), step().streamIdentifier)
		assert.Equal(t, uint16(8), step().streamIdentifier)
		assert.Equal(t, uint16(5), step().streamIdentifier)

		// Drain remaining chunks cleanly.
		for pq.peek() != nil {
			_ = step()
		}
		assert.Zero(t, pq.size())
	})
}

type inspectingCustomScheduler struct {
	InterleavingStreamScheduler
	pushed []StreamSchedulerChunk
	resets int
}

func (s *inspectingCustomScheduler) Reset() {
	s.resets++
	s.InterleavingStreamScheduler.Reset()
}

func (s *inspectingCustomScheduler) Push(chunk StreamSchedulerChunk) {
	s.pushed = append(s.pushed, chunk)
	s.InterleavingStreamScheduler.Push(chunk)
}

func makeCustomTestMessage(sid uint16, fragSizes ...int) []*chunkPayloadData {
	chunks := make([]*chunkPayloadData, 0, len(fragSizes))
	var head *chunkPayloadData
	for i, sz := range fragSizes {
		c := &chunkPayloadData{
			streamIdentifier:  sid,
			beginningFragment: i == 0,
			endingFragment:    i == len(fragSizes)-1,
			userData:          make([]byte, sz),
			head:              head,
		}
		if head == nil {
			head = c
			head._unsentFragments = len(fragSizes)
		}
		chunks = append(chunks, c)
	}

	return chunks
}

func TestOpaqueCustomSchedulerAdmissionUnit(t *testing.T) {
	t.Run("reserves full length on visibility grant, blocks bypass, and releases only on allInflight", func(t *testing.T) {
		spy := &inspectingCustomScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		pq := newPendingQueue(func() InterleavingStreamScheduler { return spy })
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(400)

		// Push M1 (200 = 100+100) on stream 1: fits -> exposed & reserved (200).
		m1 := makeCustomTestMessage(1, 100, 100)
		pq.pushMessage(m1)
		require.Len(t, spy.pushed, 2)

		// Push M2 (300 = 150+150) on stream 2: cannot fit alongside M1 (200+300>400) -> hidden (oldest blocked head).
		m2 := makeCustomTestMessage(2, 150, 150)
		pq.pushMessage(m2)
		assert.Len(t, spy.pushed, 2, "capacity-blocked message must not be exposed")

		// Push small M3 (100) on stream 3: would fit alongside M1 alone, but must NOT bypass older blocked M2!
		m3 := makeCustomTestMessage(3, 100)
		pq.pushMessage(m3)
		assert.Len(t, spy.pushed, 2, "small arrival must not bypass oldest capacity-blocked head")

		// Queue totals count both exposed and hidden chunks/bytes once.
		assert.Equal(t, 5, pq.size())
		assert.Equal(t, 600, pq.getNumBytes())

		ledger := newOutboundTSNLedger(100)

		// Assign M1's ending fragment first (LIFO pops m1[1]): allInflight is still false -> M2 stays hidden.
		c0 := pq.peek()
		require.Same(t, m1[1], c0)
		require.NoError(t, pq.pop(c0))
		ledger.assign(c0)
		pq.onAssigned(c0)
		assert.Len(t, spy.pushed, 2, "early ending fragment must not release reservation or expose blocked head")

		// Assign M1's remaining fragment (m1[0]): allInflight becomes true -> M2 (300) AND fitting M3 (100) exposed!
		c1 := pq.peek()
		require.Same(t, m1[0], c1)
		require.NoError(t, pq.pop(c1))
		ledger.assign(c1)
		pq.onAssigned(c1)
		require.Len(t, spy.pushed, 5, "releasing M1 must promote M2 (300) and then fitting M3 (100)")
		assert.Same(t, m2[0], spy.pushed[2])
		assert.Same(t, m2[1], spy.pushed[3])
		assert.Same(t, m3[0], spy.pushed[4])

		// Drain remaining chunks via LIFO (m3[0], m2[1], m2[0]).
		for _, want := range []*chunkPayloadData{m3[0], m2[1], m2[0]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}
		assert.Zero(t, pq.size())
		assert.Zero(t, pq.getNumBytes())
		assert.Nil(t, pq.peek())
	})

	t.Run("reset marker waits for earlier DATA on same stream but exposes immediately under other streams' pressure", func(t *testing.T) {
		spy := &inspectingCustomScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		pq := newPendingQueue(func() InterleavingStreamScheduler { return spy })
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(400)

		// Stream 1: 300 (exposed). Stream 2: 300 (capacity-blocked). Stream 3: marker only (zero cost).
		m1 := makeCustomTestMessage(1, 150, 150)
		m2 := makeCustomTestMessage(2, 150, 150)
		marker1 := &chunkPayloadData{streamIdentifier: 1, beginningFragment: true, endingFragment: true}
		marker3 := &chunkPayloadData{streamIdentifier: 3, beginningFragment: true, endingFragment: true}

		pq.pushMessage(m1)
		pq.pushResetMarker(marker1)
		pq.pushMessage(m2)
		pq.pushResetMarker(marker3)

		// marker1 must stay hidden behind m1; m2 is blocked; marker3 has no earlier DATA so it IS exposed!
		require.Len(t, spy.pushed, 3)
		assert.Same(t, m1[0], spy.pushed[0])
		assert.Same(t, m1[1], spy.pushed[1])
		assert.Same(t, marker3, spy.pushed[2])
		assert.Equal(t, 6, pq.size())
		assert.Equal(t, 600, pq.getNumBytes())

		// Pop marker3 first (LIFO).
		require.Same(t, marker3, pq.peek())
		require.NoError(t, pq.pop(marker3))

		// Assign m1's two fragments -> marker1 must be exposed once both are assigned, alongside m2.
		ledger := newOutboundTSNLedger(200)
		c0 := pq.peek()
		require.Same(t, m1[1], c0)
		require.NoError(t, pq.pop(c0))
		ledger.assign(c0)
		pq.onAssigned(c0)
		assert.Len(t, spy.pushed, 3, "marker1 must stay hidden until all earlier DATA on stream 1 are assigned")

		c1 := pq.peek()
		require.Same(t, m1[0], c1)
		require.NoError(t, pq.pop(c1))
		ledger.assign(c1)
		pq.onAssigned(c1)
		require.Len(t, spy.pushed, 6, "marker1 and m2 must both be exposed once m1 finishes assignment")
		promoted := spy.pushed[3:]
		assert.Contains(t, promoted, StreamSchedulerChunk(marker1))
		assert.Contains(t, promoted, StreamSchedulerChunk(m2[0]))
		assert.Contains(t, promoted, StreamSchedulerChunk(m2[1]))
		var idxM20, idxM21 int
		for i, c := range promoted {
			if c == StreamSchedulerChunk(m2[0]) {
				idxM20 = i
			}
			if c == StreamSchedulerChunk(m2[1]) {
				idxM21 = i
			}
		}
		assert.Less(t, idxM20, idxM21, "m2 fragments must be exposed in original order")
	})

	t.Run("onStreamReleased exposes hidden reset marker while unrelated stream holds capacity and blocks another", func(t *testing.T) {
		// Use a FIFO wrapper (wrapping roundRobinPendingQueuePolicy makes it opaque
		// and serves stream 1 first, then stream 2, etc.).
		spy := &inspectingCustomScheduler{InterleavingStreamScheduler: newRoundRobinPendingQueuePolicy()}
		pq := newPendingQueue(func() InterleavingStreamScheduler { return spy })
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(400)

		// Stream 1: 150 (exposed) + hidden marker1.
		// Stream 2: 250 (exposed; activeOverlap = 400).
		// Stream 3: 300 (capacity-blocked; still blocked after stream 1 finishes because 250+300 > 400).
		m1 := makeCustomTestMessage(1, 100, 50)
		m2 := makeCustomTestMessage(2, 150, 100)
		m3 := makeCustomTestMessage(3, 150, 150)
		marker1 := &chunkPayloadData{streamIdentifier: 1, beginningFragment: true, endingFragment: true}

		pq.pushMessage(m1)
		pq.pushResetMarker(marker1)
		pq.pushMessage(m2)
		pq.pushMessage(m3)
		require.Len(t, spy.pushed, 4, "m1 and m2 exposed; marker1 and m3 hidden")

		ledger := newOutboundTSNLedger(300)
		// Assign m1[0], m2[0], then m1[1] so m1 finishes while m2 still has m2[1] unassigned (holding 250)
		// and m3 (300) remains capacity-blocked (250+300 > 400).
		for _, want := range []*chunkPayloadData{m1[0], m2[0], m1[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}

		// marker1 MUST now be exposed even though m2 still holds 250 and m3 remains capacity-blocked!
		require.Len(t, spy.pushed, 5)
		assert.Same(t, marker1, spy.pushed[4])
		// Finish m2[1] -> m3 becomes exposed.
		for _, want := range []*chunkPayloadData{m2[1], marker1, m3[0], m3[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			if !got.isResetMarker() {
				ledger.assign(got)
				pq.onAssigned(got)
			}
		}
		assert.Zero(t, pq.size())
	})

	t.Run("reset marker behind capacity-blocked hidden DATA stays hidden until that DATA finishes assignment", func(t *testing.T) {
		spy := &inspectingCustomScheduler{InterleavingStreamScheduler: newRoundRobinPendingQueuePolicy()}
		pq := newPendingQueue(func() InterleavingStreamScheduler { return spy })
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(400)

		// Stream 1: 300 (exposed, active).
		// Stream 2: 300 (capacity-blocked, inactive: sq != nil && !isStreamActive(2)) + marker2.
		m1 := makeCustomTestMessage(1, 150, 150)
		m2 := makeCustomTestMessage(2, 150, 150)
		marker2 := &chunkPayloadData{streamIdentifier: 2, beginningFragment: true, endingFragment: true}

		pq.pushMessage(m1)
		pq.pushMessage(m2)
		pq.pushResetMarker(marker2)

		// marker2 MUST NOT overtake capacity-blocked m2!
		require.Len(t, spy.pushed, 2, "neither capacity-blocked m2 nor its following marker2 may be exposed")

		ledger := newOutboundTSNLedger(400)
		// Drain m1 -> exposes m2 ONLY (marker2 still hidden behind m2!).
		for _, want := range []*chunkPayloadData{m1[0], m1[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}
		require.Len(t, spy.pushed, 4, "m2 exposed once m1 finishes, while marker2 stays hidden behind m2")
		assert.Same(t, m2[0], spy.pushed[2])
		assert.Same(t, m2[1], spy.pushed[3])

		// Drain m2 -> exposes marker2 only after m2's final assignment.
		got0 := pq.peek()
		require.Same(t, m2[0], got0)
		require.NoError(t, pq.pop(got0))
		ledger.assign(got0)
		pq.onAssigned(got0)
		assert.Len(t, spy.pushed, 4, "marker2 must stay hidden while m2 still has unassigned fragments")

		got1 := pq.peek()
		require.Same(t, m2[1], got1)
		require.NoError(t, pq.pop(got1))
		ledger.assign(got1)
		pq.onAssigned(got1)
		require.Len(t, spy.pushed, 5)
		assert.Same(t, marker2, spy.pushed[4])
		require.Same(t, marker2, pq.peek())
		require.NoError(t, pq.pop(marker2))
		assert.Zero(t, pq.size())
	})

	t.Run("same-stream multi-message FIFO preserves order and does not bypass older capacity-blocked stream", func(t *testing.T) {
		spy := &inspectingCustomScheduler{InterleavingStreamScheduler: newRoundRobinPendingQueuePolicy()}
		pq := newPendingQueue(func() InterleavingStreamScheduler { return spy })
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(400)

		// Stream 1: M1a (200, exposed).
		// Stream 2: M2 (300, capacity-blocked at availableHead).
		// Stream 1: M1b (200, waiting in streamQueues[1]) and M1c (200, appended while sq != nil).
		m1a := makeCustomTestMessage(1, 100, 100)
		m2 := makeCustomTestMessage(2, 150, 150)
		m1b := makeCustomTestMessage(1, 100, 100)
		m1c := makeCustomTestMessage(1, 100, 100)

		pq.pushMessage(m1a)
		pq.pushMessage(m2)
		pq.pushMessage(m1b)
		pq.pushMessage(m1c)
		require.Len(t, spy.pushed, 2, "only m1a may be exposed initially")

		ledger := newOutboundTSNLedger(500)
		// Drain m1a -> stream 1's waiting M1b MUST enter the tail of available behind older blocked M2,
		// so M2 (300) takes the opening while M1b (200) and M1c (200) wait!
		for _, want := range []*chunkPayloadData{m1a[0], m1a[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}
		require.Len(t, spy.pushed, 4, "older blocked M2 must take the opening ahead of stream 1's M1b")
		assert.Same(t, m2[0], spy.pushed[2])
		assert.Same(t, m2[1], spy.pushed[3])

		// Drain M2 -> exposes M1b ONLY (M1c stays hidden behind M1b in FIFO order).
		for _, want := range []*chunkPayloadData{m2[0], m2[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}
		require.Len(t, spy.pushed, 6, "M1b exposed in FIFO order while M1c waits behind M1b")
		assert.Same(t, m1b[0], spy.pushed[4])
		assert.Same(t, m1b[1], spy.pushed[5])

		// Drain M1b -> exposes M1c.
		for _, want := range []*chunkPayloadData{m1b[0], m1b[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}
		require.Len(t, spy.pushed, 8)
		assert.Same(t, m1c[0], spy.pushed[6])
		assert.Same(t, m1c[1], spy.pushed[7])

		for _, want := range []*chunkPayloadData{m1c[0], m1c[1]} {
			got := pq.peek()
			require.Same(t, want, got)
			require.NoError(t, pq.pop(got))
			ledger.assign(got)
			pq.onAssigned(got)
		}
		assert.Zero(t, pq.size())
		assert.Zero(t, pq.getNumBytes())
	})

	t.Run("reset clears hidden waiting references and resets scheduler and admission", func(t *testing.T) {
		spy := &inspectingCustomScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
		pq := newPendingQueue(func() InterleavingStreamScheduler { return spy })
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(200)

		pq.pushMessage(makeCustomTestMessage(1, 200))
		pq.pushMessage(makeCustomTestMessage(2, 200)) // hidden
		pq.pushResetMarker(&chunkPayloadData{streamIdentifier: 1, beginningFragment: true, endingFragment: true})

		policy, ok := pq.policy.(*interleavingStreamSchedulerPolicy)
		require.True(t, ok)
		require.NotNil(t, policy.opaque)
		require.NotNil(t, policy.admission)
		assert.NotEmpty(t, policy.opaque.streamQueues)

		pq.reset()
		assert.Equal(t, 2, spy.resets)
		assert.Empty(t, policy.opaque.streamQueues)
		assert.Nil(t, policy.opaque.availableHead)
		assert.Nil(t, policy.opaque.availableTail)
		assert.Zero(t, policy.admission.activeOverlap)
		assert.Empty(t, policy.admission.activeByStream)
		assert.Zero(t, pq.size())
		assert.Zero(t, pq.getNumBytes())
	})
}
