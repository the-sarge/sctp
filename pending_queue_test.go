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

	t.Run("forced tail holds virtual time while preserving earned finish and zero-cost markers", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{1: 8, 2: 1})
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(4096)

		// Stream 2 (weight 1) starts a 4096-byte message (4x1024, finishes 1024..4096).
		// Stream 1 (weight 8) waits with a 1024-byte message (finish 128).
		// First give stream 2 an active start by queuing it alone, then push stream 1.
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

		// Stream 2 starts (finish 1024 -> virtualTime becomes 1024, overlap = 4096).
		c0 := step()
		assert.Equal(t, uint16(2), c0.streamIdentifier)

		// Stream 1 queues a 1024-byte message (start=1024, finish=1152); cannot fit alongside 4096.
		pq.pushMessage(makeMsg(1, 1024))
		// Stream 3 queues a zero-cost reset marker (start=1024, finish=1024); must run under pressure.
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

		// Stream 2's 3 remaining fragments are forced past waiting stream 1; virtualTime must stay 1024.
		for range 3 {
			c := step()
			assert.Equal(t, uint16(2), c.streamIdentifier)
		}

		// Stream 1 now fits; before popping it, push a second 1024-byte message on stream 1 and a
		// fresh 1024-byte message on idle stream 4 (weight 8). If virtualTime had jumped to 4096
		// on stream 2's forced tail, stream 4's finish would be 4096+128=4224 instead of 1024+128=1152,
		// and a fresh 1024-byte message on stream 2 (earned finish 4096) would beat stream 4!
		pq.pushMessage(makeMsg(2, 1024)) // stream 2 earned finish is 4096 -> finish 5120
		pq.pushMessage(makeMsg(4, 1024)) // idle stream 4 starts at held virtualTime (1024) -> finish 1152

		// Stream 1 (finish 1152, sid 1) goes first, then stream 4 (finish 1152, sid 4), then stream 2 (finish 5120).
		assert.Equal(t, uint16(1), step().streamIdentifier)
		assert.Equal(t, uint16(4), step().streamIdentifier)
		assert.Equal(t, uint16(2), step().streamIdentifier)
		assert.Nil(t, pq.peek())
	})

	t.Run("active completion evicts waiting follow-up from runnable heap and preserves ring order across wrap growth", func(t *testing.T) {
		pq := newPendingQueue(func() InterleavingStreamScheduler {
			return newWeightedFairQueueingPendingQueuePolicy(map[uint16]uint16{1: 4, 2: 1, 3: 1})
		})
		require.NoError(t, pq.setInterleaving(true))
		pq.setInterleavingCapacity(500)

		// Stream 1 (weight 4): M1 (200 = 100+100, finishes 25, 50) + 6 queued follow-up messages
		// to exercise both runnable-heap eviction and ring-buffer growth after head advances.
		pq.pushMessage(makeMsg(1, 100, 100))
		pq.pushMessage(makeMsg(1, 150, 150)) // waiting M2 (300)
		pq.pushMessage(makeMsg(2, 100, 100, 100))
		pq.pushMessage(makeMsg(3, 150, 150))

		ledger := newOutboundTSNLedger(300)
		step := func() *chunkPayloadData {
			c := pq.peek()
			require.NotNil(t, c)
			require.NoError(t, pq.pop(c))
			ledger.assign(c)
			pq.onAssigned(c)

			return c
		}

		// Start M1 on stream 1 (overlap 200) and finish M1 (overlap 0) -> stream 1 advances head > 0.
		assert.Equal(t, uint16(1), step().streamIdentifier)
		assert.Equal(t, uint16(1), step().streamIdentifier)

		// Now push 5 more messages on stream 1 while head == 1 so the ring buffer wraps and grows.
		for i := range 5 {
			msg := makeMsg(1, 100)
			msg[0].messageIdentifier = uint32(i + 2)
			pq.pushMessage(msg)
		}

		// Stream 1 starts M2 (300, finish 87.5 -> overlap 300).
		assert.Equal(t, uint16(1), step().streamIdentifier)
		// Stream 2 (300) cannot fit alongside M2 (300) at 500 -> M2 finishes (overlap 0), evicting stream 1 from runHeap.
		assert.Equal(t, uint16(1), step().streamIdentifier)

		// Drain the remaining 5 wrapped single-fragment messages on stream 1 in exact MID order 2..6
		// (weight 4 keeps their finishes 187.5..312.5 ahead of or interleaved cleanly with streams 2 and 3).
		var s1MIDs []uint32
		for pq.peek() != nil {
			c := step()
			if c.streamIdentifier == 1 {
				s1MIDs = append(s1MIDs, c.messageIdentifier)
			}
		}
		assert.Equal(t, []uint32{2, 3, 4, 5, 6}, s1MIDs)
		assert.Zero(t, pq.size())
	})
}
