// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestStream(t *testing.T) *Stream {
	t.Helper()

	s := &Stream{
		reassemblyQueue: newReassemblyQueue(0, 0),
		log:             logging.NewDefaultLoggerFactory().NewLogger("sctp-test"),
	}
	s.readNotifier = sync.NewCond(&s.lock)

	return s
}

func newTestPacketizingStream(t *testing.T, useInterleaving bool, maxPayloadSize uint32) *Stream {
	t.Helper()

	logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
	assoc := &Association{
		useInterleaving:         useInterleaving,
		maxPayloadSize:          maxPayloadSize,
		state:                   established,
		myMaxNumOutboundStreams: 2,
		log:                     logger,
		streams:                 map[uint16]*Stream{},
	}
	assoc.SetMaxMessageSize(1024)

	return assoc.createStream(1, false)
}

func TestSessionBufferedAmount(t *testing.T) {
	t.Run("bufferedAmount", func(t *testing.T) {
		s := &Stream{
			log: logging.NewDefaultLoggerFactory().NewLogger("sctp-test"),
		}

		assert.Equal(t, uint64(0), s.BufferedAmount())
		assert.Equal(t, uint64(0), s.BufferedAmountLowThreshold())

		s.bufferedAmount = 8192
		s.SetBufferedAmountLowThreshold(2048)
		assert.Equal(t, uint64(8192), s.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, uint64(2048), s.BufferedAmountLowThreshold(), "unexpected threshold")
	})

	t.Run("OnBufferedAmountLow", func(t *testing.T) {
		stream := &Stream{
			log: logging.NewDefaultLoggerFactory().NewLogger("sctp-test"),
		}

		stream.bufferedAmount = 4096
		stream.SetBufferedAmountLowThreshold(2048)

		nCbs := 0

		stream.OnBufferedAmountLow(func() {
			nCbs++
		})

		// Negative value should be ignored (by design)
		stream.onBufferReleased(-32) // bufferedAmount = 3072
		assert.Equal(t, uint64(4096), stream.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, 0, nCbs, "callback count mismatch")

		// Above to above, no callback
		stream.onBufferReleased(1024) // bufferedAmount = 3072
		assert.Equal(t, uint64(3072), stream.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, 0, nCbs, "callback count mismatch")

		// Above to equal, callback should be made
		stream.onBufferReleased(1024) // bufferedAmount = 2048
		assert.Equal(t, uint64(2048), stream.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, 1, nCbs, "callback count mismatch")

		// Eaual to below, no callback
		stream.onBufferReleased(1024) // bufferedAmount = 1024
		assert.Equal(t, uint64(1024), stream.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, 1, nCbs, "callback count mismatch")

		// Blow to below, no callback
		stream.onBufferReleased(1024) // bufferedAmount = 0
		assert.Equal(t, uint64(0), stream.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, 1, nCbs, "callback count mismatch")

		// Capped at 0, no callback
		stream.onBufferReleased(1024) // bufferedAmount = 0
		assert.Equal(t, uint64(0), stream.BufferedAmount(), "unexpected bufferedAmount")
		assert.Equal(t, 1, nCbs, "callback count mismatch")
	})
}

func TestStreamHandleForwardTSNForMID(t *testing.T) {
	t.Run("ordered MID forward makes next complete message readable", func(t *testing.T) {
		stream := newTestStream(t)
		orgPpi := PayloadTypeWebRTCBinary

		complete := stream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			messageIdentifier: 0,
			beginningFragment: true,
			tsn:               10,
			streamIdentifier:  0,
			payloadType:       orgPpi,
			userData:          []byte("DROP"),
		})
		assert.False(t, complete, "MID 0 should remain incomplete")

		complete = stream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			messageIdentifier: 1,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               11,
			streamIdentifier:  0,
			payloadType:       orgPpi,
			userData:          []byte("OK"),
		})
		assert.True(t, complete, "MID 1 should be complete")
		assert.False(t, stream.reassemblyQueue.isReadable(), "MID 1 should be blocked by missing MID 0")

		stream.handleForwardTSNForOrderedMID(0)

		assert.True(t, stream.reassemblyQueue.isReadable(), "forwarded MID should expose the next complete message")

		buf := make([]byte, 4)
		n, ppi, err := stream.ReadSCTP(buf)
		require.NoError(t, err)
		assert.Equal(t, 2, n, "should read the kept MID")
		assert.Equal(t, orgPpi, ppi, "should preserve payload type")
		assert.Equal(t, "OK", string(buf[:n]), "unexpected payload")
		assert.Equal(t, uint32(2), stream.reassemblyQueue.nextMID, "next MID should stay advanced after read")
		assert.Equal(t, 0, stream.getNumBytesInReassemblyQueue(), "queue should be empty after read")
	})

	t.Run("unordered MID forward keeps complete data and drops old incomplete message", func(t *testing.T) {
		stream := newTestStream(t)
		orgPpi := PayloadTypeWebRTCBinary

		complete := stream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 1,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               10,
			streamIdentifier:  0,
			payloadType:       orgPpi,
			userData:          []byte("old"),
		})
		assert.True(t, complete, "MID 1 should be complete")

		complete = stream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 2,
			beginningFragment: true,
			tsn:               11,
			streamIdentifier:  0,
			payloadType:       orgPpi,
			userData:          []byte("drop"),
		})
		assert.False(t, complete, "MID 2 should remain incomplete")

		complete = stream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 4,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               12,
			streamIdentifier:  0,
			payloadType:       orgPpi,
			userData:          []byte("keep"),
		})
		assert.True(t, complete, "MID 4 should be complete")

		complete = stream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 5,
			beginningFragment: true,
			tsn:               13,
			streamIdentifier:  0,
			payloadType:       orgPpi,
			userData:          []byte("later"),
		})
		assert.False(t, complete, "MID 5 should remain incomplete")

		stream.handleForwardTSNForUnorderedMID(2)

		if assert.Len(t, stream.reassemblyQueue.unorderedMID, 2, "complete MIDs should remain queued") {
			assert.Equal(t, uint32(1), stream.reassemblyQueue.unorderedMID[0].mid, "unexpected first queued MID")
			assert.Equal(t, uint32(4), stream.reassemblyQueue.unorderedMID[1].mid, "unexpected second queued MID")
		}
		if assert.Len(t, stream.reassemblyQueue.unorderedMIDMap, 1, "only newer incomplete MID should remain mapped") {
			_, ok := stream.reassemblyQueue.unorderedMIDMap[5]
			assert.True(t, ok, "MID 5 should remain mapped")
		}
		assert.Equal(t, 12, stream.getNumBytesInReassemblyQueue(), "only incomplete forwarded MID bytes should be removed")
		assert.True(t, stream.reassemblyQueue.isReadable(), "complete MID should stay readable")

		buf := make([]byte, 8)
		n, ppi, err := stream.ReadSCTP(buf)
		require.NoError(t, err)
		assert.Equal(t, 3, n, "should read the old complete MID")
		assert.Equal(t, orgPpi, ppi, "should preserve payload type")
		assert.Equal(t, "old", string(buf[:n]), "unexpected payload")
		assert.Equal(t, 9, stream.getNumBytesInReassemblyQueue(), "newer complete and incomplete MID bytes should remain")
		assert.True(t, stream.reassemblyQueue.isReadable(), "newer complete MID should stay readable")

		n, ppi, err = stream.ReadSCTP(buf)
		require.NoError(t, err)
		assert.Equal(t, 4, n, "should read the kept MID")
		assert.Equal(t, orgPpi, ppi, "should preserve payload type")
		assert.Equal(t, "keep", string(buf[:n]), "unexpected payload")
		assert.Equal(t, 5, stream.getNumBytesInReassemblyQueue(), "only the remaining incomplete MID bytes should remain")
		assert.False(t, stream.reassemblyQueue.isReadable(), "only an incomplete MID should remain")
	})
}

func TestStreamNumberWrite(t *testing.T) {
	type writeSpec struct {
		payload      []byte
		ppi          PayloadProtocolIdentifier
		wantChunks   int
		wantUnorder  bool
		flipAfterPkt *bool
		wantSSN      uint16
		wantMID      uint32
		wantSeqNum   uint16
		wantOrdMID   uint32
		wantUnordMID uint32
	}

	boolPtr := func(v bool) *bool { return &v }

	testCases := []struct {
		name             string
		useInterleaving  bool
		initialUnordered bool
		writes           []writeSpec
	}{
		{
			name:             "DATA ordered",
			useInterleaving:  false,
			initialUnordered: false,
			writes: []writeSpec{
				{
					payload:      []byte("abcdef"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   2,
					wantUnorder:  false,
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   1,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("xy"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   1,
					wantUnorder:  false,
					wantSSN:      1,
					wantMID:      0,
					wantSeqNum:   2,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
			},
		},
		{
			name:             "DATA unordered and DCEP",
			useInterleaving:  false,
			initialUnordered: true,
			writes: []writeSpec{
				{
					payload:      []byte("hi"),
					ppi:          PayloadTypeWebRTCDCEP,
					wantChunks:   1,
					wantUnorder:  false,
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   1,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("abcdef"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   2,
					wantUnorder:  true,
					wantSSN:      1,
					wantMID:      0,
					wantSeqNum:   1,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("xy"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   1,
					wantUnorder:  true,
					wantSSN:      1,
					wantMID:      0,
					wantSeqNum:   1,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("ok"),
					ppi:          PayloadTypeWebRTCDCEP,
					wantChunks:   1,
					wantUnorder:  false,
					wantSSN:      1,
					wantMID:      0,
					wantSeqNum:   2,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
			},
		},
		{
			name:             "I-DATA ordered",
			useInterleaving:  true,
			initialUnordered: false,
			writes: []writeSpec{
				{
					payload:      []byte("abcdef"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   2,
					wantUnorder:  false,
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   0,
					wantOrdMID:   1,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("xy"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   1,
					wantUnorder:  false,
					wantSSN:      1,
					wantMID:      1,
					wantSeqNum:   0,
					wantOrdMID:   2,
					wantUnordMID: 0,
				},
			},
		},
		{
			name:             "I-DATA unordered and DCEP",
			useInterleaving:  true,
			initialUnordered: true,
			writes: []writeSpec{
				{
					payload:      []byte("abcdef"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   2,
					wantUnorder:  true,
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   0,
					wantOrdMID:   0,
					wantUnordMID: 1,
				},
				{
					payload:      []byte("xy"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   1,
					wantUnorder:  true,
					wantSSN:      1,
					wantMID:      1,
					wantSeqNum:   0,
					wantOrdMID:   0,
					wantUnordMID: 2,
				},
				{
					payload:      []byte("hi"),
					ppi:          PayloadTypeWebRTCDCEP,
					wantChunks:   1,
					wantUnorder:  false,
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   0,
					wantOrdMID:   1,
					wantUnordMID: 2,
				},
				{
					payload:      []byte("ok"),
					ppi:          PayloadTypeWebRTCDCEP,
					wantChunks:   1,
					wantUnorder:  false,
					wantSSN:      1,
					wantMID:      1,
					wantSeqNum:   0,
					wantOrdMID:   2,
					wantUnordMID: 2,
				},
			},
		},
		{
			name:             "DATA recorded flag survives unordered flip before numbering",
			useInterleaving:  false,
			initialUnordered: false,
			writes: []writeSpec{
				{
					payload:      []byte("dcep"),
					ppi:          PayloadTypeWebRTCDCEP,
					wantChunks:   2,
					wantUnorder:  false,
					flipAfterPkt: boolPtr(true),
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   1,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("bin"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   1,
					wantUnorder:  true,
					flipAfterPkt: boolPtr(false),
					wantSSN:      1,
					wantMID:      0,
					wantSeqNum:   1,
					wantOrdMID:   0,
					wantUnordMID: 0,
				},
			},
		},
		{
			name:             "I-DATA recorded flag survives unordered flip before numbering",
			useInterleaving:  true,
			initialUnordered: false,
			writes: []writeSpec{
				{
					payload:      []byte("dcep"),
					ppi:          PayloadTypeWebRTCDCEP,
					wantChunks:   2,
					wantUnorder:  false,
					flipAfterPkt: boolPtr(true),
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   0,
					wantOrdMID:   1,
					wantUnordMID: 0,
				},
				{
					payload:      []byte("bin"),
					ppi:          PayloadTypeWebRTCBinary,
					wantChunks:   1,
					wantUnorder:  true,
					flipAfterPkt: boolPtr(false),
					wantSSN:      0,
					wantMID:      0,
					wantSeqNum:   0,
					wantOrdMID:   1,
					wantUnordMID: 1,
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stream := newTestPacketizingStream(t, tc.useInterleaving, 3)
			stream.SetReliabilityParams(tc.initialUnordered, ReliabilityTypeReliable, 0)

			stream.numberWrite(nil)
			assert.Equal(t, uint16(0), stream.sequenceNumber)
			assert.Equal(t, uint32(0), stream.nextOrderedMID)
			assert.Equal(t, uint32(0), stream.nextUnorderedMID)

			for _, write := range tc.writes {
				prevSeq := stream.sequenceNumber
				prevOrdMID := stream.nextOrderedMID
				prevUnordMID := stream.nextUnorderedMID

				chunks, _, err := stream.packetize(write.payload, write.ppi)
				require.NoError(t, err)
				require.Len(t, chunks, write.wantChunks)

				// packetize must leave chunks unnumbered and stream cursors unchanged.
				assert.Equal(t, prevSeq, stream.sequenceNumber)
				assert.Equal(t, prevOrdMID, stream.nextOrderedMID)
				assert.Equal(t, prevUnordMID, stream.nextUnorderedMID)
				for i, chunk := range chunks {
					assert.Equal(t, tc.useInterleaving, chunk.iData)
					assert.Equal(t, write.wantUnorder, chunk.unordered)
					assert.Equal(t, i == 0, chunk.beginningFragment)
					assert.Equal(t, i == len(chunks)-1, chunk.endingFragment)
					assert.Equal(t, uint32(i), chunk.fragmentSequenceNumber)
					assert.Equal(t, uint16(0), chunk.streamSequenceNumber)
					assert.Equal(t, uint32(0), chunk.messageIdentifier)
				}

				if write.flipAfterPkt != nil {
					stream.SetReliabilityParams(*write.flipAfterPkt, ReliabilityTypeReliable, 0)
				}

				stream.numberWrite(chunks)

				for _, chunk := range chunks {
					assert.Equal(t, tc.useInterleaving, chunk.iData)
					assert.Equal(t, write.wantUnorder, chunk.unordered)
					assert.Equal(t, write.wantSSN, chunk.streamSequenceNumber)
					assert.Equal(t, write.wantMID, chunk.messageIdentifier)
				}
				assert.Equal(t, write.wantSeqNum, stream.sequenceNumber)
				assert.Equal(t, write.wantOrdMID, stream.nextOrderedMID)
				assert.Equal(t, write.wantUnordMID, stream.nextUnorderedMID)
			}
		})
	}
}

type streamReadWaitLocker struct {
	sync.Locker
	once    sync.Once
	waiting chan struct{}
}

func (l *streamReadWaitLocker) Unlock() {
	l.Locker.Unlock()
	l.once.Do(func() { close(l.waiting) })
}

func newTestRestartAssociation(t *testing.T, maxReassemblyQueueEntries uint32) *Association {
	t.Helper()

	logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
	assoc := &Association{
		useInterleaving:           false,
		maxPayloadSize:            1200,
		maxReassemblyQueueEntries: maxReassemblyQueueEntries,
		state:                     established,
		myMaxNumOutboundStreams:   4,
		log:                       logger,
		streams:                   map[uint16]*Stream{},
		pendingQueue:              newPendingQueue(nil),
		awakeWriteLoopCh:          make(chan struct{}, 1),
	}
	assoc.SetMaxMessageSize(1024)

	return assoc
}

func TestStreamRestartTo(t *testing.T) {
	t.Run("open stream retains handle and returns callback only on threshold crossing", func(t *testing.T) {
		const (
			streamID   uint16 = 3
			maxEntries uint32 = 7
		)
		assoc := newTestRestartAssociation(t, maxEntries)
		stream := newStream(
			assoc,
			streamID,
			1,
			maxEntries,
			4,
			9,
			assoc.log,
			"3:test",
		)
		assoc.restartGeneration = 1

		// Verify constructor seeded inbound sequence cursors and generation.
		assert.Equal(t, uint16(4), stream.reassemblyQueue.nextSSN)
		assert.Equal(t, uint32(9), stream.reassemblyQueue.nextMID)
		assert.Equal(t, maxEntries, stream.reassemblyQueue.maxEntries)
		assert.Equal(t, uint64(1), stream.associationGeneration)

		// Advance outbound state and reassembly queue through real stream methods.
		chunks, _, err := stream.packetize([]byte("payload"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.numberWrite(chunks)
		require.Positive(t, stream.BufferedAmount())
		require.Equal(t, uint16(1), stream.sequenceNumber)

		require.NoError(t, stream.handleData(&chunkPayloadData{
			streamIdentifier:     streamID,
			streamSequenceNumber: 4,
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  10,
			payloadType:          PayloadTypeWebRTCBinary,
			userData:             []byte("queued-in"),
		}))
		require.Positive(t, stream.getNumBytesInReassemblyQueue())

		callbackCalls := 0
		stream.SetBufferedAmountLowThreshold(uint64(len("payload") - 1))
		stream.OnBufferedAmountLow(func() {
			callbackCalls++
		})

		disposition, callback := stream.restartTo(2)
		assert.Equal(t, streamRestartRetain, disposition)
		assert.Equal(t, 0, callbackCalls, "restartTo must return callback rather than invoking it while locked")
		require.NotNil(t, callback)
		callback()
		assert.Equal(t, 1, callbackCalls)

		assert.Equal(t, StreamStateOpen, stream.State())
		assert.Equal(t, uint64(0), stream.BufferedAmount())
		assert.Equal(t, uint64(2), stream.associationGeneration)
		assert.Equal(t, uint16(0), stream.sequenceNumber)
		assert.Equal(t, uint32(0), stream.nextOrderedMID)
		assert.Equal(t, uint32(0), stream.nextUnorderedMID)
		assert.Equal(t, 0, stream.getNumBytesInReassemblyQueue())
		assert.Equal(t, uint16(0), stream.reassemblyQueue.nextSSN)
		assert.Equal(t, uint32(0), stream.reassemblyQueue.nextMID)
		assert.Equal(t, maxEntries, stream.reassemblyQueue.maxEntries)

		// Buffered amount at threshold does not cross; no callback returned.
		assoc.restartGeneration = 2
		_, _, err = stream.packetize([]byte("abc"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.SetBufferedAmountLowThreshold(uint64(len("abc")))

		disposition, callback = stream.restartTo(3)
		assert.Equal(t, streamRestartRetain, disposition)
		assert.Nil(t, callback)
		assert.Equal(t, uint64(0), stream.BufferedAmount())
		assert.Equal(t, uint64(3), stream.associationGeneration)

		// Zero buffered amount with zero threshold does not cross; no callback returned.
		stream.SetBufferedAmountLowThreshold(0)
		disposition, callback = stream.restartTo(4)
		assert.Equal(t, streamRestartRetain, disposition)
		assert.Nil(t, callback)
		assert.Equal(t, uint64(4), stream.associationGeneration)
	})

	t.Run("closing stream retires with EOF and wakes blocked reader", func(t *testing.T) {
		assoc := newTestRestartAssociation(t, 0)
		stream := assoc.createStream(1, false)
		require.NotNil(t, stream)

		_, _, err := stream.packetize([]byte("pending"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		callbackCalls := 0
		stream.SetBufferedAmountLowThreshold(0)
		stream.OnBufferedAmountLow(func() {
			callbackCalls++
		})

		require.NoError(t, stream.Close())
		require.Equal(t, StreamStateClosing, stream.State())

		readerWaiting := make(chan struct{})
		stream.readNotifier.L = &streamReadWaitLocker{Locker: &stream.lock, waiting: readerWaiting}

		readErrCh := make(chan error, 1)
		readDone := make(chan struct{})
		t.Cleanup(func() {
			stream.endReads(io.EOF)
			select {
			case <-readDone:
			case <-time.After(time.Second):
				assert.Fail(t, "blocked reader did not exit during cleanup")
			}
		})
		go func() {
			defer close(readDone)
			_, readErr := stream.Read(make([]byte, 16))
			readErrCh <- readErr
		}()

		select {
		case <-readerWaiting:
		case <-time.After(time.Second):
			require.FailNow(t, "reader did not block waiting for data")
		}

		disposition, callback := stream.restartTo(2)
		assert.Equal(t, streamRestartRetire, disposition)
		assert.Equal(t, StreamStateClosed, stream.State())
		assert.Equal(t, uint64(0), stream.BufferedAmount())
		assert.Equal(t, uint64(2), stream.associationGeneration)
		assert.Equal(t, 0, callbackCalls)
		require.NotNil(t, callback)
		callback()
		assert.Equal(t, 1, callbackCalls)

		select {
		case readErr := <-readErrCh:
			require.ErrorIs(t, readErr, io.EOF)
		case <-time.After(time.Second):
			require.FailNow(t, "blocked reader did not wake on restartTo")
		}
	})
}

func TestStreamSupersededReadDeadline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		clear   bool
		wantErr error
	}{
		{name: "replaced", wantErr: ErrReadDeadlineExceeded},
		{name: "cleared", clear: true, wantErr: io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stream := newTestStream(t)
				require.NoError(t, stream.SetReadDeadline(time.Now().Add(time.Second)))
				old := stream.readTimeoutCancel
				var next time.Time
				if !tc.clear {
					next = time.Now().Add(2 * time.Second)
				}
				require.NoError(t, stream.SetReadDeadline(next))

				// Model an old timer that fired before the change but only
				// acquired the stream lock after SetReadDeadline returned.
				stream.onReadDeadline(old)
				read := make(chan error, 1)
				go func() {
					_, err := stream.Read(nil)
					read <- err
				}()
				synctest.Wait()
				assert.Empty(t, read, "the superseded deadline ended the read")

				time.Sleep(2 * time.Second)
				synctest.Wait()
				stream.endReads(io.EOF)
				require.ErrorIs(t, <-read, tc.wantErr)
			})
		})
	}
}

func TestStreamEndReads(t *testing.T) {
	t.Run("terminates blocked reader with supplied error", func(t *testing.T) {
		logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
		stream := newStream(nil, 1, 0, 0, 0, 0, logger, "1:test")

		readerWaiting := make(chan struct{})
		stream.readNotifier.L = &streamReadWaitLocker{Locker: &stream.lock, waiting: readerWaiting}

		readErrCh := make(chan error, 1)
		readDone := make(chan struct{})
		t.Cleanup(func() {
			stream.onInboundStreamReset()
			select {
			case <-readDone:
			case <-time.After(time.Second):
				assert.Fail(t, "blocked reader did not exit during cleanup")
			}
		})
		go func() {
			defer close(readDone)
			_, readErr := stream.Read(make([]byte, 16))
			readErrCh <- readErr
		}()

		select {
		case <-readerWaiting:
		case <-time.After(time.Second):
			require.FailNow(t, "reader did not block waiting for data")
		}

		expectedErr := errors.New("transport closed")
		stream.endReads(expectedErr)

		select {
		case readErr := <-readErrCh:
			require.ErrorIs(t, readErr, expectedErr)
		case <-time.After(time.Second):
			require.FailNow(t, "blocked reader did not wake on endReads")
		}
	})

	t.Run("drains buffered data before returning terminal error", func(t *testing.T) {
		logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
		stream := newStream(nil, 1, 0, 0, 0, 0, logger, "1:test")

		require.NoError(t, stream.handleData(&chunkPayloadData{
			streamIdentifier:     1,
			streamSequenceNumber: 0,
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  1,
			payloadType:          PayloadTypeWebRTCBinary,
			userData:             []byte("buffered"),
		}))

		stream.endReads(io.EOF)

		buf := make([]byte, 16)
		n, ppi, err := stream.ReadSCTP(buf)
		require.NoError(t, err)
		assert.Equal(t, PayloadTypeWebRTCBinary, ppi)
		assert.Equal(t, "buffered", string(buf[:n]))

		_, _, err = stream.ReadSCTP(buf)
		assert.ErrorIs(t, err, io.EOF)
	})
}

func TestStreamRetransmissionLimitReached(t *testing.T) {
	testCases := []struct {
		name    string
		relType byte
		relVal  uint32
		ppi     PayloadProtocolIdentifier
		nSent   uint32
		want    bool
	}{
		{
			name:    "reliable policy never abandons",
			relType: ReliabilityTypeReliable,
			relVal:  0,
			ppi:     PayloadTypeWebRTCBinary,
			nSent:   5,
			want:    false,
		},
		{
			name:    "retransmission limit zero not exceeded before first send",
			relType: ReliabilityTypeRexmit,
			relVal:  0,
			ppi:     PayloadTypeWebRTCBinary,
			nSent:   0,
			want:    false,
		},
		{
			name:    "retransmission limit zero exceeded after first send",
			relType: ReliabilityTypeRexmit,
			relVal:  0,
			ppi:     PayloadTypeWebRTCBinary,
			nSent:   1,
			want:    true,
		},
		{
			name:    "retransmission limit not yet exceeded",
			relType: ReliabilityTypeRexmit,
			relVal:  2,
			ppi:     PayloadTypeWebRTCBinary,
			nSent:   2,
			want:    false,
		},
		{
			name:    "retransmission limit exceeded by nSent",
			relType: ReliabilityTypeRexmit,
			relVal:  2,
			ppi:     PayloadTypeWebRTCBinary,
			nSent:   3,
			want:    true,
		},
		{
			name:    "timed policy is always false here",
			relType: ReliabilityTypeTimed,
			relVal:  0,
			ppi:     PayloadTypeWebRTCBinary,
			nSent:   5,
			want:    false,
		},
		{
			name:    "DCEP is exempt from retransmission limit",
			relType: ReliabilityTypeRexmit,
			relVal:  0,
			ppi:     PayloadTypeWebRTCDCEP,
			nSent:   5,
			want:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
			stream := newStream(nil, 1, 0, 0, 0, 0, logger, "1:test")
			stream.SetReliabilityParams(false, tc.relType, tc.relVal)

			assert.Equal(t, tc.want, stream.retransmissionLimitReached(tc.ppi, tc.nSent))
		})
	}
}

func TestStreamMessageLifetimeExpired(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()

	testCases := []struct {
		name              string
		relType           byte
		relVal            uint32
		ppi               PayloadProtocolIdentifier
		lifetimeReference time.Time
		now               time.Time
		want              bool
	}{
		{
			name:              "reliable policy never expires",
			relType:           ReliabilityTypeReliable,
			relVal:            0,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: base,
			now:               base.Add(500 * time.Millisecond),
			want:              false,
		},
		{
			name:              "message lifetime below limit",
			relType:           ReliabilityTypeTimed,
			relVal:            100,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: base,
			now:               base.Add(99 * time.Millisecond),
			want:              false,
		},
		{
			name:              "message lifetime at limit",
			relType:           ReliabilityTypeTimed,
			relVal:            100,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: base,
			now:               base.Add(100 * time.Millisecond),
			want:              true,
		},
		{
			name:              "message lifetime above limit",
			relType:           ReliabilityTypeTimed,
			relVal:            100,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: base,
			now:               base.Add(150 * time.Millisecond),
			want:              true,
		},
		{
			name:              "0 ms timed limit expires immediately at reference",
			relType:           ReliabilityTypeTimed,
			relVal:            0,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: base,
			now:               base,
			want:              true,
		},
		{
			name:              "zero lifetime reference does not expire",
			relType:           ReliabilityTypeTimed,
			relVal:            0,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: time.Time{},
			now:               base,
			want:              false,
		},
		{
			name:              "retransmission-count policy is always false here",
			relType:           ReliabilityTypeRexmit,
			relVal:            0,
			ppi:               PayloadTypeWebRTCBinary,
			lifetimeReference: base,
			now:               base.Add(500 * time.Millisecond),
			want:              false,
		},
		{
			name:              "DCEP is exempt from timed abandonment",
			relType:           ReliabilityTypeTimed,
			relVal:            0,
			ppi:               PayloadTypeWebRTCDCEP,
			lifetimeReference: base,
			now:               base.Add(500 * time.Millisecond),
			want:              false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
			stream := newStream(nil, 1, 0, 0, 0, 0, logger, "1:test")
			stream.SetReliabilityParams(false, tc.relType, tc.relVal)

			assert.Equal(t, tc.want, stream.messageExpired(tc.ppi, tc.lifetimeReference, tc.now))
		})
	}
}
