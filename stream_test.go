// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"context"
	"sync"
	"testing"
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
		assert.NoError(t, err)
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
		assert.NoError(t, err)
		assert.Equal(t, 3, n, "should read the old complete MID")
		assert.Equal(t, orgPpi, ppi, "should preserve payload type")
		assert.Equal(t, "old", string(buf[:n]), "unexpected payload")
		assert.Equal(t, 9, stream.getNumBytesInReassemblyQueue(), "newer complete and incomplete MID bytes should remain")
		assert.True(t, stream.reassemblyQueue.isReadable(), "newer complete MID should stay readable")

		n, ppi, err = stream.ReadSCTP(buf)
		assert.NoError(t, err)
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

func TestStreamWriteSCTPRollsBackInterleavingMIDsOnSendError(t *testing.T) {
	testCases := []struct {
		name      string
		ppi       PayloadProtocolIdentifier
		unordered bool
		payload   []byte
	}{
		{name: "ordered", ppi: PayloadTypeWebRTCDCEP, payload: []byte("test")},
		{name: "unordered", ppi: PayloadTypeWebRTCBinary, unordered: true, payload: []byte("test")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestPacketizingStream(t, true, 1200)
			s.unordered = tc.unordered
			s.association.blockWrite = true
			s.association.writePending = true
			require.NoError(t, s.SetWriteDeadline(time.Now().Add(-time.Second)))

			n, err := s.WriteSCTP(tc.payload, tc.ppi)
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, 0, n, "failed write should not report sent bytes")
			assert.Equal(t, uint16(0), s.sequenceNumber)
			assert.Equal(t, uint32(0), s.nextOrderedMID)
			assert.Equal(t, uint32(0), s.nextUnorderedMID)
			assert.Equal(t, uint64(0), s.BufferedAmount())
		})
	}
}
