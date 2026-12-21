// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIncomingInterleavingProgressWithinBound(t *testing.T) {
	const (
		capacity     = 6144
		fragmentSize = 1024
		messageSize  = 3 * fragmentSize
		sidA         = uint16(1)
		sidB         = uint16(3)
		ppiA         = PayloadTypeWebRTCBinary
		ppiB         = PayloadTypeWebRTCString
	)

	for _, tc := range []struct {
		name      string
		unordered bool
	}{
		{name: "ordered", unordered: false},
		{name: "unordered", unordered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newIncomingInterleavingAssociation(t, capacity, 100, false)

			msgA, fragsA := scriptedInterleavedMessage(sidA, 0, tc.unordered, ppiA, 0x10, 3, fragmentSize)
			msgB, fragsB := scriptedInterleavedMessage(sidB, 0, tc.unordered, ppiB, 0x70, 3, fragmentSize)

			steps := []struct {
				chunk      *chunkPayloadData
				tsn        uint32
				wantCredit uint32
			}{
				{chunk: fragsA[0], tsn: 100, wantCredit: 5120},
				{chunk: fragsB[0], tsn: 101, wantCredit: 4096},
				{chunk: fragsA[1], tsn: 102, wantCredit: 3072},
				{chunk: fragsB[1], tsn: 103, wantCredit: 2048},
				{chunk: fragsA[2], tsn: 104, wantCredit: 1024},
				{chunk: fragsB[2], tsn: 105, wantCredit: 0},
			}
			for _, step := range steps {
				step.chunk.tsn = step.tsn
				sack := deliverIncomingInterleavingSACK(t, assoc, step.chunk)
				require.Equal(t, step.tsn, sack.cumulativeTSNAck)
				require.Empty(t, sack.gapAckBlocks)
				require.Empty(t, sack.duplicateTSN)
				require.Equal(t, step.wantCredit, sack.advertisedReceiverWindowCredit)
			}

			streamA := acceptIncomingStream(t, assoc, sidA)
			streamB := acceptIncomingStream(t, assoc, sidB)

			// Short-buffer retry on ReadSCTP leaves A queued and credit unchanged.
			require.True(t, streamIsReadable(streamA))
			shortBuf := make([]byte, fragmentSize)
			n, ppi, err := streamA.ReadSCTP(shortBuf)
			require.ErrorIs(t, err, io.ErrShortBuffer)
			require.Equal(t, messageSize, n)
			require.Equal(t, PayloadTypeUnknown, ppi)
			require.Zero(t, associationReceiveCredit(assoc))

			require.True(t, streamIsReadable(streamA))
			fullA := make([]byte, n)
			n, ppi, err = streamA.ReadSCTP(fullA)
			require.NoError(t, err)
			require.Equal(t, messageSize, n)
			require.Equal(t, ppiA, ppi)
			require.Equal(t, msgA, fullA[:n])
			require.Equal(t, uint32(messageSize), associationReceiveCredit(assoc))

			// Short-buffer retry on Read leaves B queued, then ReadSCTP consumes B.
			require.True(t, streamIsReadable(streamB))
			n, err = streamB.Read(shortBuf)
			require.ErrorIs(t, err, io.ErrShortBuffer)
			require.Equal(t, messageSize, n)
			require.Equal(t, uint32(messageSize), associationReceiveCredit(assoc))

			require.True(t, streamIsReadable(streamB))
			fullB := make([]byte, n)
			n, ppi, err = streamB.ReadSCTP(fullB)
			require.NoError(t, err)
			require.Equal(t, messageSize, n)
			require.Equal(t, ppiB, ppi)
			require.Equal(t, msgB, fullB[:n])
			require.Equal(t, uint32(capacity), associationReceiveCredit(assoc))

			// Observe restored receive credit on the wire via a follow-up message.
			const followUpSize = 64
			followUp, followFrags := scriptedInterleavedMessage(sidA, 1, tc.unordered, ppiA, 0xC0, 1, followUpSize)
			followFrags[0].tsn = 106
			sack := deliverIncomingInterleavingSACK(t, assoc, followFrags[0])
			require.Equal(t, uint32(106), sack.cumulativeTSNAck)
			require.Empty(t, sack.gapAckBlocks)
			require.Equal(t, uint32(capacity-followUpSize), sack.advertisedReceiverWindowCredit)

			require.True(t, streamIsReadable(streamA))
			gotFollow := make([]byte, len(followUp))
			n, ppi, err = streamA.ReadSCTP(gotFollow)
			require.NoError(t, err)
			require.Equal(t, len(followUp), n)
			require.Equal(t, ppiA, ppi)
			require.Equal(t, followUp, gotFollow[:n])
			require.Equal(t, uint32(capacity), associationReceiveCredit(assoc))
		})
	}
}

func TestIncomingInterleavingPositiveCreditAdmitsLargerFragment(t *testing.T) {
	const (
		capacity     = 1536
		fragmentSize = 1024
		sid          = uint16(2)
		ppi          = PayloadTypeWebRTCBinary
	)

	assoc := newIncomingInterleavingAssociation(t, capacity, 100, false)
	wantMsg, frags := scriptedInterleavedMessage(sid, 0, false, ppi, 0x30, 2, fragmentSize)

	frags[0].tsn = 100
	sack := deliverIncomingInterleavingSACK(t, assoc, frags[0])
	require.Equal(t, uint32(100), sack.cumulativeTSNAck)
	require.Empty(t, sack.gapAckBlocks)
	require.Equal(t, uint32(512), sack.advertisedReceiverWindowCredit)

	// Remaining credit (512) is positive, so the 1,024-byte tail is admitted and clamps credit to 0.
	frags[1].tsn = 101
	sack = deliverIncomingInterleavingSACK(t, assoc, frags[1])
	require.Equal(t, uint32(101), sack.cumulativeTSNAck)
	require.Empty(t, sack.gapAckBlocks)
	require.Zero(t, sack.advertisedReceiverWindowCredit)

	stream := acceptIncomingStream(t, assoc, sid)
	require.True(t, streamIsReadable(stream))
	buf := make([]byte, len(wantMsg))
	n, gotPPI, err := stream.ReadSCTP(buf)
	require.NoError(t, err)
	require.Equal(t, len(wantMsg), n)
	require.Equal(t, ppi, gotPPI)
	require.Equal(t, wantMsg, buf[:n])
	require.Equal(t, uint32(capacity), associationReceiveCredit(assoc))

	// A duplicate elicits a SACK carrying the restored credit on the wire.
	dup := cloneScriptedPayloadChunk(frags[1])
	sack = deliverIncomingInterleavingSACK(t, assoc, dup)
	require.Equal(t, uint32(101), sack.cumulativeTSNAck)
	require.Equal(t, []uint32{101}, sack.duplicateTSN)
	require.Equal(t, uint32(capacity), sack.advertisedReceiverWindowCredit)
}

func TestIncomingInterleavingZeroCreditGapFillVsBeyondHighestHeld(t *testing.T) {
	const (
		capacity     = 4096
		fragmentSize = 1024
		sidA         = uint16(1)
		sidB         = uint16(3)
		ppiA         = PayloadTypeWebRTCBinary
		ppiB         = PayloadTypeWebRTCString
	)

	assoc := newIncomingInterleavingAssociation(t, capacity, 100, false)
	msgA, fragsA := scriptedInterleavedMessage(sidA, 0, false, ppiA, 0x20, 3, fragmentSize)
	msgB, fragsB := scriptedInterleavedMessage(sidB, 0, false, ppiB, 0x80, 3, fragmentSize)

	// Hold TSNs 101..104 up to full capacity while withholding TSN 100 as a hole.
	heldSteps := []struct {
		chunk      *chunkPayloadData
		tsn        uint32
		wantGapEnd uint16
		wantCredit uint32
	}{
		{chunk: fragsA[1], tsn: 101, wantGapEnd: 2, wantCredit: 3072},
		{chunk: fragsA[2], tsn: 102, wantGapEnd: 3, wantCredit: 2048},
		{chunk: fragsB[0], tsn: 103, wantGapEnd: 4, wantCredit: 1024},
		{chunk: fragsB[1], tsn: 104, wantGapEnd: 5, wantCredit: 0},
	}
	for _, step := range heldSteps {
		step.chunk.tsn = step.tsn
		sack := deliverIncomingInterleavingSACK(t, assoc, step.chunk)
		require.Equal(t, uint32(99), sack.cumulativeTSNAck)
		require.Equal(t, []gapAckBlock{{start: 2, end: step.wantGapEnd}}, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.Equal(t, step.wantCredit, sack.advertisedReceiverWindowCredit)
	}

	streamA := acceptIncomingStream(t, assoc, sidA)
	streamB := acceptIncomingStream(t, assoc, sidB)
	require.False(t, streamIsReadable(streamA))
	require.False(t, streamIsReadable(streamB))

	// At zero credit, a fresh TSN beyond the highest held TSN (105 > 104) is refused.
	fragsB[2].tsn = 105
	sack := deliverIncomingInterleavingSACK(t, assoc, cloneScriptedPayloadChunk(fragsB[2]))
	require.Equal(t, uint32(99), sack.cumulativeTSNAck)
	require.Equal(t, []gapAckBlock{{start: 2, end: 5}}, sack.gapAckBlocks)
	require.Empty(t, sack.duplicateTSN)
	require.Zero(t, sack.advertisedReceiverWindowCredit)
	require.Equal(t, 2*fragmentSize, streamA.getNumBytesInReassemblyQueue())
	require.Equal(t, 2*fragmentSize, streamB.getNumBytesInReassemblyQueue())
	require.False(t, streamIsReadable(streamB))
	requireStreamOpenNoReadErr(t, streamA)
	requireStreamOpenNoReadErr(t, streamB)

	// At zero credit, a fresh TSN filling the hole below the highest held TSN (100 < 104) is admitted.
	fragsA[0].tsn = 100
	sack = deliverIncomingInterleavingSACK(t, assoc, fragsA[0])
	require.Equal(t, uint32(104), sack.cumulativeTSNAck)
	require.Empty(t, sack.gapAckBlocks)
	require.Empty(t, sack.duplicateTSN)
	require.Zero(t, sack.advertisedReceiverWindowCredit)
	require.Equal(t, 3*fragmentSize, streamA.getNumBytesInReassemblyQueue())
	require.True(t, streamIsReadable(streamA))

	gotA := make([]byte, len(msgA))
	n, ppi, err := streamA.ReadSCTP(gotA)
	require.NoError(t, err)
	require.Equal(t, len(msgA), n)
	require.Equal(t, ppiA, ppi)
	require.Equal(t, msgA, gotA[:n])
	require.Equal(t, uint32(2*fragmentSize), associationReceiveCredit(assoc))

	// Retrying previously refused TSN 105 succeeds as a fresh TSN once reading A restores credit.
	sack = deliverIncomingInterleavingSACK(t, assoc, cloneScriptedPayloadChunk(fragsB[2]))
	require.Equal(t, uint32(105), sack.cumulativeTSNAck)
	require.Empty(t, sack.gapAckBlocks)
	require.Empty(t, sack.duplicateTSN)
	require.Equal(t, uint32(fragmentSize), sack.advertisedReceiverWindowCredit)
	require.True(t, streamIsReadable(streamB))

	gotB := make([]byte, len(msgB))
	n, ppi, err = streamB.ReadSCTP(gotB)
	require.NoError(t, err)
	require.Equal(t, len(msgB), n)
	require.Equal(t, ppiB, ppi)
	require.Equal(t, msgB, gotB[:n])
	require.Equal(t, uint32(capacity), associationReceiveCredit(assoc))
	requireStreamOpenNoReadErr(t, streamA)
	requireStreamOpenNoReadErr(t, streamB)

	sack = deliverIncomingInterleavingSACK(t, assoc, cloneScriptedPayloadChunk(fragsB[2]))
	require.Equal(t, uint32(105), sack.cumulativeTSNAck)
	require.Equal(t, []uint32{105}, sack.duplicateTSN)
	require.Equal(t, uint32(capacity), sack.advertisedReceiverWindowCredit)
}

func TestIncomingInterleavingCommonPrefixDivergentFutures(t *testing.T) {
	t.Run("repeated retry remains open without terminal failure", func(t *testing.T) {
		fx := driveInterleavedZeroCreditPrefix(t)

		// Another retry of A's TSN 104 is still refused as fresh without aborting or failing streams.
		sack := deliverIncomingInterleavingSACK(t, fx.assoc, cloneScriptedPayloadChunk(fx.fragsA[2]))
		require.Equal(t, uint32(103), sack.cumulativeTSNAck)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.Zero(t, sack.advertisedReceiverWindowCredit)
		require.Equal(t, established, fx.assoc.getState())
		require.False(t, associationWillSendAbort(fx.assoc))
		require.Equal(t, 2048, fx.streamA.getNumBytesInReassemblyQueue())
		require.Equal(t, 2048, fx.streamB.getNumBytesInReassemblyQueue())
		require.False(t, streamIsReadable(fx.streamA))
		require.False(t, streamIsReadable(fx.streamB))
		requireStreamOpenNoReadErr(t, fx.streamA)
		requireStreamOpenNoReadErr(t, fx.streamB)
	})

	t.Run("negotiated I-FORWARD-TSN skips A and lets B finish", func(t *testing.T) {
		fx := driveInterleavedZeroCreditPrefix(t)

		// Peer abandons A's incomplete MID 0 through TSN 104, freeing A's 2,048 retained bytes.
		sack := deliverIncomingInterleavingSACK(t, fx.assoc, &chunkIForwardTSN{
			newCumulativeTSN: 104,
			streams: []chunkIForwardTSNStream{
				{identifier: fx.sidA, unordered: false, messageIdentifier: 0},
			},
		})
		require.Equal(t, uint32(104), sack.cumulativeTSNAck)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.Equal(t, uint32(2048), sack.advertisedReceiverWindowCredit)
		require.Zero(t, fx.streamA.getNumBytesInReassemblyQueue())
		require.Equal(t, 2048, fx.streamB.getNumBytesInReassemblyQueue())

		// With credit restored to 2,048, B's final fragment (TSN 105) is admitted and completes B.
		fx.fragsB[2].tsn = 105
		sack = deliverIncomingInterleavingSACK(t, fx.assoc, fx.fragsB[2])
		require.Equal(t, uint32(105), sack.cumulativeTSNAck)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.Equal(t, uint32(1024), sack.advertisedReceiverWindowCredit)
		require.True(t, streamIsReadable(fx.streamB))

		gotB := make([]byte, len(fx.msgB))
		n, ppi, err := fx.streamB.ReadSCTP(gotB)
		require.NoError(t, err)
		require.Equal(t, len(fx.msgB), n)
		require.Equal(t, fx.ppiB, ppi)
		require.Equal(t, fx.msgB, gotB[:n])
		require.Zero(t, fx.streamB.getNumBytesInReassemblyQueue())
		require.Equal(t, uint32(4096), associationReceiveCredit(fx.assoc))

		// Stream A remains open and delivers ordered MID 1 after MID 0 was skipped.
		const nextASize = 64
		nextA, nextAFrags := scriptedInterleavedMessage(fx.sidA, 1, false, fx.ppiA, 0xE0, 1, nextASize)
		nextAFrags[0].tsn = 106
		sack = deliverIncomingInterleavingSACK(t, fx.assoc, nextAFrags[0])
		require.Equal(t, uint32(106), sack.cumulativeTSNAck)
		require.Equal(t, uint32(4096-nextASize), sack.advertisedReceiverWindowCredit)
		require.True(t, streamIsReadable(fx.streamA))

		gotNextA := make([]byte, len(nextA))
		n, ppi, err = fx.streamA.ReadSCTP(gotNextA)
		require.NoError(t, err)
		require.Equal(t, len(nextA), n)
		require.Equal(t, fx.ppiA, ppi)
		require.Equal(t, nextA, gotNextA[:n])
		require.Equal(t, uint32(4096), associationReceiveCredit(fx.assoc))
		requireStreamOpenNoReadErr(t, fx.streamA)
		requireStreamOpenNoReadErr(t, fx.streamB)
	})
}

type interleavedZeroCreditPrefix struct {
	assoc   *Association
	streamA *Stream
	streamB *Stream
	sidA    uint16
	sidB    uint16
	ppiA    PayloadProtocolIdentifier
	ppiB    PayloadProtocolIdentifier
	msgA    []byte
	msgB    []byte
	fragsA  []*chunkPayloadData
	fragsB  []*chunkPayloadData
}

func driveInterleavedZeroCreditPrefix(t *testing.T) interleavedZeroCreditPrefix {
	t.Helper()

	const (
		capacity     = 4096
		fragmentSize = 1024
		sidA         = uint16(1)
		sidB         = uint16(3)
		ppiA         = PayloadTypeWebRTCBinary
		ppiB         = PayloadTypeWebRTCString
	)

	assoc := newIncomingInterleavingAssociation(t, capacity, 100, true)
	msgA, fragsA := scriptedInterleavedMessage(sidA, 0, false, ppiA, 0x40, 3, fragmentSize)
	msgB, fragsB := scriptedInterleavedMessage(sidB, 0, false, ppiB, 0x90, 3, fragmentSize)

	prefix := []struct {
		chunk      *chunkPayloadData
		tsn        uint32
		wantCredit uint32
	}{
		{chunk: fragsA[0], tsn: 100, wantCredit: 3072},
		{chunk: fragsB[0], tsn: 101, wantCredit: 2048},
		{chunk: fragsA[1], tsn: 102, wantCredit: 1024},
		{chunk: fragsB[1], tsn: 103, wantCredit: 0},
	}
	for _, step := range prefix {
		step.chunk.tsn = step.tsn
		sack := deliverIncomingInterleavingSACK(t, assoc, step.chunk)
		require.Equal(t, step.tsn, sack.cumulativeTSNAck)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.Equal(t, step.wantCredit, sack.advertisedReceiverWindowCredit)
	}

	// Deliver A's third fragment (TSN 104) and retry it; both are refused at zero credit.
	fragsA[2].tsn = 104
	for range 2 {
		sack := deliverIncomingInterleavingSACK(t, assoc, cloneScriptedPayloadChunk(fragsA[2]))
		require.Equal(t, uint32(103), sack.cumulativeTSNAck)
		require.Empty(t, sack.gapAckBlocks)
		require.Empty(t, sack.duplicateTSN)
		require.Zero(t, sack.advertisedReceiverWindowCredit)
	}

	streamA := acceptIncomingStream(t, assoc, sidA)
	streamB := acceptIncomingStream(t, assoc, sidB)
	require.Equal(t, established, assoc.getState())
	require.False(t, associationWillSendAbort(assoc))
	require.Equal(t, 2*fragmentSize, streamA.getNumBytesInReassemblyQueue())
	require.Equal(t, 2*fragmentSize, streamB.getNumBytesInReassemblyQueue())
	require.False(t, streamIsReadable(streamA))
	require.False(t, streamIsReadable(streamB))
	requireStreamOpenNoReadErr(t, streamA)
	requireStreamOpenNoReadErr(t, streamB)

	return interleavedZeroCreditPrefix{
		assoc:   assoc,
		streamA: streamA,
		streamB: streamB,
		sidA:    sidA,
		sidB:    sidB,
		ppiA:    ppiA,
		ppiB:    ppiB,
		msgA:    msgA,
		msgB:    msgB,
		fragsA:  fragsA,
		fragsB:  fragsB,
	}
}

func newIncomingInterleavingAssociation(
	t *testing.T,
	receiveCapacity uint32,
	peerInitialTSN uint32,
	iForwardTSN bool,
) *Association {
	t.Helper()

	peer := defaultTestPeer()
	peer.initialTSN = peerInitialTSN
	peer.interleaving = true
	peer.iForwardTSN = iForwardTSN

	assoc := newEstablishedTestAssociation(t, testAssociationSetup{
		options: []AssociationOption{
			WithMaxReceiveBufferSize(receiveCapacity),
		},
	}, peer)
	assoc.ackMode = ackModeNoDelay
	require.True(t, assoc.useInterleaving)
	require.Equal(t, iForwardTSN, assoc.useIForwardTSN)
	require.Equal(t, receiveCapacity, assoc.maxReceiveBufferSize)

	return assoc
}

func scriptedInterleavedMessage(
	sid uint16,
	mid uint32,
	unordered bool,
	ppi PayloadProtocolIdentifier,
	seed byte,
	fragmentCount int,
	fragmentSize int,
) ([]byte, []*chunkPayloadData) {
	full := make([]byte, 0, fragmentCount*fragmentSize)
	chunks := make([]*chunkPayloadData, 0, fragmentCount)

	for i := range fragmentCount {
		part := make([]byte, fragmentSize)
		for j := range part {
			part[j] = byte((int(seed) + i*31 + j*7) & 0xff)
		}
		full = append(full, part...)

		c := &chunkPayloadData{
			iData:                  true,
			unordered:              unordered,
			beginningFragment:      i == 0,
			endingFragment:         i == fragmentCount-1,
			streamIdentifier:       sid,
			messageIdentifier:      mid,
			fragmentSequenceNumber: uint32(i),
			userData:               part,
		}
		if i == 0 {
			c.payloadType = ppi
		}
		chunks = append(chunks, c)
	}

	return full, chunks
}

func cloneScriptedPayloadChunk(src *chunkPayloadData) *chunkPayloadData {
	clone := *src
	clone.userData = append([]byte(nil), src.userData...)

	return &clone
}

func deliverIncomingInterleavingSACK(t *testing.T, assoc *Association, chunks ...chunk) *chunkSelectiveAck {
	t.Helper()

	raw, err := assoc.marshalPacket(peerPacket(assoc, chunks))
	require.NoError(t, err)
	require.NoError(t, assoc.handleInbound(raw))

	replies, keepRunning := assoc.gatherOutbound()
	require.True(t, keepRunning)
	require.Len(t, replies, 1, "expected exactly one SACK packet with no ABORT or ERROR")

	pkt := &packet{}
	require.NoError(t, pkt.unmarshal(true, replies[0]))
	require.Len(t, pkt.chunks, 1)

	sack, ok := pkt.chunks[0].(*chunkSelectiveAck)
	require.True(t, ok, "expected a SACK chunk")

	return sack
}

func acceptIncomingStream(t *testing.T, assoc *Association, wantSID uint16) *Stream {
	t.Helper()

	require.NotEmpty(t, assoc.acceptCh)
	stream, err := assoc.AcceptStream()
	require.NoError(t, err)
	require.Equal(t, wantSID, stream.StreamIdentifier())

	return stream
}

func streamIsReadable(s *Stream) bool {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.reassemblyQueue.isReadable()
}

func requireStreamOpenNoReadErr(t *testing.T, s *Stream) {
	t.Helper()

	s.lock.Lock()
	state := s.state
	readErr := s.readErr
	s.lock.Unlock()

	require.Equal(t, StreamStateOpen, state)
	require.NoError(t, readErr)
}

func associationReceiveCredit(a *Association) uint32 {
	a.lock.RLock()
	defer a.lock.RUnlock()

	return a.getMyReceiverWindowCredit()
}

func associationWillSendAbort(a *Association) bool {
	a.lock.RLock()
	defer a.lock.RUnlock()

	return a.willSendAbort
}
