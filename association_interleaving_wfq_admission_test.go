// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type wfqStreamSpec struct {
	sid    uint16
	weight uint16 // 0 means default weight (1)
	msgLen int
	depth  int
}

type wfqServiceRunResult struct {
	checkpoints   map[int]map[uint16]uint64
	measuredBytes map[uint16]uint64
	peakOverlap   uint64
	totalWritten  map[uint16]int
	totalRead     map[uint16]int
}

// buildTaggedPayload constructs a deterministic, unique payload of length n
// tagged with streamID and message sequence so every delivered message is
// verified for exact bytes and ordered identity without content reuse.
func buildTaggedPayload(sid uint16, seq uint32, n int) []byte {
	buf := make([]byte, n)
	fill := byte((uint32(sid)*31 + seq*17 + 1) & 0xff)
	for i := range buf {
		buf[i] = fill ^ byte(i)
	}
	if n >= 8 {
		binary.BigEndian.PutUint16(buf[0:2], sid)
		binary.BigEndian.PutUint32(buf[2:6], seq)
		binary.BigEndian.PutUint16(buf[6:8], uint16(n&0xffff))
	}

	return buf
}

func verifyTaggedPayload(t *testing.T, sid uint16, seq uint32, wantLen int, got []byte) {
	t.Helper()

	require.Len(t, got, wantLen, "payload length mismatch on sid=%d seq=%d", sid, seq)
	if wantLen >= 8 {
		require.Equal(t, sid, binary.BigEndian.Uint16(got[0:2]), "stream tag mismatch")
		require.Equal(t, seq, binary.BigEndian.Uint32(got[2:6]), "ordered sequence mismatch on sid=%d", sid)
		require.Equal(t, uint16(wantLen&0xffff), binary.BigEndian.Uint16(got[6:8]), "length tag mismatch")
	}
	fill := byte((uint32(sid)*31 + seq*17 + 1) & 0xff)
	start := 0
	if wantLen >= 8 {
		start = 8
	}
	for i := start; i < wantLen; i++ {
		if got[i] != fill^byte(i) {
			require.Failf(t, "payload byte mismatch", "sid=%d seq=%d offset=%d got=%#x want=%#x", sid, seq, i, got[i], fill^byte(i))
		}
	}
}

func runWFQSustainedServiceDriver(
	t *testing.T,
	mtu uint32,
	capacity uint32,
	specs []wfqStreamSpec,
	targetReads int,
	checkpointReads []int,
	useExplicitWeights bool,
) wfqServiceRunResult {
	t.Helper()

	var ilOpts []AssociationInterleavingOption
	if useExplicitWeights {
		ilOpts = append(ilOpts, WithInterleavingWeightedFairQueueingScheduler())
		for _, spec := range specs {
			if spec.weight != 0 {
				ilOpts = append(ilOpts, WithInterleavingWeightedFairQueueingWeight(spec.sid, spec.weight))
			}
		}
	}

	senderOpts := []AssociationOption{WithEnableInterleaving(true)}
	if len(ilOpts) > 0 {
		senderOpts = append(senderOpts, WithInterleavingOptions(ilOpts...))
	}

	senderPeer := testPeer{
		initiateTag:        0x22222222,
		initialTSN:         2000,
		receiveCredit:      capacity,
		numOutboundStreams: 65535,
		numInboundStreams:  65535,
		interleaving:       true,
	}
	receiverPeer := testPeer{
		initiateTag:        0x11111111,
		initialTSN:         1000,
		receiveCredit:      65536,
		numOutboundStreams: 65535,
		numInboundStreams:  65535,
		interleaving:       true,
	}

	sender := newEstablishedTestAssociation(t, testAssociationSetup{
		config: Config{
			MTU:                  mtu,
			MinCwnd:              65536,
			MaxReceiveBufferSize: 65536,
		},
		options:     senderOpts,
		localTag:    0x11111111,
		hasLocalTag: true,
		localTSN:    1000,
		hasLocalTSN: true,
	}, senderPeer)

	receiver := newEstablishedTestAssociation(t, testAssociationSetup{
		config: Config{
			MTU:                  mtu,
			MinCwnd:              65536,
			MaxReceiveBufferSize: capacity,
		},
		options:     []AssociationOption{WithEnableInterleaving(true)},
		localTag:    0x22222222,
		hasLocalTag: true,
		localTSN:    2000,
		hasLocalTSN: true,
	}, receiverPeer)

	txStreams := make(map[uint16]*Stream, len(specs))
	rxStreams := make(map[uint16]*Stream, len(specs))
	specBySID := make(map[uint16]wfqStreamSpec, len(specs))
	writtenSeq := make(map[uint16]uint32, len(specs))
	assignedComplete := make(map[uint16]int, len(specs))
	readCount := make(map[uint16]int, len(specs))
	measuredBytes := make(map[uint16]uint64, len(specs))

	type activeMsgProgress struct {
		seenBytes uint64
		totalLen  uint64
	}
	activeOverlap := map[[2]uint32]*activeMsgProgress{}
	msgLens := map[[2]uint32]uint64{}
	var (
		currentOverlap uint64
		peakOverlap    uint64
	)

	writeNext := func(spec wfqStreamSpec) {
		seq := writtenSeq[spec.sid]
		payload := buildTaggedPayload(spec.sid, seq, spec.msgLen)
		n, err := txStreams[spec.sid].WriteSCTP(payload, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.Equal(t, spec.msgLen, n)
		msgLens[[2]uint32{uint32(spec.sid), seq}] = uint64(spec.msgLen) //nolint:gosec // msgLen > 0
		writtenSeq[spec.sid] = seq + 1
	}

	for _, spec := range specs {
		s, err := sender.OpenStream(spec.sid, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		txStreams[spec.sid] = s
		specBySID[spec.sid] = spec
	}
	for _, spec := range specs {
		for range spec.depth {
			writeNext(spec)
		}
	}

	wantCheckpoints := make(map[int]bool, len(checkpointReads))
	for _, cp := range checkpointReads {
		wantCheckpoints[cp] = true
	}
	checkpoints := make(map[int]map[uint16]uint64, len(checkpointReads))

	maxMsgLen := 0
	for _, spec := range specs {
		if spec.msgLen > maxMsgLen {
			maxMsgLen = spec.msgLen
		}
	}
	readBuf := make([]byte, maxMsgLen)

	expectedTSN := uint32(1000)
	totalReads := 0
	step := 0

	for {
		sender.lock.RLock()
		pending := sender.pendingQueue.size()
		sender.lock.RUnlock()
		if pending == 0 {
			break
		}

		dataChunk := gatherOneIData(t, sender)
		require.True(t, dataChunk.isIData(), "expected negotiated I-DATA chunk")
		require.Equal(t, expectedTSN, dataChunk.tsn, "expected strictly monotonic original TSN assignment")
		expectedTSN++

		// Independently track message overlap in original assignment order.
		key := [2]uint32{uint32(dataChunk.streamIdentifier), dataChunk.messageIdentifier}
		totalLen, ok := msgLens[key]
		require.True(t, ok, "unknown message key sid=%d mid=%d", dataChunk.streamIdentifier, dataChunk.messageIdentifier)

		prog, started := activeOverlap[key]
		if !started {
			prog = &activeMsgProgress{totalLen: totalLen}
			activeOverlap[key] = prog
			currentOverlap += totalLen
			if currentOverlap > peakOverlap {
				peakOverlap = currentOverlap
			}
			require.LessOrEqual(
				t,
				currentOverlap,
				uint64(capacity),
				"message overlap %d exceeded capacity %d at tsn=%d sid=%d mid=%d",
				currentOverlap,
				capacity,
				dataChunk.tsn,
				dataChunk.streamIdentifier,
				dataChunk.messageIdentifier,
			)
		}
		prog.seenBytes += uint64(len(dataChunk.userData))
		require.LessOrEqual(t, prog.seenBytes, prog.totalLen)
		msgComplete := prog.seenBytes == prog.totalLen
		if msgComplete {
			delete(activeOverlap, key)
			currentOverlap -= totalLen
			delete(msgLens, key)
			assignedComplete[dataChunk.streamIdentifier]++
		}

		// Deliver the real negotiated I-DATA packet through marshal -> handleInbound.
		rawPkt, err := sender.createPacket([]chunk{dataChunk}).marshal(true)
		require.NoError(t, err)
		require.NoError(t, receiver.handleInbound(rawPkt))

		for len(receiver.acceptCh) > 0 {
			rxStream, err := receiver.AcceptStream()
			require.NoError(t, err)
			rxStreams[rxStream.StreamIdentifier()] = rxStream
		}

		if msgComplete {
			rxStream := rxStreams[dataChunk.streamIdentifier]
			require.NotNil(t, rxStream, "receiver stream %d must be open on completion", dataChunk.streamIdentifier)
			require.True(
				t,
				streamIsReadable(rxStream),
				"receiver stream %d unreadable after completing mid=%d tsn=%d",
				dataChunk.streamIdentifier,
				dataChunk.messageIdentifier,
				dataChunk.tsn,
			)
			n, ppi, err := rxStream.ReadSCTP(readBuf)
			require.NoError(t, err)
			require.Equal(t, PayloadTypeWebRTCBinary, ppi)

			spec := specBySID[dataChunk.streamIdentifier]
			seq := uint32(readCount[dataChunk.streamIdentifier]) //nolint:gosec // readCount is non-negative
			verifyTaggedPayload(t, dataChunk.streamIdentifier, seq, spec.msgLen, readBuf[:n])
			readCount[dataChunk.streamIdentifier]++
			totalReads++

			if totalReads <= targetReads {
				measuredBytes[dataChunk.streamIdentifier] += uint64(n) //nolint:gosec // n >= 0
				if wantCheckpoints[totalReads] {
					snap := make(map[uint16]uint64, len(specs))
					for sid, b := range measuredBytes {
						snap[sid] = b
					}
					checkpoints[totalReads] = snap
				}
			}
		}

		// Immediate acknowledgement from real receiver state.
		receiver.lock.Lock()
		cumTSN := receiver.peerLastTSN()
		arwnd := receiver.getMyReceiverWindowCredit()
		receiver.lock.Unlock()
		require.Equal(t, dataChunk.tsn, cumTSN, "receiver must admit every original TSN without stalling")
		ackCumulative(t, sender, cumTSN, arwnd)

		// While measuring jointly backlogged service, verify every stream still
		// has unsent work before refilling in alternating stream order.
		if totalReads < targetReads {
			for _, spec := range specs {
				unsent := int(writtenSeq[spec.sid]) - assignedComplete[spec.sid]
				require.Positive(
					t,
					unsent,
					"stream %d ran empty before refill at step=%d totalReads=%d",
					spec.sid,
					step,
					totalReads,
				)
			}
			for offset := range specs {
				spec := specs[(step+offset)%len(specs)]
				for int(writtenSeq[spec.sid])-assignedComplete[spec.sid] < spec.depth {
					writeNext(spec)
				}
			}
		}
		step++
	}

	// Verify full drain and that every written message was read with no leftovers.
	require.Empty(t, activeOverlap)
	require.Empty(t, msgLens)
	sender.lock.RLock()
	assert.Zero(t, sender.pendingQueue.size())
	assert.Zero(t, sender.pendingQueue.getNumBytes())
	assert.Zero(t, sender.outboundTSNLedger.retainedCount())
	sender.lock.RUnlock()

	receiver.lock.Lock()
	assert.Equal(t, capacity, receiver.getMyReceiverWindowCredit(), "receiver buffer must be fully drained")
	receiver.lock.Unlock()

	totalWritten := make(map[uint16]int, len(specs))
	for _, spec := range specs {
		totalWritten[spec.sid] = int(writtenSeq[spec.sid])
		assert.Equal(t, totalWritten[spec.sid], readCount[spec.sid], "all written messages on stream %d must be read", spec.sid)
	}

	return wfqServiceRunResult{
		checkpoints:   checkpoints,
		measuredBytes: measuredBytes,
		peakOverlap:   peakOverlap,
		totalWritten:  totalWritten,
		totalRead:     readCount,
	}
}

func TestInterleavingWFQAdmission_Equal3072Weights2To1At4096(t *testing.T) {
	// At B=4096, MTU 1056 (1024-byte fragments), equal 3072-byte messages,
	// weights 2:1 and depths 3 and 3 over 12,000 reads.
	// Heavier stream must receive two-thirds of delivered bytes without drift.
	res := runWFQSustainedServiceDriver(
		t,
		1056,
		4096,
		[]wfqStreamSpec{
			{sid: 1, weight: 2, msgLen: 3072, depth: 3},
			{sid: 2, weight: 1, msgLen: 3072, depth: 3},
		},
		12000,
		nil,
		true,
	)

	assert.LessOrEqual(t, res.peakOverlap, uint64(4096))
	total := res.measuredBytes[1] + res.measuredBytes[2]
	require.Equal(t, uint64(12000*3072), total)

	targetHeavy := float64(total) * (2.0 / 3.0)
	deviation := math.Abs(float64(res.measuredBytes[1]) - targetHeavy)
	assert.LessOrEqual(
		t,
		deviation,
		3072.0,
		"heavier stream bytes=%d target=%.1f total=%d (deviation %.1f exceeds one 3072-byte message)",
		res.measuredBytes[1],
		targetHeavy,
		total,
		deviation,
	)
}

func TestInterleavingWFQAdmission_Mixed1024Vs4096Weights8To1At4096(t *testing.T) {
	// At B=4096, MTU 1056, lengths 1024 (weight 8, depth 6) vs 4096 (weight 1, depth 3).
	// Reverse stream IDs as a tie control. Inspect 120, 1200 and 12000 reads in one run per order.
	// Expect message-scale deviation (within one 4096-byte message) with zero cumulative drift.
	for _, tc := range []struct {
		name     string
		heavySID uint16
		lightSID uint16
	}{
		{name: "heavy stream lower ID (1 vs 2)", heavySID: 1, lightSID: 2},
		{name: "reversed stream IDs (2 vs 1)", heavySID: 2, lightSID: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runWFQSustainedServiceDriver(
				t,
				1056,
				4096,
				[]wfqStreamSpec{
					{sid: tc.heavySID, weight: 8, msgLen: 1024, depth: 6},
					{sid: tc.lightSID, weight: 1, msgLen: 4096, depth: 3},
				},
				12000,
				[]int{120, 1200, 12000},
				true,
			)

			assert.LessOrEqual(t, res.peakOverlap, uint64(4096))
			for _, cp := range []int{120, 1200, 12000} {
				snap := res.checkpoints[cp]
				require.NotNil(t, snap, "missing checkpoint at %d reads", cp)
				total := snap[tc.heavySID] + snap[tc.lightSID]
				require.Positive(t, total)
				targetHeavy := float64(total) * (8.0 / 9.0)
				deviation := math.Abs(float64(snap[tc.heavySID]) - targetHeavy)
				assert.LessOrEqual(
					t,
					deviation,
					4096.0,
					"checkpoint %d reads: heavy=%d light=%d target=%.1f deviation=%.1f",
					cp,
					snap[tc.heavySID],
					snap[tc.lightSID],
					targetHeavy,
					deviation,
				)
			}
		})
	}
}

func TestInterleavingWFQAdmission_ThreeStreams4To1To1At6144(t *testing.T) {
	// At B=6144, MTU 1056, three streams of 3072-byte messages, weights 4:1:1, depths 4, 4, 4.
	// Exercise partial fit (2 of 3 active concurrently = 6144) and replenishment over 1200 reads.
	res := runWFQSustainedServiceDriver(
		t,
		1056,
		6144,
		[]wfqStreamSpec{
			{sid: 1, weight: 4, msgLen: 3072, depth: 4},
			{sid: 2, weight: 1, msgLen: 3072, depth: 4},
			{sid: 3, weight: 1, msgLen: 3072, depth: 4},
		},
		1200,
		nil,
		true,
	)

	assert.Equal(t, uint64(6144), res.peakOverlap, "must preserve 2-message overlap (6144) rather than serializing")
	total := res.measuredBytes[1] + res.measuredBytes[2] + res.measuredBytes[3]
	require.Equal(t, uint64(1200*3072), total)

	for _, want := range []struct {
		sid      uint16
		fraction float64
	}{
		{sid: 1, fraction: 4.0 / 6.0},
		{sid: 2, fraction: 1.0 / 6.0},
		{sid: 3, fraction: 1.0 / 6.0},
	} {
		target := float64(total) * want.fraction
		deviation := math.Abs(float64(res.measuredBytes[want.sid]) - target)
		assert.LessOrEqual(
			t,
			deviation,
			3072.0,
			"stream %d bytes=%d target=%.1f deviation=%.1f",
			want.sid,
			res.measuredBytes[want.sid],
			target,
			deviation,
		)
	}
}

func TestInterleavingWFQAdmission_QueueSeamRefusalPinAndAmpleRoomComparison(t *testing.T) {
	newWFQDriver := func(t *testing.T, capacity uint32) *Association {
		t.Helper()

		peer := defaultTestPeer()
		peer.interleaving = true
		peer.receiveCredit = capacity

		return newEstablishedTestAssociation(t, testAssociationSetup{
			config: Config{MTU: 1056, MinCwnd: 65536},
			options: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingWeightedFairQueueingWeight(3, 64)),
			},
			localTSN:    1000,
			hasLocalTSN: true,
		}, peer)
	}

	t.Run("normal gather refusal pins continuation across intervening high-weight write", func(t *testing.T) {
		// In popPendingDataChunksToSend (association.go:4021-4055), emitting B0 with a
		// 1-packet allowance loops and peeks A's continuation (A1) before packer.place
		// refuses it. An intervening write of C (64 bytes, weight 64) must respect that
		// pin on retry, matching stock WFQ pin order at ample room (65536) and 6208 while
		// still deferring C until sixth at 6207.
		for _, tc := range []struct {
			name     string
			capacity uint32
			wantSids []uint16
		}{
			{
				name:     "ample room stock pin order emits pinned A1 third then C fourth",
				capacity: 65536,
				wantSids: []uint16{1, 2, 1, 3, 2, 1, 2},
			},
			{
				name:     "capacity 6208 matches ample-room pin order",
				capacity: 6208,
				wantSids: []uint16{1, 2, 1, 3, 2, 1, 2},
			},
			{
				name:     "capacity 6207 respects A1 pin third and defers C until sixth after first completion",
				capacity: 6207,
				wantSids: []uint16{1, 2, 1, 2, 1, 3, 2},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assoc := newWFQDriver(t, tc.capacity)
				s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
				require.NoError(t, err)

				_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
				require.NoError(t, err)
				_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
				require.NoError(t, err)

				var got []uint16
				for range 2 {
					c := gatherOneIData(t, assoc)
					got = append(got, c.streamIdentifier)
					ackCumulative(t, assoc, c.tsn, 65536)
				}

				// Confirm an additional refused gather leaves RWND, queue totals, and pinned A1 intact.
				assoc.lock.Lock()
				rwndBefore := assoc.RWND()
				pendingBefore := assoc.pendingQueue.size()
				bytesBefore := assoc.pendingQueue.getNumBytes()
				exhausted := dataBurstAllowance{enabled: true, remaining: 0, used: true}
				groups, _ := assoc.popPendingDataChunksToSend(&exhausted)
				require.Empty(t, groups)
				assert.Equal(t, rwndBefore, assoc.RWND())
				assert.Equal(t, pendingBefore, assoc.pendingQueue.size())
				assert.Equal(t, bytesBefore, assoc.pendingQueue.getNumBytes())
				assoc.lock.Unlock()

				// Intervening high-weight write arrives while A1 is pinned.
				_, err = s3.Write(bytes.Repeat([]byte{'C'}, 64))
				require.NoError(t, err)

				for range 5 {
					c := gatherOneIData(t, assoc)
					got = append(got, c.streamIdentifier)
					ackCumulative(t, assoc, c.tsn, 65536)
				}
				assert.Equal(t, tc.wantSids, got)
			})
		}
	})
}

func TestInterleavingWFQAdmission_Seventeen65536DefaultWeightAt1MiB(t *testing.T) {
	// Equal-weight default WFQ: deliver seventeen 65,536-byte messages on distinct
	// streams at 1 MiB receive capacity and MTU 1,191 without exceeding 1 MiB overlap.
	const (
		capacity   = 1 << 20 // 1,048,576 bytes == 16 * 65,536
		mtu        = 1191
		msgSize    = 65536
		numStreams = 17
	)

	specs := make([]wfqStreamSpec, 0, numStreams)
	for sid := uint16(1); sid <= numStreams; sid++ {
		specs = append(specs, wfqStreamSpec{
			sid:    sid,
			msgLen: msgSize,
			depth:  1,
		})
	}

	// Set targetReads=0 so no refills occur after initial queueing of all 17 messages,
	// exercising full delivery of the 17 messages on distinct streams.
	res := runWFQSustainedServiceDriver(t, mtu, capacity, specs, 0, nil, false)

	assert.Equal(t, uint64(16*msgSize), res.peakOverlap, "must admit 16 concurrent 65,536-byte messages and hold the 17th until first completion")
	for sid := uint16(1); sid <= numStreams; sid++ {
		assert.Equal(t, 1, res.totalRead[sid], "stream %d must deliver its 65,536-byte message", sid)
	}
}

func TestInterleavingWFQAdmission_OversizedIsolationAndResetMarkers(t *testing.T) {
	t.Run("oversized write runs alone and excludes smaller high-weight start", func(t *testing.T) {
		peer := defaultTestPeer()
		peer.interleaving = true
		peer.receiveCredit = 4096
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{
			config: Config{MTU: 1056, MinCwnd: 65536},
			options: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingWeightedFairQueueingWeight(3, 64)),
			},
			localTSN:    1000,
			hasLocalTSN: true,
		}, peer)

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sBig, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		sHigh, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		// Start sBig (5120 > 4096) first; then queue sHigh (64, weight 64) and s1 (1024).
		n, err := sBig.Write(bytes.Repeat([]byte{'B'}, 5120))
		require.NoError(t, err)
		require.Equal(t, 5120, n)

		c0 := gatherOneIData(t, assoc)
		require.Equal(t, uint16(2), c0.streamIdentifier)
		ackCumulative(t, assoc, c0.tsn, 65536)

		_, err = sHigh.Write(bytes.Repeat([]byte{'H'}, 64))
		require.NoError(t, err)
		_, err = s1.Write(bytes.Repeat([]byte{'A'}, 1024))
		require.NoError(t, err)

		// sBig must finish all 4 remaining fragments before sHigh (weight 64) and s1 start.
		var rest []uint16
		for range 6 {
			c := gatherOneIData(t, assoc)
			rest = append(rest, c.streamIdentifier)
			ackCumulative(t, assoc, c.tsn, 65536)
		}
		assert.Equal(t, []uint16{2, 2, 2, 2, 3, 1}, rest)
	})

	t.Run("zero-cost reset marker served under pressure while earlier DATA keeps marker behind", func(t *testing.T) {
		peer := defaultTestPeer()
		peer.interleaving = true
		peer.receiveCredit = 4096
		assoc := newEstablishedTestAssociation(t, testAssociationSetup{
			config:      Config{MTU: 1056, MinCwnd: 65536},
			options:     []AssociationOption{WithEnableInterleaving(true)},
			localTSN:    1000,
			hasLocalTSN: true,
		}, peer)

		s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		_, err = s1.Write(bytes.Repeat([]byte{1}, 3072))
		require.NoError(t, err)
		_, err = s2.Write(bytes.Repeat([]byte{2}, 3072))
		require.NoError(t, err)
		require.NoError(t, s2.Close())

		// Emit s1 frag 0 (active=3072); s2 is blocked behind it.
		c0 := gatherOneIData(t, assoc)
		require.Equal(t, uint16(1), c0.streamIdentifier)
		ackCumulative(t, assoc, c0.tsn, 65536)

		// Close s3 (no earlier DATA): its zero-cost marker must be served under pressure.
		require.NoError(t, s3.Close())

		assoc.lock.Lock()
		allowance := dataBurstAllowance{enabled: true, remaining: int64(assoc.MTU()) * tlrUnitsPerMTU}
		groups, resets := assoc.popPendingDataChunksToSend(&allowance)
		assoc.lock.Unlock()

		require.Len(t, resets, 1, "zero-cost reset marker on stream 3 must be served under pressure")
		assert.Equal(t, uint16(3), resets[0].streamIdentifier)
		require.Len(t, groups, 1)
		c1, ok := groups[0][0].(*chunkPayloadData)
		require.True(t, ok)
		assert.Equal(t, uint16(1), c1.streamIdentifier)
		ackCumulative(t, assoc, c1.tsn, 65536)

		// Finish s1, then s2's 3 fragments; s2's reset marker must appear only after s2's last DATA.
		c2 := gatherOneIData(t, assoc)
		assert.Equal(t, uint16(1), c2.streamIdentifier)
		assert.True(t, c2.endingFragment)
		ackCumulative(t, assoc, c2.tsn, 65536)

		for frag := range uint32(3) {
			assoc.lock.Lock()
			allowance := dataBurstAllowance{enabled: true, remaining: int64(assoc.MTU()) * tlrUnitsPerMTU}
			groups, resets := assoc.popPendingDataChunksToSend(&allowance)
			assoc.lock.Unlock()
			require.Len(t, groups, 1)
			c, ok := groups[0][0].(*chunkPayloadData)
			require.True(t, ok)
			assert.Equal(t, uint16(2), c.streamIdentifier)
			assert.Equal(t, frag, c.fragmentSequenceNumber)
			if frag < 2 {
				assert.Empty(t, resets, "stream 2 marker must not overtake earlier DATA")
			} else {
				require.Len(t, resets, 1, "stream 2 marker must appear immediately after last DATA")
				assert.Equal(t, uint16(2), resets[0].streamIdentifier)
			}
			ackCumulative(t, assoc, c.tsn, 65536)
		}
	})
}
