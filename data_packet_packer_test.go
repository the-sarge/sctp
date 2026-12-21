// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDataPackingPlacement(t *testing.T) {
	t.Run("oversized first chunk leaves exception unused", func(t *testing.T) {
		allowance := dataBurstAllowance{enabled: true, remaining: 1}
		packer := dataPacketPacker{mtu: 64, allowance: &allowance}
		tooLarge := &chunkPayloadData{userData: make([]byte, 37)}
		require.False(t, packer.place(tooLarge))
		require.Empty(t, packer.groups)
		require.Equal(t, int64(1), allowance.remaining)
		require.False(t, allowance.used)

		fits := &chunkPayloadData{userData: make([]byte, 8)}
		require.True(t, packer.place(fits))
		require.Len(t, packer.groups, 1)
		require.Equal(t, []chunk{fits}, packer.groups[0])
		require.True(t, allowance.used)
		require.Zero(t, allowance.remaining)
		require.False(t, packer.place(fits))
	})

	for _, tc := range []struct {
		name          string
		startBudget   int64
		budgetEnabled bool
		rollover      bool
		finalBudget   int64
	}{
		{name: "rollover paid", startBudget: 384, budgetEnabled: true, rollover: true},
		{name: "rollover refused", startBudget: 380, budgetEnabled: true, finalBudget: 124},
		{name: "allowance disabled", rollover: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowance := dataBurstAllowance{enabled: tc.budgetEnabled, remaining: tc.startBudget}
			packer := dataPacketPacker{mtu: 64, allowance: &allowance}
			data := &chunkPayloadData{tsn: 10, userData: make([]byte, 8)}
			idata := &chunkPayloadData{tsn: 11, iData: true, userData: make([]byte, 8)}
			last := &chunkPayloadData{tsn: 12, userData: []byte{1}}

			require.True(t, packer.place(data))
			if tc.budgetEnabled {
				// 36 wire bytes: the 12-byte common header and 24-byte DATA.
				require.Equal(t, tc.startBudget-144, allowance.remaining)
			}
			require.True(t, packer.place(idata))
			if tc.budgetEnabled {
				// 64 wire bytes: the same header and both DATA and I-DATA.
				require.Equal(t, tc.startBudget-256, allowance.remaining)
			}
			require.Equal(t, tc.rollover, packer.place(last))
			require.Equal(t, tc.finalBudget, allowance.remaining)

			expectedLengths := []int{64}
			expectedTSNs := [][]uint32{{10, 11}}
			if tc.rollover {
				expectedLengths = append(expectedLengths, 32)
				expectedTSNs = append(expectedTSNs, []uint32{12})
			}
			require.Len(t, packer.groups, len(expectedLengths))
			for i, group := range packer.groups {
				raw, err := (&packet{chunks: group}).marshal(true)
				require.NoError(t, err)
				require.Len(t, raw, expectedLengths[i])
				chunks := decodePackingTestPacket(t, raw)
				require.Len(t, chunks, len(expectedTSNs[i]))
				for j, c := range chunks {
					payload, ok := c.(*chunkPayloadData)
					require.True(t, ok)
					require.Equal(t, expectedTSNs[i][j], payload.tsn)
				}
			}
		})
	}
}

func newPackingTestAssociation(t *testing.T, mtu uint32) *Association {
	t.Helper()

	peer := defaultTestPeer()
	peer.receiveCredit = 256

	return newEstablishedTestAssociation(t, testAssociationSetup{
		config:      Config{MTU: mtu},
		localTSN:    100,
		hasLocalTSN: true,
	}, peer)
}

func decodePackingTestPacket(t *testing.T, raw []byte) []chunk {
	t.Helper()

	p := &packet{}
	require.NoError(t, p.unmarshal(true, raw))

	return p.chunks
}

func TestDataPackingGatherStageOrder(t *testing.T) {
	for _, tc := range []struct {
		name            string
		mtu             uint32
		tlrEnabled      bool
		laterRTTLosses  int
		fastSent        bool
		expectedPackets int
	}{
		{name: "all DATA stages", mtu: 64, tlrEnabled: true, laterRTTLosses: 2, fastSent: true, expectedPackets: 4},
		{name: "allowance exhausted after new DATA", mtu: 64, tlrEnabled: true, laterRTTLosses: 3, expectedPackets: 3},
		{name: "large configured MTU with TLR disabled", mtu: 1<<31 + 64, fastSent: true, expectedPackets: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newPackingTestAssociation(t, tc.mtu)
			assoc.willRetransmitFast = true
			ordinary := &chunkPayloadData{userData: []byte{1}, nSent: 1, retransmit: true}
			fast := &chunkPayloadData{userData: []byte{2}, nSent: 1, missIndicator: 3}
			assoc.outboundTSNLedger.assign(ordinary)
			assoc.outboundTSNLedger.assign(fast)
			if tc.tlrEnabled {
				now := time.Now()
				assoc.burstMitigation.onProbeTimeout(now, 0, assoc.outboundTSNLedger.nextTSN()-1)
				assoc.burstMitigation.onAck(assoc.outboundTSNLedger.cumulativeTSN(), true)
				for range tc.laterRTTLosses {
					assoc.burstMitigation.onLoss(now, 0)
				}
			}
			stream, err := assoc.OpenStream(5, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			pending := &chunkPayloadData{userData: []byte{3}, beginningFragment: true, endingFragment: true}
			assoc.pendingQueue.pushMessage([]*chunkPayloadData{pending})
			require.NoError(t, stream.Close())

			rawPackets, keepOpen := assoc.gatherOutbound()
			require.True(t, keepOpen)
			require.Len(t, rawPackets, tc.expectedPackets)
			for index, tsn := range []uint32{100, 102} {
				require.Len(t, rawPackets[index], 32)
				chunks := decodePackingTestPacket(t, rawPackets[index])
				require.Len(t, chunks, 1)
				data, ok := chunks[0].(*chunkPayloadData)
				require.True(t, ok)
				require.Equal(t, tsn, data.tsn)
			}
			chunks := decodePackingTestPacket(t, rawPackets[2])
			require.Len(t, chunks, 1)
			reconfig, ok := chunks[0].(*chunkReconfig)
			require.True(t, ok)
			resetRequest, ok := reconfig.paramA.(*paramOutgoingResetRequest)
			require.True(t, ok)
			require.Equal(t, uint32(102), resetRequest.senderLastTSN)
			require.Equal(t, []uint16{5}, resetRequest.streamIdentifiers)
			require.Equal(t, uint32(2), ordinary.nSent)
			require.Equal(t, uint32(1), pending.nSent)
			require.Zero(t, assoc.pendingQueue.size())
			require.False(t, assoc.willRetransmitFast)

			if tc.fastSent {
				require.Len(t, rawPackets[3], 32)
				chunks = decodePackingTestPacket(t, rawPackets[3])
				require.Len(t, chunks, 1)
				data, ok := chunks[0].(*chunkPayloadData)
				require.True(t, ok)
				require.Equal(t, uint32(101), data.tsn)
				require.Equal(t, uint32(2), fast.nSent)
				require.Equal(t, uint64(1), assoc.stats.getNumFastRetrans())
			} else {
				require.Equal(t, uint32(1), fast.nSent)
				require.Zero(t, assoc.stats.getNumFastRetrans())
			}
		})
	}
}

func TestGatherOutboundDataStageSequenceAcrossStates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state uint32
	}{
		{name: "established", state: established},
		{name: "shutdown pending", state: shutdownPending},
		{name: "shutdown received", state: shutdownReceived},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newPackingTestAssociation(t, 1200)
			assoc.useForwardTSN = true
			abandoned := &chunkPayloadData{
				userData: []byte{0}, nSent: 1, beginningFragment: true, endingFragment: true,
				_abandoned: true, _allInflight: true,
			}
			ordinary := &chunkPayloadData{userData: []byte{1}, nSent: 1, retransmit: true}
			fast := &chunkPayloadData{userData: []byte{2}, nSent: 1, missIndicator: 3}
			assoc.outboundTSNLedger.assign(abandoned)
			assoc.outboundTSNLedger.assign(ordinary)
			assoc.outboundTSNLedger.assign(fast)
			assoc.willRetransmitFast = true

			stream, err := assoc.OpenStream(5, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			pending := &chunkPayloadData{userData: []byte{3}, beginningFragment: true, endingFragment: true}
			assoc.pendingQueue.pushMessage([]*chunkPayloadData{pending})
			require.NoError(t, stream.Close())

			assoc.lock.Lock()
			assoc.ackState = ackStateImmediate
			assoc.advanceAbandonedPeerAckPoint()
			require.Equal(t, uint32(100), assoc.outboundTSNLedger.advancedPeerAckPoint())
			require.True(t, assoc.willSendForwardTSN)
			assoc.setState(tc.state)
			assoc.lock.Unlock()

			rawPackets, keepOpen := assoc.gatherOutbound()
			require.True(t, keepOpen)
			require.Equal(t, tc.state, assoc.getState())
			require.Len(t, rawPackets, 6)

			// Retransmitted DATA, new DATA, RECONFIG, fast-retransmitted DATA,
			// SACK, FORWARD-TSN.
			for _, want := range []struct {
				index int
				tsn   uint32
			}{{index: 0, tsn: 101}, {index: 1, tsn: 103}, {index: 3, tsn: 102}} {
				chunks := decodePackingTestPacket(t, rawPackets[want.index])
				require.Len(t, chunks, 1)
				data, ok := chunks[0].(*chunkPayloadData)
				require.True(t, ok, "packet %d", want.index)
				require.Equal(t, want.tsn, data.tsn, "packet %d", want.index)
			}
			chunks := decodePackingTestPacket(t, rawPackets[2])
			require.Len(t, chunks, 1)
			reconfig, ok := chunks[0].(*chunkReconfig)
			require.True(t, ok)
			resetRequest, ok := reconfig.paramA.(*paramOutgoingResetRequest)
			require.True(t, ok)
			require.Equal(t, uint32(103), resetRequest.senderLastTSN)
			chunks = decodePackingTestPacket(t, rawPackets[4])
			require.Len(t, chunks, 1)
			_, ok = chunks[0].(*chunkSelectiveAck)
			require.True(t, ok)
			chunks = decodePackingTestPacket(t, rawPackets[5])
			require.Len(t, chunks, 1)
			forwardTSN, ok := chunks[0].(*chunkForwardTSN)
			require.True(t, ok)
			require.Equal(t, uint32(100), forwardTSN.newCumulativeTSN)

			require.Equal(t, uint32(2), ordinary.nSent)
			require.Equal(t, uint32(2), fast.nSent)
			// The three send times are monotonic readings taken in stage order
			// under one lock; equal readings on a coarse clock pass.
			require.False(t, ordinary.since.After(pending.since))
			require.False(t, pending.since.After(fast.since))
		})
	}
}

func TestDataPackingWindowProbes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mtu        uint32
		probeBytes int
		rwnd       uint32
		tlrActive  bool
	}{
		{name: "pending probe leaves receive credit intact", mtu: 64, probeBytes: 3, rwnd: 2, tlrActive: true},
		{name: "pending probe with large MTU and TLR disabled", mtu: 1<<31 + 64, probeBytes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newPackingTestAssociation(t, tc.mtu)
			assoc.setRWND(tc.rwnd)
			probe := &chunkPayloadData{
				userData: make([]byte, tc.probeBytes), beginningFragment: true, endingFragment: true,
			}
			next := &chunkPayloadData{userData: []byte{2}, beginningFragment: true, endingFragment: true}
			assoc.pendingQueue.pushMessage([]*chunkPayloadData{probe})
			assoc.pendingQueue.pushMessage([]*chunkPayloadData{next})
			allowance := dataBurstAllowance{enabled: tc.tlrActive, remaining: 256}

			groups, resets := assoc.popPendingDataChunksToSend(&allowance)
			require.Empty(t, resets)
			require.Len(t, groups, 1)
			require.Len(t, groups[0], 1)
			require.Same(t, probe, groups[0][0])
			raw, err := (&packet{chunks: groups[0]}).marshal(true)
			require.NoError(t, err)
			require.Len(t, raw, 32)
			require.Equal(t, tc.rwnd, assoc.RWND())
			require.Equal(t, uint32(100), probe.tsn)
			require.Equal(t, 1, assoc.outboundTSNLedger.retainedCount())
			require.Same(t, next, assoc.pendingQueue.peek())
			if tc.tlrActive {
				require.Equal(t, int64(128), allowance.remaining)
				require.True(t, allowance.used)
			} else {
				require.Equal(t, int64(256), allowance.remaining)
				require.False(t, allowance.used)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		firstProbe bool
	}{
		{name: "ordinary probe at offset zero", firstProbe: true},
		{name: "later first eligible chunk cannot probe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newPackingTestAssociation(t, 64)
			assoc.setRWND(0)
			first := &chunkPayloadData{tsn: 100, userData: []byte{1}, nSent: 1, retransmit: tc.firstProbe}
			second := &chunkPayloadData{tsn: 101, userData: []byte{2}, nSent: 1, retransmit: true}
			assoc.outboundTSNLedger.assign(first)
			assoc.outboundTSNLedger.assign(second)
			allowance := dataBurstAllowance{enabled: true, remaining: 256}

			groups, _ := assoc.getDataGroupsToRetransmit(&allowance, time.Now())
			if tc.firstProbe {
				require.Len(t, groups, 1)
				require.Len(t, groups[0], 1)
				require.Same(t, first, groups[0][0])
				require.Equal(t, uint32(2), first.nSent)
				require.Equal(t, int64(128), allowance.remaining)
				require.True(t, allowance.used)
			} else {
				require.Empty(t, groups)
				require.Equal(t, uint32(1), first.nSent)
				require.Equal(t, int64(256), allowance.remaining)
				require.False(t, allowance.used)
			}
			require.False(t, first.retransmit)
			require.True(t, second.retransmit)
			require.Equal(t, uint32(1), second.nSent)
		})
	}

	t.Run("ordinary retransmissions use full window width", func(t *testing.T) {
		const wideWindow uint32 = 1<<31 + 64
		assoc := newPackingTestAssociation(t, wideWindow)
		assoc.congestionWindow = newCongestionWindow(0, 0, wideWindow)
		assoc.setRWND(wideWindow)
		first := &chunkPayloadData{tsn: 100, userData: []byte{1}, nSent: 1, retransmit: true}
		second := &chunkPayloadData{tsn: 101, userData: []byte{2}, nSent: 1, retransmit: true}
		assoc.outboundTSNLedger.assign(first)
		assoc.outboundTSNLedger.assign(second)

		allowance := dataBurstAllowance{}
		groups, _ := assoc.getDataGroupsToRetransmit(&allowance, time.Now())
		require.Len(t, groups, 1)
		raw, err := (&packet{chunks: groups[0]}).marshal(true)
		require.NoError(t, err)
		require.Len(t, raw, 52)
		chunks := decodePackingTestPacket(t, raw)
		require.Len(t, chunks, 2)
		for i, expected := range []uint32{100, 101} {
			data, ok := chunks[i].(*chunkPayloadData)
			require.True(t, ok)
			require.Equal(t, expected, data.tsn)
		}
		require.False(t, first.retransmit)
		require.False(t, second.retransmit)
	})
}

func TestDataPackingFastWindowAndWireCharge(t *testing.T) {
	for _, tc := range []struct {
		name    string
		budget  int64
		packets int
	}{
		{name: "two packet headers paid", budget: 416, packets: 2},
		{name: "second packet header cannot be paid", budget: 384, packets: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := newPackingTestAssociation(t, 64)
			assoc.fastRtxWnd = 92
			assoc.willRetransmitFast = true
			first := &chunkPayloadData{tsn: 100, userData: make([]byte, 24), nSent: 1, missIndicator: 3}
			originalTime := time.Unix(1234, 0)
			second := &chunkPayloadData{
				tsn: 101, userData: make([]byte, 24), nSent: 1, missIndicator: 3, since: originalTime,
			}
			assoc.outboundTSNLedger.assign(first)
			assoc.outboundTSNLedger.assign(second)
			assoc.rackDetector.sent(first)
			assoc.rackDetector.sent(second)
			allowance := dataBurstAllowance{enabled: true, remaining: tc.budget}

			rawPackets, _ := assoc.gatherOutboundFastRetransmissionPackets(nil, &allowance, time.Now())
			require.Len(t, rawPackets, tc.packets)
			for index, raw := range rawPackets {
				require.Len(t, raw, 52)
				chunks := decodePackingTestPacket(t, raw)
				require.Len(t, chunks, 1)
				data, ok := chunks[0].(*chunkPayloadData)
				require.True(t, ok)
				require.Equal(t, 100+index, int(data.tsn))
			}
			require.True(t, allowance.used)
			require.Equal(t, uint64(tc.packets), assoc.stats.getNumFastRetrans()) //nolint:gosec // G115
			if tc.packets == 1 {
				require.Equal(t, int64(176), allowance.remaining)
				require.Equal(t, uint32(1), second.nSent)
				require.Equal(t, originalTime, second.since)
				require.Equal(t, []*chunkPayloadData{second, first}, assoc.rackDetector.transmissionOrder())
			} else {
				require.Zero(t, allowance.remaining)
				require.Equal(t, uint32(2), second.nSent)
			}
		})
	}
}
