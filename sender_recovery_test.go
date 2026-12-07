// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func prepareSenderRecovery(a *Association, interleaved bool) {
	a.useForwardTSN = !interleaved
	a.useIForwardTSN = interleaved
	a.outboundTSNLedger.reset(100)
	a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
	skipped := mkChunk(101, time.Now())
	skipped.messageIdentifier = 7
	skipped.setAbandoned(true)
	a.outboundTSNLedger.assign(skipped)
}

func recoverySACK(tsn uint32) *chunkSelectiveAck {
	return &chunkSelectiveAck{cumulativeTSNAck: tsn, advertisedReceiverWindowCredit: 65535}
}

func TestSenderRecoveryExactFit(t *testing.T) {
	for _, format := range []struct {
		name        string
		interleaved bool
		mtu         uint32
	}{{"forward", false, 40}, {"interleaved", true, 44}} {
		for _, order := range []string{"SACK first", "reset first"} {
			t.Run(format.name+"/"+order, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, format.interleaved)
				a.mtu = format.mtu
				prepareSenderRecovery(a, format.interleaved)
				reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
				chunks := []chunk{recoverySACK(100), reset}
				if order == "reset first" {
					chunks[0], chunks[1] = chunks[1], chunks[0]
				}
				p := a.createPacket(chunks)
				a.beginInboundPacket(p)
				require.NoError(t, a.handleChunk(p, chunks[0]))
				early, _ := a.gatherOutbound()
				require.Empty(t, early, "writer ran between chunks")
				require.NoError(t, a.handleChunk(p, chunks[1]))
				a.handleChunksEnd()
				packets, _ := a.gatherOutbound()
				require.Len(t, packets, 1)
				require.Len(t, packets[0], int(format.mtu))
				var out packet
				require.NoError(t, out.unmarshal(true, packets[0]))
				require.Len(t, out.chunks, 2)
				got := requireBundledResetResponse(t, out.chunks[0])
				require.EqualValues(t, 1, got.reconfigResponseSequenceNumber)
				require.Equal(t, reconfigResultSuccessPerformed, got.result)
				if format.interleaved {
					fwd := out.chunks[1].(*chunkIForwardTSN)
					require.EqualValues(t, 101, fwd.newCumulativeTSN)
					require.Equal(t, []chunkIForwardTSNStream{{identifier: 1, messageIdentifier: 7}}, fwd.streams)
				} else {
					fwd := out.chunks[1].(*chunkForwardTSN)
					require.EqualValues(t, 101, fwd.newCumulativeTSN)
					require.Equal(t, []chunkForwardTSNStream{{identifier: 1, sequence: 1}}, fwd.streams)
				}
				extra, _ := a.gatherOutbound()
				require.Empty(t, extra)
			})
		}
	}
}

func TestSenderRecoveryPrefix(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		name := "forward"
		if interleaved {
			name = "interleaved"
		}
		t.Run(name, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			// TSNs 101 and 102 belong to the same stream in distinct ordering modes.
			other := mkChunk(102, time.Now())
			other.unordered = true
			other.messageIdentifier = 9
			other.setAbandoned(true)
			a.outboundTSNLedger.assign(other)
			last := mkChunk(103, time.Now())
			last.streamIdentifier = 2
			last.setAbandoned(true)
			a.outboundTSNLedger.assign(last)
			a.mtu = 40
			if interleaved {
				a.mtu = 52
			}
			req := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), req)
			require.Len(t, out, 1)
			require.Len(t, out[0], int(a.mtu))
			var reply packet
			require.NoError(t, reply.unmarshal(true, out[0]))
			require.Len(t, reply.chunks, 2)
			if interleaved {
				f := reply.chunks[1].(*chunkIForwardTSN)
				require.EqualValues(t, 102, f.newCumulativeTSN)
				require.ElementsMatch(t, []chunkIForwardTSNStream{{identifier: 1, messageIdentifier: 7}, {identifier: 1, unordered: true, messageIdentifier: 9}}, f.streams)
			} else {
				f := reply.chunks[1].(*chunkForwardTSN)
				require.EqualValues(t, 102, f.newCumulativeTSN)
				require.Equal(t, []chunkForwardTSNStream{{identifier: 1, sequence: 1}}, f.streams)
			}
			out = receiveInboundAdmissionChunks(t, a, recoverySACK(102))
			require.Len(t, out, 1)
			remaining := decodeInboundAdmissionReply(t, out[0]).chunks[0]
			if interleaved {
				f := remaining.(*chunkIForwardTSN)
				require.EqualValues(t, 103, f.newCumulativeTSN)
				require.Equal(t, []chunkIForwardTSNStream{{identifier: 2}}, f.streams)
			} else {
				f := remaining.(*chunkForwardTSN)
				require.EqualValues(t, 103, f.newCumulativeTSN)
				require.Equal(t, []chunkForwardTSNStream{{identifier: 2, sequence: 1}}, f.streams)
			}
		})
	}
}

func TestSenderRecoveryPrecedesOptionalError(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		a.mtu = 40
		if interleaved {
			a.mtu = 44
		}
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
		out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), reset, inboundAdmissionData(1, inboundAdmissionReceiveCount, interleaved))
		require.Len(t, out, 2)
		var control packet
		require.NoError(t, control.unmarshal(true, out[0]))
		require.Len(t, control.chunks, 2)
		require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, control.chunks[0]).result)
		if interleaved {
			require.IsType(t, &chunkIForwardTSN{}, control.chunks[1])
		} else {
			require.IsType(t, &chunkForwardTSN{}, control.chunks[1])
		}
		requireInboundAdmissionSACK(t, out[1], 1)
	}
}

func recoveryHeartbeat(t *testing.T) *chunkHeartbeat {
	t.Helper()
	hb := &chunkHeartbeat{params: []param{&paramHeartbeatInfo{heartbeatInformation: []byte("echo")}}}
	_, err := hb.Marshal()
	require.NoError(t, err)
	return hb
}

func requireRecoveryChunk(t *testing.T, c chunk, interleaved bool, point uint32) {
	t.Helper()
	if interleaved {
		require.IsType(t, &chunkIForwardTSN{}, c)
		require.Equal(t, point, c.(*chunkIForwardTSN).newCumulativeTSN)
	} else {
		require.IsType(t, &chunkForwardTSN{}, c)
		require.Equal(t, point, c.(*chunkForwardTSN).newCumulativeTSN)
	}
}

func requireRecoveryEcho(t *testing.T, out [][]byte) {
	t.Helper()
	require.Len(t, out, 1)
	var p packet
	require.NoError(t, p.decode(true, out[0], true))
	require.Len(t, p.chunks, 1)
	hb := p.chunks[0].(*chunkHeartbeatAck)
	require.Equal(t, []byte("echo"), hb.params[0].(*paramHeartbeatInfo).heartbeatInformation)
}

func TestSenderRecoveryDuringCallback(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			stream, err := a.OpenStream(3, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			data := mkChunk(102, time.Now())
			data.stream = stream
			data.streamIdentifier = 3
			stream.bufferedAmount = 1
			a.outboundTSNLedger.assign(data)
			called := false
			stream.OnBufferedAmountLow(func() {
				called = true
				require.Zero(t, stream.BufferedAmount())
				out, _ := a.gatherOutbound()
				requireRecoveryEcho(t, out)
				time.Sleep(199 * time.Millisecond)
				synctest.Wait()
				out, _ = a.gatherOutbound()
				require.Empty(t, out)
				drainAwakeWriteLoop(a)
				time.Sleep(time.Millisecond)
				synctest.Wait()
				require.True(t, drainAwakeWriteLoop(a), "deadline must wake the idle writer")
				out, _ = a.gatherOutbound()
				require.Len(t, out, 1)
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
				time.Sleep(50 * time.Millisecond)
			})
			second := recoverySACK(100)
			second.gapAckBlocks = []gapAckBlock{{start: 2, end: 2}}
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), second, recoveryHeartbeat(t))
			require.True(t, called)
			require.Empty(t, out)
		})
	}
}

func TestSenderRecoveryOnEligibleData(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.setRWND(65535)
			requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoveryHeartbeat(t), recoverySACK(100)))
			stream, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = stream.WriteSCTP([]byte("next"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			out, _ := a.gatherOutbound()
			require.Len(t, out, 1)
			var p packet
			require.NoError(t, p.unmarshal(true, out[0]))
			require.Len(t, p.chunks, 2)
			requireRecoveryChunk(t, p.chunks[0], interleaved, 101)
			data := p.chunks[1].(*chunkPayloadData)
			require.Equal(t, interleaved, data.iData)
			require.Equal(t, []byte("next"), data.userData)
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Empty(t, out)
		})
	}
}

func TestSenderRecoveryDeferredSACKs(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, cancel := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				prepareSenderRecovery(a, interleaved)
				a.mtu = 36
				req := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
				out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), req)
				require.Len(t, out, 1)
				require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, decodeInboundAdmissionReply(t, out[0]).chunks[0]).result)
				time.Sleep(100 * time.Millisecond)
				next := uint32(100)
				if cancel {
					next = 101
				} else {
					newSkip := mkChunk(102, time.Now())
					newSkip.setAbandoned(true)
					a.outboundTSNLedger.assign(newSkip)
				}
				require.Empty(t, receiveInboundAdmissionChunks(t, a, recoverySACK(next)))
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				out, _ = a.gatherOutbound()
				if cancel {
					require.Empty(t, out)
					return
				}
				require.Len(t, out, 1)
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 102)
			})
		}
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoverySACK(101))
		require.Empty(t, out)
	}
}

func TestSenderRecoveryIndependentT3(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(1000, true)
			sack := recoverySACK(100)
			reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
			p := a.createPacket([]chunk{sack, reset})
			a.beginInboundPacket(p)
			require.NoError(t, a.handleChunk(p, sack))
			out, _ := a.gatherOutbound()
			require.Empty(t, out)
			time.Sleep(time.Second)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
			require.NoError(t, a.handleChunk(p, reset))
			a.handleChunksEnd()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, decodeInboundAdmissionReply(t, out[0]).chunks[0]).result)
			// Lose the independently transmitted forward chunk. T3 must offer it again.
			time.Sleep(2 * time.Second)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
		})
	}
}

func TestSenderRecoveryRetiredAssociation(t *testing.T) {
	for _, restart := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, false)
			prepareSenderRecovery(a, false)
			a.myVerificationTag = 0x11111111
			a.peerVerificationTag = 0x22222222
			requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
			if restart {
				ack, cookie := issueRestartCookie(t, a, restartTestInit(0x33333333))
				p := a.createPacket([]chunk{&chunkCookieEcho{cookie: cookie}})
				p.verificationTag = ack.initiateTag
				raw, err := p.marshal(true)
				require.NoError(t, err)
				require.NoError(t, a.handleInbound(raw))
				out, _ := a.gatherOutbound()
				require.Len(t, out, 1)
				require.IsType(t, &chunkCookieAck{}, decodeInboundAdmissionReply(t, out[0]).chunks[0])
			} else {
				require.NoError(t, a.close())
			}
			synctest.Wait()
			drainAwakeWriteLoop(a)
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			require.False(t, drainAwakeWriteLoop(a), "retired deadline woke writer")
			out, _ := a.gatherOutbound()
			require.Empty(t, out)
		})
	}
}

func TestSenderRecoveryIncludesNewlyAbandonedData(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		a.setRWND(65535)
		stream, err := a.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.bufferedAmount = 1 // outstanding TSN 100
		stream.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
		sack := recoverySACK(100)
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
		p := a.createPacket([]chunk{sack, reset})
		a.beginInboundPacket(p)
		require.NoError(t, a.handleChunk(p, sack))
		_, err = stream.WriteSCTP([]byte("one attempt"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		out, _ := a.gatherOutbound()
		require.Len(t, out, 1)
		require.IsType(t, &chunkPayloadData{}, decodeInboundAdmissionReply(t, out[0]).chunks[0])
		require.NoError(t, a.handleChunk(p, reset))
		a.handleChunksEnd()
		out, _ = a.gatherOutbound()
		require.Len(t, out, 1)
		var combined packet
		require.NoError(t, combined.unmarshal(true, out[0]))
		require.Len(t, combined.chunks, 2)
		require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, combined.chunks[0]).result)
		requireRecoveryChunk(t, combined.chunks[1], interleaved, 102)
	}
}

func TestSenderRecoveryThirdGap(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, between := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
				a.outboundTSNLedger.reset(100)
				stream, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				stream.SetReliabilityParams(false, ReliabilityTypeTimed, 10)
				for tsn := uint32(100); tsn <= 103; tsn++ {
					data := mkChunk(tsn, time.Now())
					if tsn == 100 {
						data.stream = stream
						data.streamIdentifier = 0
						data.payloadType = PayloadTypeWebRTCBinary
						data.recordMessageLifetimeStart(time.Now().Add(-time.Second))
					}
					a.outboundTSNLedger.assign(data)
				}
				gap := func(end uint16) *chunkSelectiveAck {
					s := recoverySACK(99)
					s.gapAckBlocks = []gapAckBlock{{start: 2, end: end}}
					return s
				}
				require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(2)))
				require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(3)))
				sack := gap(4)
				reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
				input := a.createPacket([]chunk{sack, reset})
				a.beginInboundPacket(input)
				require.NoError(t, a.handleChunk(input, sack))
				if between {
					out, _ := a.gatherOutbound()
					require.Empty(t, out)
				}
				require.NoError(t, a.handleChunk(input, reset))
				a.handleChunksEnd()
				// Queue a different input's reset before the writer runs. Its
				// reply must not acquire the first input's recovery.
				another := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 2}}
				out := receiveInboundAdmissionChunks(t, a, another, &chunkCookieAck{})
				require.Len(t, out, 2)
				other := requireBundledResetResponse(t, decodeInboundAdmissionReply(t, out[1]).chunks[0])
				require.EqualValues(t, 2, other.reconfigResponseSequenceNumber)
				var control packet
				require.NoError(t, control.unmarshal(true, out[0]))
				require.Len(t, control.chunks, 2)
				require.Equal(t, reconfigResultSuccessPerformed, requireBundledResetResponse(t, control.chunks[0]).result)
				requireRecoveryChunk(t, control.chunks[1], interleaved, 100)
				out, _ = a.gatherOutbound()
				require.Empty(t, out)
			})
		}
	}
}
