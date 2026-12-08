// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"fmt"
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
		for _, prefixFirst := range []bool{false, true} {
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
				first := recoverySACK(100)
				if !prefixFirst {
					first = recoverySACK(99)
					first.gapAckBlocks = []gapAckBlock{{start: 3, end: 3}}
				}
				out := receiveInboundAdmissionChunks(t, a, first, second, recoveryHeartbeat(t))
				require.True(t, called)
				require.Empty(t, out)
			})
		}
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
				prepareRecoveryGap(t, a, interleaved, ReliabilityTypeTimed, 10)
				sack := recoveryGap(4)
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

func recoveryGap(end uint16) *chunkSelectiveAck {
	s := recoverySACK(99)
	s.gapAckBlocks = []gapAckBlock{{start: 2, end: end}}
	return s
}

func prepareRecoveryGap(t *testing.T, a *Association, interleaved bool, mode byte, value uint32) {
	t.Helper()
	a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
	a.outboundTSNLedger.reset(100)
	stream, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	stream.SetReliabilityParams(false, mode, value)
	for tsn := uint32(100); tsn <= 103; tsn++ {
		data := mkChunk(tsn, time.Now())
		if tsn == 100 {
			data = inboundAdmissionData(tsn, 0, interleaved)
			data.nSent = 1
			data.stream = stream
			data.since = time.Now()
			data.recordMessageLifetimeStart(time.Now().Add(-time.Second))
		}
		a.outboundTSNLedger.assign(data)
	}
	require.Empty(t, receiveInboundAdmissionChunks(t, a, recoveryGap(2)))
	require.Empty(t, receiveInboundAdmissionChunks(t, a, recoveryGap(3)))
}

func TestSenderRecoveryFinalAttemptDelivered(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, between := range []bool{false, true} {
			t.Run(fmt.Sprintf("interleaved=%t/between=%t", interleaved, between), func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				prepareRecoveryGap(t, a, interleaved, ReliabilityTypeRexmit, 1)
				peer := newInboundAdmissionAssociation(t, 4, interleaved)
				peer.useForwardTSN, peer.useIForwardTSN = !interleaved, interleaved
				peer.inboundTSNLedger.reset(99)
				a.peerVerificationTag = peer.myVerificationTag

				reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
				input := a.createPacket([]chunk{recoveryGap(4), reset})
				a.beginInboundPacket(input)
				require.NoError(t, a.handleChunk(input, input.chunks[0]))
				var wire [][]byte
				if between {
					wire, _ = a.gatherOutbound()
				}
				require.NoError(t, a.handleChunk(input, reset))
				a.handleChunksEnd()
				replies, _ := a.gatherOutbound()
				for _, raw := range append(wire, replies...) {
					require.NoError(t, peer.handleInbound(raw))
				}
				requireInboundAdmissionRead(t, peer, 0)
			})
		}
	}
}

func TestSenderRecoverySupersededTarget(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, trigger := range []string{"deadline", "data", "T3"} {
			t.Run(fmt.Sprintf("interleaved=%t/%s", interleaved, trigger), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareSenderRecovery(a, interleaved)
					a.rtoMgr.setRTO(2000, true)
					a.outboundTSNLedger.assign(mkChunk(102, time.Now()))
					last := mkChunk(103, time.Now())
					last.setAbandoned(true)
					a.outboundTSNLedger.assign(last)
					if trigger == "T3" {
						// The independent retransmission can expire 105, but reliable
						// TSN 104 prevents that expiry from advancing the prefix.
						a.outboundTSNLedger.assign(mkChunk(104, time.Now()))
						d := mkChunk(105, time.Now())
						stream, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
						require.NoError(t, err)
						stream.SetReliabilityParams(false, ReliabilityTypeTimed, 20)
						d.stream, d.streamIdentifier, d.payloadType = stream, 0, PayloadTypeWebRTCBinary
						d.recordMessageLifetimeStart(time.Now())
						a.outboundTSNLedger.assign(d)
					}
					requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
					if trigger == "T3" {
						time.Sleep(2 * time.Second)
						synctest.Wait()
						require.EqualValues(t, 1, a.stats.getNumT3Timeouts())
					}
					sack := recoverySACK(102)
					reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
					input := a.createPacket([]chunk{sack, reset})
					a.beginInboundPacket(input)
					require.NoError(t, a.handleChunk(input, sack))
					if trigger == "data" {
						stream, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
						require.NoError(t, err)
						_, err = stream.WriteSCTP([]byte("next"), PayloadTypeWebRTCBinary)
						require.NoError(t, err)
					}
					time.Sleep(200 * time.Millisecond)
					synctest.Wait()
					early, _ := a.gatherOutbound()
					if trigger != "deadline" {
						require.Len(t, early, 1)
						require.IsType(t, &chunkPayloadData{}, decodeInboundAdmissionReply(t, early[0]).chunks[0])
					} else {
						require.Empty(t, early)
					}
					require.NoError(t, a.handleChunk(input, reset))
					a.handleChunksEnd()
					out, _ := a.gatherOutbound()
					require.Len(t, out, 1)
					var reply packet
					require.NoError(t, reply.unmarshal(true, out[0]))
					require.Len(t, reply.chunks, 2)
					requireBundledResetResponse(t, reply.chunks[0])
					requireRecoveryChunk(t, reply.chunks[1], interleaved, 103)
				})
			})
		}
	}
}

func TestSenderRecoveryWriterFallback(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, heartbeat := range []bool{false, true} {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareRecoveryGap(t, a, interleaved, ReliabilityTypeTimed, 10)
			stream, err := a.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = stream.WriteSCTP([]byte("x"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			var control chunk = recoveryHeartbeat(t)
			if !heartbeat {
				control = &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
				// Three committed results fill the control budget while a small
				// DATA packet can still carry the forward.
				a.mtu = 60
			}
			input := []chunk{recoveryGap(4), control}
			if !heartbeat {
				for rsn := uint32(2); rsn <= 3; rsn++ {
					input = append(input, &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn}})
				}
			}
			out := receiveInboundAdmissionChunks(t, a, input...)
			require.Len(t, out, 2)
			if heartbeat {
				requireRecoveryEcho(t, out[:1])
			} else {
				require.Len(t, out[0], 60)
			}
			var data packet
			require.NoError(t, data.unmarshal(true, out[1]))
			require.Len(t, data.chunks, 2)
			requireRecoveryChunk(t, data.chunks[0], interleaved, 100)
			require.IsType(t, &chunkPayloadData{}, data.chunks[1])
		}
	}
}

func TestSenderRecoveryPendingSelectionCallback(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, third := range []bool{false, true} {
			t.Run(fmt.Sprintf("interleaved=%t/third=%t", interleaved, third), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareRecoveryGap(t, a, interleaved, ReliabilityTypeTimed, 10)
					a.rtoMgr.setRTO(2000, true)
					credit, err := a.OpenStream(3, PayloadTypeWebRTCBinary)
					require.NoError(t, err)
					data := mkChunk(104, time.Now())
					if third {
						var ok bool
						data, ok = a.outboundTSNLedger.retained(103)
						require.True(t, ok)
					} else {
						a.outboundTSNLedger.assign(data)
					}
					data.stream, data.streamIdentifier = credit, 3
					credit.bufferedAmount = 1
					called := false
					credit.OnBufferedAmountLow(func() {
						called = true
						require.Zero(t, credit.BufferedAmount())
						out, _ := a.gatherOutbound()
						requireRecoveryEcho(t, out)
						time.Sleep(200 * time.Millisecond)
						synctest.Wait()
						out, _ = a.gatherOutbound()
						require.Len(t, out, 1)
						requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 100)
						time.Sleep(50 * time.Millisecond)
					})
					input := []chunk{recoveryGap(4)}
					if !third {
						input = append(input, recoveryGap(5))
					}
					input = append(input, recoveryHeartbeat(t))
					require.Empty(t, receiveInboundAdmissionChunks(t, a, input...))
					require.True(t, called)
				})
			})
		}
	}
}

func TestSenderRecoveryClosingAck(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, between := range []bool{false, true} {
			for _, echo := range []bool{false, true} {
				t.Run(fmt.Sprintf("interleaved=%t/between=%t/echo=%t", interleaved, between, echo), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						a := newInboundAdmissionAssociation(t, 4, interleaved)
						prepareSenderRecovery(a, interleaved)
						a.rtoMgr.setRTO(2000, true)
						var control chunk = recoveryHeartbeat(t)
						if !echo {
							a.mtu = 36
							control = &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
						}
						p := a.createPacket([]chunk{recoverySACK(100), &chunkShutdown{cumulativeTSNAck: 100}, control})
						a.beginInboundPacket(p)
						for i, c := range p.chunks {
							require.NoError(t, a.handleChunk(p, c))
							if i == 1 && between {
								early, _ := a.gatherOutbound()
								require.Empty(t, early)
							}
						}
						a.handleChunksEnd()
						out, _ := a.gatherOutbound()
						if echo {
							requireRecoveryEcho(t, out)
						} else {
							require.Len(t, out, 1)
							requireBundledResetResponse(t, decodeInboundAdmissionReply(t, out[0]).chunks[0])
						}
						time.Sleep(200 * time.Millisecond)
						synctest.Wait()
						out, _ = a.gatherOutbound()
						require.Len(t, out, 1)
						requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
					})
				})
			}
		}
	}
}

func TestSenderRecoveryDeferredErrorPriority(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, both := range []bool{false, true} {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
			other := mkChunk(102, time.Now())
			other.setAbandoned(true)
			a.outboundTSNLedger.assign(other)
			a.mtu = 24
			if interleaved {
				a.mtu = 28
			}
			if both {
				a.mtu += 12
			}
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), inboundAdmissionData(1, inboundAdmissionReceiveCount, interleaved))
			require.Len(t, out, 2)
			var p packet
			require.NoError(t, p.unmarshal(true, out[0]))
			requireRecoveryChunk(t, p.chunks[0], interleaved, 102)
			if both {
				require.Len(t, p.chunks, 2)
				require.IsType(t, &chunkError{}, p.chunks[1])
			} else {
				require.Len(t, p.chunks, 1)
			}
			requireInboundAdmissionSACK(t, out[1], 1)
		}
	}
}

func TestSenderRecoveryClippedRetransmission(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, bundled := range []bool{false, true} {
			t.Run(fmt.Sprintf("interleaved=%t/bundled=%t", interleaved, bundled), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
					a.mtu, a.fastRtxWnd = 64, 64
					a.rtoMgr.setRTO(2000, true)
					a.outboundTSNLedger.reset(100)
					s, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
					require.NoError(t, err)
					s.SetReliabilityParams(false, ReliabilityTypeTimed, 20)
					for tsn := uint32(100); tsn <= 104; tsn++ {
						d := mkChunk(tsn, time.Now())
						d.iData = interleaved
						if tsn == 100 {
							d.userData = make([]byte, 29)
						}
						if tsn == 101 {
							d.stream, d.streamIdentifier, d.payloadType = s, 0, PayloadTypeWebRTCBinary
							d.recordMessageLifetimeStart(time.Now())
						}
						a.outboundTSNLedger.assign(d)
					}
					gap := func(end uint16) *chunkSelectiveAck {
						ack := recoverySACK(99)
						ack.gapAckBlocks = []gapAckBlock{{start: 3, end: end}}
						return ack
					}
					require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(3)))
					require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(4)))
					reset := func(rsn uint32) chunk {
						return &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: rsn}}
					}
					first := receiveInboundAdmissionChunks(t, a, gap(5), reset(1))
					require.Len(t, first, 2)
					data := decodeInboundAdmissionReply(t, first[1]).chunks[0].(*chunkPayloadData)
					require.EqualValues(t, 100, data.tsn)
					time.Sleep(25 * time.Millisecond)
					next := recoverySACK(100)
					next.gapAckBlocks = []gapAckBlock{{start: 2, end: 4}}
					input := []chunk{next}
					if bundled {
						input = append(input, reset(2))
					}
					out := receiveInboundAdmissionChunks(t, a, input...)
					require.Len(t, out, 1)
					var reply packet
					require.NoError(t, reply.unmarshal(true, out[0]))
					if bundled {
						require.Len(t, reply.chunks, 2)
						result := requireBundledResetResponse(t, reply.chunks[0])
						require.EqualValues(t, 2, result.reconfigResponseSequenceNumber)
					} else {
						require.Len(t, reply.chunks, 1)
					}
					requireRecoveryChunk(t, reply.chunks[len(reply.chunks)-1], interleaved, 101)
				})
			})
		}
	}
}

// The prefix through 99 is already abandoned. The third gap report can
// extend it through 100, but only when the writer selects that timed hole.
func prepareRecoveryOverlap(t *testing.T, a *Association, interleaved bool) *chunkSelectiveAck {
	t.Helper()
	a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
	a.outboundTSNLedger.reset(99)
	a.rtoMgr.setRTO(2000, true)
	s, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	for tsn := uint32(99); tsn <= 103; tsn++ {
		d := mkChunk(tsn, time.Now())
		switch tsn {
		case 99:
			d.setAbandoned(true)
		case 100:
			d.stream, d.streamIdentifier, d.payloadType = s, 0, PayloadTypeWebRTCBinary
			s.SetReliabilityParams(false, ReliabilityTypeTimed, 10)
			d.recordMessageLifetimeStart(time.Now().Add(-time.Second))
		}
		a.outboundTSNLedger.assign(d)
	}
	gap := func(end uint16) *chunkSelectiveAck {
		ack := recoverySACK(98)
		ack.gapAckBlocks = []gapAckBlock{{start: 3, end: end}}
		return ack
	}
	requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, gap(3), recoveryHeartbeat(t)))
	require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(4)))
	return gap(5)
}

func TestSenderRecoveryCoalescedWriter(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		last := prepareRecoveryOverlap(t, a, interleaved)
		stream, err := a.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = stream.WriteSCTP([]byte("next"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		out := receiveInboundAdmissionChunks(t, a, last, &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}})
		require.Len(t, out, 2)
		var control packet
		require.NoError(t, control.unmarshal(true, out[0]))
		require.Len(t, control.chunks, 2)
		requireBundledResetResponse(t, control.chunks[0])
		requireRecoveryChunk(t, control.chunks[1], interleaved, 100)
		require.IsType(t, &chunkPayloadData{}, decodeInboundAdmissionReply(t, out[1]).chunks[0])
		again, _ := a.gatherOutbound()
		require.Empty(t, again)
	}
}

func TestSenderRecoveryEarliestDeadline(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			// Reliable TSN 98 blocks the prefix until the third SACK.
			a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
			a.outboundTSNLedger.reset(98)
			a.rtoMgr.setRTO(2000, true)
			stream, err := a.OpenStream(0, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			stream.SetReliabilityParams(false, ReliabilityTypeTimed, 10)
			for tsn := uint32(98); tsn <= 103; tsn++ {
				d := mkChunk(tsn, time.Now())
				if tsn == 99 {
					d.setAbandoned(true)
				}
				if tsn == 100 {
					d.stream, d.streamIdentifier, d.payloadType = stream, 0, PayloadTypeWebRTCBinary
					d.recordMessageLifetimeStart(time.Now().Add(-time.Second))
				}
				a.outboundTSNLedger.assign(d)
			}
			gap := func(cum uint32, start, end uint16) *chunkSelectiveAck {
				s := recoverySACK(cum)
				s.gapAckBlocks = []gapAckBlock{{start: start, end: end}}
				return s
			}
			require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(97, 4, 4)))
			require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(97, 4, 5)))
			queue := func() {
				p := a.createPacket([]chunk{gap(98, 3, 5), recoveryHeartbeat(t)})
				raw, err := a.marshalPacket(p)
				require.NoError(t, err)
				require.NoError(t, a.handleInbound(raw))
			}
			queue()
			time.Sleep(50 * time.Millisecond)
			queue()
			out, _ := a.gatherOutbound()
			require.Len(t, out, 2)
			requireRecoveryEcho(t, out[:1])
			requireRecoveryEcho(t, out[1:])
			time.Sleep(149 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Empty(t, out)
			time.Sleep(time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 100)
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Empty(t, out)
		})
	}
}

func TestSenderRecoveryMixedAttempts(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, echo := range []bool{false, true} {
			for _, between := range []bool{false, true} {
				t.Run(fmt.Sprintf("interleaved=%t/echo=%t/between=%t", interleaved, echo, between), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						a := newInboundAdmissionAssociation(t, 4, interleaved)
						peer := newInboundAdmissionAssociation(t, 4, interleaved)
						a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
						peer.useForwardTSN, peer.useIForwardTSN = !interleaved, interleaved
						a.peerVerificationTag = peer.myVerificationTag
						a.rtoMgr.setRTO(2000, true)
						a.outboundTSNLedger.reset(99)
						peer.inboundTSNLedger.reset(98)
						for tsn := uint32(99); tsn <= 103; tsn++ {
							data := mkChunk(tsn, time.Now())
							data.streamIdentifier = 3
							if tsn <= 100 {
								sid := uint16(tsn - 99)
								data = inboundAdmissionData(tsn, sid, interleaved)
								s, err := a.OpenStream(sid, PayloadTypeWebRTCBinary)
								require.NoError(t, err)
								data.stream, data.nSent, data.since = s, 1, time.Now()
								if tsn == 99 {
									s.SetReliabilityParams(false, ReliabilityTypeTimed, 10)
									data.recordMessageLifetimeStart(time.Now().Add(-time.Second))
								} else {
									s.SetReliabilityParams(false, ReliabilityTypeRexmit, 1)
								}
							}
							a.outboundTSNLedger.assign(data)
						}
						gap := func(end uint16) *chunkSelectiveAck {
							s := recoverySACK(98)
							s.gapAckBlocks = []gapAckBlock{{start: 3, end: end}}
							return s
						}
						require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(3)))
						require.Empty(t, receiveInboundAdmissionChunks(t, a, gap(4)))
						var control chunk = &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
						if echo {
							control = recoveryHeartbeat(t)
						}
						p := a.createPacket([]chunk{gap(5), control})
						a.beginInboundPacket(p)
						require.NoError(t, a.handleChunk(p, p.chunks[0]))
						var wire [][]byte
						if between {
							wire, _ = a.gatherOutbound()
						}
						require.NoError(t, a.handleChunk(p, control))
						a.handleChunksEnd()
						out, _ := a.gatherOutbound()
						wire = append(wire, out...)
						if echo && !between {
							require.Len(t, wire, 2)
							requireRecoveryEcho(t, wire[:1])
							var piggyback packet
							require.NoError(t, piggyback.unmarshal(true, wire[1]))
							require.Len(t, piggyback.chunks, 2)
							requireRecoveryChunk(t, piggyback.chunks[0], interleaved, 99)
						}
						for _, raw := range wire {
							require.NoError(t, peer.handleInbound(raw))
						}
						// A forward can also create an inbound stream for the skipped entry.
						require.NotNil(t, peer.streams[1])
						s := peer.streams[1]
						require.True(t, s.reassemblyQueue.isReadable())
						buf := make([]byte, 7)
						n, _, err := s.ReadSCTP(buf)
						require.NoError(t, err)
						require.Equal(t, "payload", string(buf[:n]))
					})
				})
			}
		}
	}
}

func TestSenderRecoveryT3SameGather(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		t.Run(fmt.Sprintf("interleaved=%t", interleaved), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
				a.outboundTSNLedger.reset(100)
				a.rtoMgr.setRTO(2000, true)
				a.mtu = 64
				a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
				for tsn := uint32(101); tsn <= 120; tsn++ {
					d := mkChunk(tsn, time.Now())
					d.streamIdentifier = uint16(tsn - 100)
					d.setAbandoned(true)
					a.outboundTSNLedger.assign(d)
				}
				p := a.createPacket([]chunk{recoverySACK(100), &chunkCookieAck{}})
				raw, err := a.marshalPacket(p)
				require.NoError(t, err)
				require.NoError(t, a.handleInbound(raw))
				time.Sleep(2 * time.Second)
				synctest.Wait()
				require.EqualValues(t, 1, a.stats.getNumT3Timeouts())
				out, _ := a.gatherOutbound()
				require.Len(t, out, 1)
				point := uint32(111)
				if interleaved {
					point = 105
				}
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, point)
			})
		})
	}
}

func TestSenderRecoveryCallbackOrdering(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, tc := range []struct {
			name       string
			mode       byte
			markLoss   bool
			changeMode bool
		}{
			{"ordinary ACK", ReliabilityTypeReliable, false, false},
			{"count-limited retransmission", ReliabilityTypeRexmit, true, false},
			{"reliable to timed during callback", ReliabilityTypeReliable, true, true},
		} {
			t.Run(fmt.Sprintf("interleaved=%t/%s", interleaved, tc.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareRecoveryGap(t, a, interleaved, tc.mode, 3)
					a.rtoMgr.setRTO(2000, true)
					missing, ok := a.outboundTSNLedger.retained(100)
					require.True(t, ok)
					acknowledged, ok := a.outboundTSNLedger.retained(103)
					require.True(t, ok)
					credit, err := a.OpenStream(3, PayloadTypeWebRTCBinary)
					require.NoError(t, err)
					acknowledged.stream, acknowledged.streamIdentifier = credit, 3
					credit.bufferedAmount = 1
					called := false
					credit.OnBufferedAmountLow(func() {
						called = true
						require.Zero(t, credit.BufferedAmount())
						a.lock.RLock()
						receiving := a.inboundReplies != nil
						a.lock.RUnlock()
						require.Equal(t, !tc.markLoss, receiving)
						if tc.changeMode {
							missing.stream.SetReliabilityParams(false, ReliabilityTypeTimed, 1)
							out, _ := a.gatherOutbound()
							requireRecoveryEcho(t, out)
							time.Sleep(200 * time.Millisecond)
							synctest.Wait()
							out, _ = a.gatherOutbound()
							require.Len(t, out, 1)
							requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 100)
							time.Sleep(50 * time.Millisecond)
						}
					})
					ack := recoveryGap(4)
					if !tc.markLoss {
						missing.stream.bufferedAmount = uint64(len(missing.userData))
						a.outboundTSNLedger.assign(mkChunk(104, time.Now()))
						ack = recoverySACK(103)
					}
					out := receiveInboundAdmissionChunks(t, a, ack, recoveryHeartbeat(t))
					require.True(t, called)
					switch {
					case tc.changeMode:
						require.Empty(t, out)
					case tc.markLoss:
						require.Len(t, out, 2)
						requireRecoveryEcho(t, out[:1])
						data := decodeGatheredPackets(t, out[1:]).data
						require.Len(t, data, 1)
						require.EqualValues(t, 100, data[0].tsn)
					default:
						requireRecoveryEcho(t, out)
					}
				})
			})
		}
	}
}

func prepareMixedRecovery(t *testing.T, interleaved bool, limit uint32, rto float64) *Association {
	t.Helper()
	a := newInboundAdmissionAssociation(t, 4, interleaved)
	a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
	a.outboundTSNLedger.reset(100)
	a.setRWND(65535)
	a.rtoMgr.setRTO(rto, true)
	for sid, mode := range []byte{ReliabilityTypeRexmit, ReliabilityTypeReliable, ReliabilityTypeTimed} {
		stream, err := a.OpenStream(uint16(sid), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		stream.SetReliabilityParams(false, mode, limit)
		_, err = stream.WriteSCTP([]byte("x"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		out, _ := a.gatherOutbound()
		require.Len(t, out, 1)
	}
	return a
}

func TestSenderRecoveryIndependentProbe(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, owner := range []string{"none", "open", "queued", "deferred"} {
			t.Run(fmt.Sprintf("interleaved=%t/%s", interleaved, owner), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := prepareMixedRecovery(t, interleaved, 0, 2000)
					time.Sleep(2 * time.Millisecond)
					input := a.createPacket([]chunk{recoverySACK(99), recoveryHeartbeat(t)})
					if owner != "none" {
						a.beginInboundPacket(input)
						require.NoError(t, a.handleChunk(input, input.chunks[0]))
						if owner != "open" {
							require.NoError(t, a.handleChunk(input, input.chunks[1]))
							a.handleChunksEnd()
						}
						if owner == "deferred" {
							out, _ := a.gatherOutbound()
							requireRecoveryEcho(t, out)
						}
					}
					a.lock.Lock()
					a.onPTOTimerLocked()
					a.lock.Unlock()
					out, _ := a.gatherOutbound()
					require.Zero(t, a.stats.getNumT3Timeouts())
					switch owner {
					case "none":
						require.Len(t, out, 1)
						requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 100)
						return
					case "queued":
						requireRecoveryEcho(t, out)
					case "open":
						require.Empty(t, out)
						require.NoError(t, a.handleChunk(input, input.chunks[1]))
						a.handleChunksEnd()
						out, _ = a.gatherOutbound()
						requireRecoveryEcho(t, out)
					default:
						require.Empty(t, out)
					}
					time.Sleep(200 * time.Millisecond)
					synctest.Wait()
					out, _ = a.gatherOutbound()
					require.Len(t, out, 1)
					requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 100)
				})
			})
		}
	}
}

func TestSenderRecoveryT3MixedReliability(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		t.Run(fmt.Sprintf("interleaved=%t", interleaved), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := prepareMixedRecovery(t, interleaved, 1, 1000)
				time.Sleep(time.Second)
				synctest.Wait()
				require.EqualValues(t, 1, a.stats.getNumT3Timeouts())
				wire, _ := a.gatherOutbound()
				require.Len(t, wire, 2)
				data := decodeGatheredPackets(t, wire[:1]).data
				require.Len(t, data, 2)
				require.EqualValues(t, 100, data[0].tsn)
				require.EqualValues(t, 101, data[1].tsn)
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, wire[1]).chunks[0], interleaved, 100)
			})
		})
	}
}

func TestSenderRecoveryDeadlineAfterMTUPrefix(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		t.Run(fmt.Sprintf("interleaved=%t", interleaved), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				a.useForwardTSN, a.useIForwardTSN = !interleaved, interleaved
				a.outboundTSNLedger.reset(100)
				a.rtoMgr.setRTO(2000, true)
				a.mtu = 64
				a.outboundTSNLedger.assign(mkChunk(100, time.Now()))
				for sid := uint16(1); sid <= 20; sid++ {
					d := mkChunk(100+uint32(sid), time.Now())
					d.streamIdentifier = sid
					d.setAbandoned(true)
					a.outboundTSNLedger.assign(d)
				}
				requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
				invalid := inboundAdmissionData(1, inboundAdmissionReceiveCount, interleaved)
				control := receiveInboundAdmissionChunks(t, a, recoverySACK(100), invalid)
				require.Len(t, control, 2)
				point := uint32(111)
				if interleaved {
					point = 105
				}
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, control[0]).chunks[0], interleaved, point)
				time.Sleep(forwardDelay)
				synctest.Wait()
				require.Zero(t, a.stats.getNumT3Timeouts())
				wire, _ := a.gatherOutbound()
				require.Empty(t, wire)
				// A lost prefix is still retransmitted at the independent T3 expiry.
				time.Sleep(2*time.Second - forwardDelay)
				synctest.Wait()
				require.EqualValues(t, 1, a.stats.getNumT3Timeouts())
				wire, _ = a.gatherOutbound()
				require.Len(t, wire, 1)
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, wire[0]).chunks[0], interleaved, point)
			})
		})
	}
}

func TestSenderRecoveryQueuedImmediate(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		t.Run(fmt.Sprint(interleaved), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				prepareSenderRecovery(a, interleaved)
				a.rtoMgr.setRTO(2000, true)
				queue := func(chunks ...chunk) {
					wire, err := a.marshalPacket(a.createPacket(chunks))
					require.NoError(t, err)
					require.NoError(t, a.handleInbound(wire))
				}
				queue(recoverySACK(100), inboundAdmissionData(1, 0, interleaved))
				time.Sleep(50 * time.Millisecond)
				queue(recoverySACK(100), recoveryHeartbeat(t))
				out, _ := a.gatherOutbound()
				require.Len(t, out, 3)
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
				requireRecoveryEcho(t, out[1:2])
				requireInboundAdmissionSACK(t, out[2], 1)
				time.Sleep(150 * time.Millisecond)
				synctest.Wait()
				out, _ = a.gatherOutbound()
				require.Empty(t, out)
			})
		})
	}
}

func TestSenderRecoveryStandaloneBehindQueuedHeartbeat(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			raw, err := a.marshalPacket(a.createPacket([]chunk{recoverySACK(100), recoveryHeartbeat(t)}))
			require.NoError(t, err)
			require.NoError(t, a.handleInbound(raw))
			time.Sleep(50 * time.Millisecond)
			next := mkChunk(102, time.Now())
			next.setAbandoned(true)
			a.outboundTSNLedger.assign(next)
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100))
			requireRecoveryEcho(t, out)
			time.Sleep(150 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 102)
		})
	}
}

func TestSenderRecoveryDeadlineCarrier(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, fits := range []bool{false, true} {
			t.Run(fmt.Sprintf("interleaved=%t/full-fit=%t", interleaved, fits), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareSenderRecovery(a, interleaved)
					a.setRWND(65535)
					a.rtoMgr.setRTO(2000, true)
					other := mkChunk(102, time.Now())
					other.streamIdentifier = 2
					other.setAbandoned(true)
					a.outboundTSNLedger.assign(other)
					a.mtu = 44
					if interleaved {
						a.mtu = 52
					}
					if fits {
						a.mtu += 8
					}
					requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
					time.Sleep(100 * time.Millisecond)
					require.Empty(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100)))
					time.Sleep(100 * time.Millisecond)
					synctest.Wait()
					stream, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
					require.NoError(t, err)
					_, err = stream.WriteSCTP([]byte("next"), PayloadTypeWebRTCBinary)
					require.NoError(t, err)
					out, _ := a.gatherOutbound()
					require.Zero(t, a.stats.getNumT3Timeouts())
					var data chunk
					if fits {
						require.Len(t, out, 1)
						var reply packet
						require.NoError(t, reply.unmarshal(true, out[0]))
						require.Len(t, reply.chunks, 2)
						requireRecoveryChunk(t, reply.chunks[0], interleaved, 102)
						data = reply.chunks[1]
					} else {
						require.Len(t, out, 2)
						reply := decodeInboundAdmissionReply(t, out[0])
						require.Len(t, reply.chunks, 1)
						data = reply.chunks[0]
						requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[1]).chunks[0], interleaved, 102)
					}
					require.IsType(t, &chunkPayloadData{}, data)
					require.EqualValues(t, 103, data.(*chunkPayloadData).tsn)
					out, _ = a.gatherOutbound()
					require.Empty(t, out)
				})
			})
		}
	}
}
