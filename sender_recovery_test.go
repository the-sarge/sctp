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

func TestSenderRecoverySupersededTarget(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, trigger := range []string{"deadline", "data"} {
			t.Run(fmt.Sprintf("interleaved=%t/%s", interleaved, trigger), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareSenderRecovery(a, interleaved)
					a.rtoMgr.setRTO(2000, true)
					a.outboundTSNLedger.assign(mkChunk(102, time.Now()))
					last := mkChunk(103, time.Now())
					last.setAbandoned(true)
					a.outboundTSNLedger.assign(last)
					requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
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

func TestSenderRecoveryHeartbeatDeadline(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, heartbeatFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("interleaved=%t/heartbeat-first=%t", interleaved, heartbeatFirst), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareSenderRecovery(a, interleaved)
					a.rtoMgr.setRTO(2000, true)
					chunks := []chunk{recoverySACK(100), recoveryHeartbeat(t)}
					if heartbeatFirst {
						chunks[0], chunks[1] = chunks[1], chunks[0]
					}
					requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, chunks...))
					synctest.Wait()
					drainAwakeWriteLoop(a)
					time.Sleep(199 * time.Millisecond)
					synctest.Wait()
					early, _ := a.gatherOutbound()
					require.Empty(t, early)
					drainAwakeWriteLoop(a)
					time.Sleep(time.Millisecond)
					synctest.Wait()
					require.True(t, drainAwakeWriteLoop(a), "deadline wakes an idle writer")
					out, _ := a.gatherOutbound()
					require.Len(t, out, 1)
					requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
					peer := newInboundAdmissionAssociation(t, 4, interleaved)
					peer.myVerificationTag = a.peerVerificationTag
					peer.sourcePort, peer.destinationPort = a.destinationPort, a.sourcePort
					peer.useForwardTSN, peer.useIForwardTSN = !interleaved, interleaved
					require.NoError(t, peer.handleInbound(out[0]))
					require.EqualValues(t, 101, peer.peerLastTSN())
				})
			})
		}
	}
}

func TestSenderRecoveryStaleImmediateAtDeadline(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			a.outboundTSNLedger.assign(mkChunk(102, time.Now()))
			last := mkChunk(103, time.Now())
			last.setAbandoned(true)
			a.outboundTSNLedger.assign(last)
			queue := func(chunks ...chunk) {
				raw, err := a.marshalPacket(a.createPacket(chunks))
				require.NoError(t, err)
				require.NoError(t, a.handleInbound(raw))
			}
			queue(recoverySACK(100))
			queue(recoverySACK(102), recoveryHeartbeat(t))
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			out, _ := a.gatherOutbound()
			require.Len(t, out, 2)
			requireRecoveryEcho(t, out[:1])
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[1]).chunks[0], interleaved, 103)
		})
	}
}

func TestSenderRecoveryPublishedDuringGapCallback(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, bundled := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				prepareSenderRecovery(a, interleaved)
				a.rtoMgr.setRTO(2000, true)
				stream, err := a.OpenStream(3, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				gap := mkChunk(102, time.Now())
				gap.stream, gap.streamIdentifier = stream, 3
				stream.bufferedAmount = 1
				a.outboundTSNLedger.assign(gap)
				requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoveryHeartbeat(t), recoverySACK(100)))
				called := false
				stream.OnBufferedAmountLow(func() {
					called = true
					time.Sleep(200 * time.Millisecond)
					synctest.Wait()
					out, _ := a.gatherOutbound()
					require.Len(t, out, 1)
					requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
				})
				sack := recoverySACK(100)
				sack.gapAckBlocks = []gapAckBlock{{start: 2, end: 2}}
				reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
				if !bundled {
					require.Empty(t, receiveInboundAdmissionChunks(t, a, sack))
					require.True(t, called)
					return
				}
				out := receiveInboundAdmissionChunks(t, a, sack, reset)
				require.True(t, called)
				require.Len(t, out, 1)
				requireBundledResetResponse(t, decodeInboundAdmissionReply(t, out[0]).chunks[0])
			})
		}
	}
}

func TestSenderRecoveryRepeatAfterTransmission(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100))
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
			requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
		})
	}
}

func TestSenderRecoverySmallerReplyPrefix(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, timerFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("interleaved=%t/timer-first=%t", interleaved, timerFirst), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := newInboundAdmissionAssociation(t, 4, interleaved)
					prepareSenderRecovery(a, interleaved)
					a.rtoMgr.setRTO(2000, true)
					a.mtu = 64
					for sid := uint16(2); sid <= 20; sid++ {
						data := mkChunk(100+uint32(sid), time.Now())
						data.streamIdentifier = sid
						data.setAbandoned(true)
						a.outboundTSNLedger.assign(data)
					}
					requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
					req := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
					p := a.createPacket([]chunk{recoverySACK(100), req})
					a.beginInboundPacket(p)
					for _, c := range p.chunks {
						require.NoError(t, a.handleChunk(p, c))
					}
					full, short := uint32(111), uint32(107)
					if interleaved {
						full, short = 105, 103
					}
					sendDeferred := func() {
						time.Sleep(200 * time.Millisecond)
						synctest.Wait()
						out, _ := a.gatherOutbound()
						require.Len(t, out, 1)
						requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, full)
					}
					if timerFirst {
						sendDeferred()
					}
					a.handleChunksEnd()
					out, _ := a.gatherOutbound()
					require.Len(t, out, 1)
					var reply packet
					require.NoError(t, reply.unmarshal(true, out[0]))
					requireBundledResetResponse(t, reply.chunks[0])
					if timerFirst {
						require.Len(t, reply.chunks, 1)
					} else {
						require.Len(t, reply.chunks, 2)
						requireRecoveryChunk(t, reply.chunks[1], interleaved, short)
						sendDeferred()
					}
				})
			})
		}
	}
}

func TestSenderRecoveryShutdownBeforeStaleSACK(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		shutdown := &chunkShutdown{cumulativeTSNAck: 100}
		p := a.createPacket([]chunk{shutdown, recoverySACK(99)})
		a.beginInboundPacket(p)
		require.NoError(t, a.handleChunk(p, shutdown))
		out, _ := a.gatherOutbound()
		require.Len(t, out, 1)
		requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
		require.NoError(t, a.handleChunk(p, p.chunks[1]))
		a.handleChunksEnd()
		out, _ = a.gatherOutbound()
		require.Empty(t, out)
	}
}

func TestSenderRecoveryHeartbeatWithOptionalError(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t), inboundAdmissionData(1, inboundAdmissionReceiveCount, interleaved))
			require.Len(t, out, 2)
			requireRecoveryEcho(t, out[:1])
			requireInboundAdmissionSACK(t, out[1], 1)
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
		})
	}
}

func TestSenderRecoveryQueuedMTUPrefix(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			a.mtu = 24
			if interleaved {
				a.mtu = 28
			}
			other := mkChunk(102, time.Now())
			other.streamIdentifier = 2
			other.setAbandoned(true)
			a.outboundTSNLedger.assign(other)
			raw, err := a.marshalPacket(a.createPacket([]chunk{recoverySACK(100), recoverySACK(100)}))
			require.NoError(t, err)
			require.NoError(t, a.handleInbound(raw))
			out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t))
			require.Len(t, out, 2)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
			requireRecoveryEcho(t, out[1:])
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Empty(t, out)
		})
	}
}

func TestSenderRecoveryQueuedPrefixDrainedDuringInput(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		a.mtu = 40
		if interleaved {
			a.mtu = 44
		}
		for sid := uint16(2); sid <= 8; sid++ {
			data := mkChunk(100+uint32(sid), time.Now())
			data.streamIdentifier = sid
			data.setAbandoned(true)
			a.outboundTSNLedger.assign(data)
		}
		raw, err := a.marshalPacket(a.createPacket([]chunk{recoverySACK(100), recoverySACK(100)}))
		require.NoError(t, err)
		require.NoError(t, a.handleInbound(raw))
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
		p := a.createPacket([]chunk{recoverySACK(100), reset})
		a.beginInboundPacket(p)
		require.NoError(t, a.handleChunk(p, p.chunks[0]))
		out, _ := a.gatherOutbound()
		require.Len(t, out, 1)
		point := uint32(105)
		if interleaved {
			point = 103
		}
		requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, point)
		require.NoError(t, a.handleChunk(p, reset))
		a.handleChunksEnd()
		out, _ = a.gatherOutbound()
		require.Len(t, out, 1)
		requireBundledResetResponse(t, decodeInboundAdmissionReply(t, out[0]).chunks[0])
	}
}

func TestSenderRecoveryGrowingDeferredPrefix(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.mtu = 40
			if interleaved {
				a.mtu = 44
			}
			a.rtoMgr.setRTO(2000, true)
			requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
			time.Sleep(50 * time.Millisecond)
			stream, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			stream.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
			_, err = stream.WriteSCTP([]byte("one shot"), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			out, _ := a.gatherOutbound()
			require.Len(t, out, 1)
			require.IsType(t, &chunkPayloadData{}, decodeInboundAdmissionReply(t, out[0]).chunks[0])
			reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
			out = receiveInboundAdmissionChunks(t, a, recoverySACK(100), reset)
			require.Len(t, out, 1)
			var p packet
			require.NoError(t, p.unmarshal(true, out[0]))
			require.Len(t, p.chunks, 2)
			requireRecoveryChunk(t, p.chunks[1], interleaved, 101)
			time.Sleep(150 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1)
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 102)
		})
	}
}

func TestSenderRecoveryPreservesReconfigError(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		unsupported := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}, paramB: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 2}}
		out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t), unsupported)
		require.Len(t, out, 2)
		requireRecoveryEcho(t, out[:1])
		control := decodeInboundAdmissionReply(t, out[1]).chunks[0].(*chunkError)
		require.Len(t, control.errorCauses, 1)
		require.Equal(t, protocolViolation, control.errorCauses[0].errorCauseCode())
	}
}

func TestSenderRecoveryIndependentT3BeforeCompletionWithShortReply(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(1000, true)
			a.mtu = 40
			if interleaved {
				a.mtu = 44
			}
			extra := mkChunk(102, time.Now())
			extra.setAbandoned(true)
			extra.streamIdentifier = 2
			a.outboundTSNLedger.assign(extra)
			reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
			p := a.createPacket([]chunk{recoverySACK(100), reset})
			a.beginInboundPacket(p)
			require.NoError(t, a.handleChunk(p, p.chunks[0]))
			time.Sleep(time.Second)
			synctest.Wait()
			require.EqualValues(t, 1, a.stats.getNumT3Timeouts())
			require.NoError(t, a.handleChunk(p, reset))
			a.handleChunksEnd()
			out, _ := a.gatherOutbound()
			require.NotEmpty(t, out)
			var reply packet
			require.NoError(t, reply.unmarshal(true, out[0]))
			requireRecoveryChunk(t, reply.chunks[1], interleaved, 101)
			require.Len(t, out, 2, "T3 was independently due through TSN 102")
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[1]).chunks[0], interleaved, 102)
		})
	}
}

func TestSenderRecoverySupersedingDeadline(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			a.outboundTSNLedger.assign(mkChunk(102, time.Now()))
			last := mkChunk(103, time.Now())
			last.setAbandoned(true)
			a.outboundTSNLedger.assign(last)
			p := a.createPacket([]chunk{recoverySACK(100), recoverySACK(102), recoveryHeartbeat(t)})
			a.beginInboundPacket(p)
			require.NoError(t, a.handleChunk(p, p.chunks[0]))
			time.Sleep(100 * time.Millisecond)
			require.NoError(t, a.handleChunk(p, p.chunks[1]))
			require.NoError(t, a.handleChunk(p, p.chunks[2]))
			a.handleChunksEnd()
			out, _ := a.gatherOutbound()
			requireRecoveryEcho(t, out)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			out, _ = a.gatherOutbound()
			require.Len(t, out, 1, "200 ms from first exposing SACK")
			requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 103)
		})
	}
}

func TestSenderRecoveryFittedProtocolViolation(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, dataCarrier := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				a := newInboundAdmissionAssociation(t, 4, interleaved)
				prepareSenderRecovery(a, interleaved)
				a.rtoMgr.setRTO(2000, true)
				bad := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}, paramB: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 2}}
				baseline := receiveInboundAdmissionChunks(t, a, bad)
				require.Len(t, baseline, 1)
				a.mtu = 76
				require.Len(t, baseline[0], int(a.mtu), "the Protocol Violation exactly fills the MTU")
				out := receiveInboundAdmissionChunks(t, a, recoverySACK(100), bad)
				require.Equal(t, baseline, out)
				if dataCarrier {
					time.Sleep(50 * time.Millisecond)
					stream, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
					require.NoError(t, err)
					_, err = stream.WriteSCTP([]byte("next"), PayloadTypeWebRTCBinary)
					require.NoError(t, err)
				} else {
					time.Sleep(200 * time.Millisecond)
				}
				synctest.Wait()
				out, _ = a.gatherOutbound()
				require.Len(t, out, 1)
				var reply packet
				require.NoError(t, reply.unmarshal(true, out[0]))
				requireRecoveryChunk(t, reply.chunks[0], interleaved, 101)
				if dataCarrier {
					require.Len(t, reply.chunks, 2)
					require.IsType(t, &chunkPayloadData{}, reply.chunks[1])
				} else {
					require.Len(t, reply.chunks, 1)
				}
			})
		}
	}
}

func TestSenderRecoveryPreviouslyQueuedAdvance(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, withEcho := range []bool{false, true} {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
			raw, err := a.marshalPacket(a.createPacket([]chunk{recoverySACK(100), reset}))
			require.NoError(t, err)
			require.NoError(t, a.handleInbound(raw))
			chunks := []chunk{recoverySACK(100)}
			if withEcho {
				chunks = append(chunks, recoveryHeartbeat(t), inboundAdmissionData(1, inboundAdmissionReceiveCount, interleaved))
			}
			out := receiveInboundAdmissionChunks(t, a, chunks...)
			require.NotEmpty(t, out)
			var reply packet
			require.NoError(t, reply.unmarshal(true, out[0]))
			require.Len(t, reply.chunks, 2)
			requireBundledResetResponse(t, reply.chunks[0])
			requireRecoveryChunk(t, reply.chunks[1], interleaved, 101)
			if withEcho {
				require.Len(t, out, 4)
				requireRecoveryEcho(t, out[1:2])
				requireInboundAdmissionError(t, out[2], inboundAdmissionReceiveCount)
				requireInboundAdmissionSACK(t, out[3], 1)
			} else {
				require.Len(t, out, 1)
			}
		}
	}
}

func TestSenderRecoveryStandaloneAtPacketEntry(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		a := newInboundAdmissionAssociation(t, 4, interleaved)
		prepareSenderRecovery(a, interleaved)
		reset := &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 1}}
		raw, err := a.marshalPacket(a.createPacket([]chunk{recoverySACK(100), reset}))
		require.NoError(t, err)
		require.NoError(t, a.handleInbound(raw))
		p := a.createPacket([]chunk{recoverySACK(100)})
		a.beginInboundPacket(p)
		out, _ := a.gatherOutbound()
		require.Len(t, out, 1)
		var reply packet
		require.NoError(t, reply.unmarshal(true, out[0]))
		requireRecoveryChunk(t, reply.chunks[1], interleaved, 101)
		require.NoError(t, a.handleChunk(p, p.chunks[0]))
		a.handleChunksEnd()
		out, _ = a.gatherOutbound()
		require.Empty(t, out)
		out = receiveInboundAdmissionChunks(t, a, recoverySACK(100))
		require.Len(t, out, 1)
		requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 101)
	}
}

func TestSenderRecoveryDuringShutdownCallback(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := newInboundAdmissionAssociation(t, 4, interleaved)
			prepareSenderRecovery(a, interleaved)
			a.rtoMgr.setRTO(2000, true)
			stream, err := a.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			skipped, ok := a.outboundTSNLedger.retained(101)
			require.True(t, ok)
			skipped.stream, skipped.streamIdentifier = stream, 2
			stream.bufferedAmount = 1
			last := mkChunk(102, time.Now())
			last.setAbandoned(true)
			a.outboundTSNLedger.assign(last)
			requireRecoveryEcho(t, receiveInboundAdmissionChunks(t, a, recoverySACK(100), recoveryHeartbeat(t)))
			called := false
			stream.OnBufferedAmountLow(func() {
				called = true
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				out, _ := a.gatherOutbound()
				require.Len(t, out, 1)
				requireRecoveryChunk(t, decodeInboundAdmissionReply(t, out[0]).chunks[0], interleaved, 102)
			})
			out := receiveInboundAdmissionChunks(t, a, &chunkShutdown{cumulativeTSNAck: 101})
			require.True(t, called)
			require.Empty(t, out)
		})
	}
}
