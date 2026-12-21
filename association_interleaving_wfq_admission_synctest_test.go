// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInterleavingWFQAdmission_DefaultSmallCapacityOrderedAndUnordered(t *testing.T) {
	// Default WFQ (no explicit scheduler option) through a real caller with
	// readLoop/writeLoop under controlled virtual time at small receive capacity
	// (4,096 bytes), exercising both ordered and unordered whole-message progress
	// and graceful Shutdown.
	for _, tc := range []struct {
		name      string
		unordered bool
	}{
		{name: "ordered", unordered: false},
		{name: "unordered", unordered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					mu                  sync.Mutex
					seenTSN             = map[uint32]bool{}
					assignments         []recordedIDataAssignment
					sawShutdown         bool
					sawShutdownAck      bool
					sawShutdownComplete bool
				)

				clientLocal, clientWire := net.Pipe()
				serverLocal, serverWire := net.Pipe()

				var (
					closeOnce sync.Once
					relayDone = make(chan struct{}, 2)
				)
				closeWires := func() {
					closeOnce.Do(func() {
						_ = clientWire.Close()
						_ = serverWire.Close()
					})
				}
				relay := func(src, dst net.Conn, fromClient bool) {
					defer func() { relayDone <- struct{}{} }()
					buf := make([]byte, receiveMTU)
					for {
						n, err := src.Read(buf)
						if err != nil {
							closeWires()

							return
						}
						raw := append([]byte(nil), buf[:n]...)
						pkt := &packet{}
						if err := pkt.unmarshal(true, raw); err == nil {
							mu.Lock()
							for _, c := range pkt.chunks {
								if fromClient {
									switch chunk := c.(type) {
									case *chunkPayloadData:
										if chunk.isIData() && !seenTSN[chunk.tsn] {
											seenTSN[chunk.tsn] = true
											assignments = append(assignments, recordedIDataAssignment{
												tsn:   chunk.tsn,
												sid:   chunk.streamIdentifier,
												mid:   chunk.messageIdentifier,
												fsn:   chunk.fragmentSequenceNumber,
												len:   len(chunk.userData),
												begin: chunk.beginningFragment,
												end:   chunk.endingFragment,
											})
										}
									case *chunkShutdown:
										sawShutdown = true
									case *chunkShutdownComplete:
										sawShutdownComplete = true
									}
								} else if _, ok := c.(*chunkShutdownAck); ok {
									sawShutdownAck = true
								}
							}
							mu.Unlock()
						}
						if _, err := dst.Write(raw); err != nil {
							closeWires()

							return
						}
					}
				}
				go relay(clientWire, serverWire, true)
				go relay(serverWire, clientWire, false)

				var (
					client       *Association
					server       *Association
					loopsStarted bool
				)
				t.Cleanup(func() {
					closeWires()
					if loopsStarted {
						_ = client.Close()
						_ = server.Close()
					}
					<-relayDone
					<-relayDone
				})

				// Omit scheduler option to exercise the default WFQ path.
				client = newUnestablishedTestAssociation(t, testAssociationSetup{
					config:      Config{NetConn: clientLocal, MTU: 1056, MaxReceiveBufferSize: 65536},
					options:     []AssociationOption{WithEnableInterleaving(true)},
					localTag:    0x11111111,
					hasLocalTag: true,
					localTSN:    1000,
					hasLocalTSN: true,
				})
				server = newUnestablishedTestAssociation(t, testAssociationSetup{
					config:      Config{NetConn: serverLocal, MTU: 1056, MaxReceiveBufferSize: 4096},
					options:     []AssociationOption{WithEnableInterleaving(true)},
					localTag:    0x22222222,
					hasLocalTag: true,
					localTSN:    2000,
					hasLocalTSN: true,
				})

				establishTestAssociation(t, client, testPeer{
					initiateTag:        0x22222222,
					initialTSN:         2000,
					receiveCredit:      4096,
					numOutboundStreams: 65535,
					numInboundStreams:  65535,
					interleaving:       true,
				})
				establishTestAssociation(t, server, testPeer{
					initiateTag:        0x11111111,
					initialTSN:         1000,
					receiveCredit:      65536,
					numOutboundStreams: 65535,
					numInboundStreams:  65535,
					interleaving:       true,
				})

				streamA, err := client.OpenStream(1, PayloadTypeWebRTCString)
				require.NoError(t, err)
				streamB, err := client.OpenStream(2, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				streamA.SetReliabilityParams(tc.unordered, ReliabilityTypeReliable, 0)
				streamB.SetReliabilityParams(tc.unordered, ReliabilityTypeReliable, 0)

				payloadA := bytes.Repeat([]byte("W1F2"), 768) // 3072 bytes
				payloadB := bytes.Repeat([]byte("Q3A4"), 768) // 3072 bytes

				// Queue both writes before starting loops so both messages compete at first gather.
				nA, err := streamA.WriteSCTP(payloadA, PayloadTypeWebRTCString)
				require.NoError(t, err)
				require.Equal(t, len(payloadA), nA)
				nB, err := streamB.WriteSCTP(payloadB, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				require.Equal(t, len(payloadB), nB)

				loopsStarted = true
				go client.readLoop()
				go client.writeLoop()
				go server.readLoop()
				go server.writeLoop()

				var deliveryTimedOut atomic.Bool
				deliveryWatchdog := time.AfterFunc(5*time.Second, func() {
					deliveryTimedOut.Store(true)
					closeWires()
				})
				defer deliveryWatchdog.Stop()

				snapshotAssignments := func() []recordedIDataAssignment {
					mu.Lock()
					defer mu.Unlock()

					return append([]recordedIDataAssignment(nil), assignments...)
				}

				received := map[uint16]struct {
					data []byte
					ppi  PayloadProtocolIdentifier
				}{}
				for range 2 {
					srvStream, acceptErr := server.AcceptStream()
					require.NoError(t, acceptErr, "timedOut=%t assignments=%+v", deliveryTimedOut.Load(), snapshotAssignments())
					buf := make([]byte, 4096)
					n, ppi, readErr := srvStream.ReadSCTP(buf)
					require.NoError(t, readErr, "timedOut=%t assignments=%+v", deliveryTimedOut.Load(), snapshotAssignments())
					received[srvStream.StreamIdentifier()] = struct {
						data []byte
						ppi  PayloadProtocolIdentifier
					}{data: append([]byte(nil), buf[:n]...), ppi: ppi}
				}
				deliveryWatchdog.Stop()
				require.False(t, deliveryTimedOut.Load(), "delivery watchdog fired; assignments=%+v", snapshotAssignments())

				assert.Equal(t, payloadA, received[1].data)
				assert.Equal(t, PayloadTypeWebRTCString, received[1].ppi)
				assert.Equal(t, payloadB, received[2].data)
				assert.Equal(t, PayloadTypeWebRTCBinary, received[2].ppi)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, client.Shutdown(ctx))
				synctest.Wait()

				mu.Lock()
				gotShutdown := sawShutdown
				gotShutdownAck := sawShutdownAck
				gotShutdownComplete := sawShutdownComplete
				mu.Unlock()
				assert.True(t, gotShutdown, "graceful Shutdown must emit client SHUTDOWN")
				assert.True(t, gotShutdownAck, "graceful Shutdown must receive server SHUTDOWN ACK")
				assert.True(t, gotShutdownComplete, "graceful Shutdown must emit client SHUTDOWN COMPLETE")

				gotAssignments := snapshotAssignments()
				require.Len(t, gotAssignments, 6)
				peak := peakMessageOverlap(t, gotAssignments, map[[2]uint32]uint64{
					{1, 0}: 3072,
					{2, 0}: 3072,
				})
				assert.LessOrEqual(t, peak, uint64(4096))
			})
		})
	}
}
