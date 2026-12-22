// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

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

func TestInterleavingCustomAdmission_LiveReadsAndShutdown(t *testing.T) {
	for _, tc := range []struct {
		name           string
		recvBufSize    uint32
		expectBothSeen bool
	}{
		{name: "scarce capacity 4096", recvBufSize: 4096, expectBothSeen: false},
		{name: "sufficient capacity 6144", recvBufSize: 6144, expectBothSeen: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					mu          sync.Mutex
					seenTSN     = map[uint32]bool{}
					assignments []recordedIDataAssignment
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
				relay := func(src, dst net.Conn, observe bool) {
					defer func() { relayDone <- struct{}{} }()
					buf := make([]byte, receiveMTU)
					for {
						n, err := src.Read(buf)
						if err != nil {
							closeWires()

							return
						}
						raw := append([]byte(nil), buf[:n]...)
						if observe {
							pkt := &packet{}
							if err := pkt.unmarshal(true, raw); err == nil {
								mu.Lock()
								for _, c := range pkt.chunks {
									if d, ok := c.(*chunkPayloadData); ok && d.isIData() && !seenTSN[d.tsn] {
										seenTSN[d.tsn] = true
										assignments = append(assignments, recordedIDataAssignment{
											tsn:   d.tsn,
											sid:   d.streamIdentifier,
											mid:   d.messageIdentifier,
											fsn:   d.fragmentSequenceNumber,
											len:   len(d.userData),
											begin: d.beginningFragment,
											end:   d.endingFragment,
										})
									}
								}
								mu.Unlock()
							}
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

				// Wrap roundRobinPendingQueuePolicy inside inspectingFactoryScheduler so it runs
				// through the opaque custom scheduler path while genuinely alternating competing
				// streams whenever both are exposed (reproducing A B A B stalls if admission failed).
				spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: newRoundRobinPendingQueuePolicy()}
				client = newUnestablishedTestAssociation(t, testAssociationSetup{
					config: Config{
						NetConn:              clientLocal,
						MTU:                  1056,
						MaxReceiveBufferSize: 65536,
					},
					options: []AssociationOption{
						WithEnableInterleaving(true),
						WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler {
							return spy
						})),
					},
					localTSN:    1000,
					hasLocalTSN: true,
					localTag:    0x11111111,
					hasLocalTag: true,
				})
				server = newUnestablishedTestAssociation(t, testAssociationSetup{
					config: Config{
						NetConn:              serverLocal,
						MTU:                  1056,
						MaxReceiveBufferSize: tc.recvBufSize,
					},
					options: []AssociationOption{
						WithEnableInterleaving(true),
					},
					localTSN:    2000,
					hasLocalTSN: true,
					localTag:    0x22222222,
					hasLocalTag: true,
				})

				establishTestAssociation(t, client, testPeer{
					initiateTag:        0x22222222,
					initialTSN:         2000,
					receiveCredit:      tc.recvBufSize,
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

				streamA, err := client.OpenStream(1, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				streamB, err := client.OpenStream(2, PayloadTypeWebRTCString)
				require.NoError(t, err)

				payloadA := bytes.Repeat([]byte{'A'}, 3072)
				payloadB := bytes.Repeat([]byte{'B'}, 3072)

				// Queue both nonblocking public writes before starting the loops so both
				// enter pendingQueue before the first gather runs.
				nA, err := streamA.WriteSCTP(payloadA, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				require.Equal(t, len(payloadA), nA)
				nB, err := streamB.WriteSCTP(payloadB, PayloadTypeWebRTCString)
				require.NoError(t, err)
				require.Equal(t, len(payloadB), nB)

				assert.Equal(t, tc.expectBothSeen, spy.hasSeenStream(2), "initial visibility must match peer capacity")

				loopsStarted = true
				go client.readLoop()
				go client.writeLoop()
				go server.readLoop()
				go server.writeLoop()

				var (
					deliveryTimedOut atomic.Bool
					watchdogStopOnce sync.Once
				)
				watchdogStop := make(chan struct{})
				watchdogDone := make(chan struct{})
				stopWatchdog := func() {
					watchdogStopOnce.Do(func() { close(watchdogStop) })
					<-watchdogDone
				}
				go func() {
					defer close(watchdogDone)
					timer := time.NewTimer(15 * time.Second)
					defer timer.Stop()
					select {
					case <-watchdogStop:
					case <-timer.C:
						deliveryTimedOut.Store(true)
						closeWires()
					}
				}()
				defer stopWatchdog()

				type receivedMsg struct {
					sid     uint16
					ppid    PayloadProtocolIdentifier
					payload []byte
				}
				got := map[uint16]receivedMsg{}
				for range 2 {
					s, acceptErr := server.AcceptStream()
					if acceptErr != nil {
						mu.Lock()
						snapshot := append([]recordedIDataAssignment(nil), assignments...)
						mu.Unlock()
						require.NoError(t, acceptErr, "timedOut=%t assignments=%+v", deliveryTimedOut.Load(), snapshot)
					}
					buf := make([]byte, 4096)
					n, ppid, readErr := s.ReadSCTP(buf)
					if readErr != nil {
						mu.Lock()
						snapshot := append([]recordedIDataAssignment(nil), assignments...)
						mu.Unlock()
						require.NoError(t, readErr, "timedOut=%t assignments=%+v", deliveryTimedOut.Load(), snapshot)
					}
					got[s.StreamIdentifier()] = receivedMsg{
						sid:     s.StreamIdentifier(),
						ppid:    ppid,
						payload: append([]byte(nil), buf[:n]...),
					}
				}
				stopWatchdog()
				require.False(t, deliveryTimedOut.Load(), "delivery stalled before both reads completed")

				assert.Equal(t, PayloadTypeWebRTCBinary, got[1].ppid)
				assert.Equal(t, payloadA, got[1].payload)
				assert.Equal(t, PayloadTypeWebRTCString, got[2].ppid)
				assert.Equal(t, payloadB, got[2].payload)

				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, client.Shutdown(shutdownCtx))

				mu.Lock()
				recorded := append([]recordedIDataAssignment(nil), assignments...)
				mu.Unlock()
				msgLens := map[[2]uint32]uint64{{1, 0}: 3072, {2, 0}: 3072}
				peak := peakMessageOverlap(t, recorded, msgLens)
				assert.LessOrEqual(t, peak, uint64(tc.recvBufSize))
				if tc.expectBothSeen {
					assert.Equal(t, uint64(6144), peak, "sufficient capacity must allow both streams to interleave concurrently")
				}
			})
		})
	}
}

func TestInterleavingCustomAdmission_ShutdownDrainAndBlockingWriterRelease(t *testing.T) {
	t.Run("Shutdown waits until hidden DATA and hidden reset marker drain and are acknowledged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
			assoc := newCustomInterleavingDriver(t, 1056, 4096, func() InterleavingStreamScheduler {
				return spy
			})

			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			// Queue exposed M1 (3072B) on s1, hidden M2 (3072B) on s2, and hidden marker on s1.
			_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
			require.NoError(t, err)
			_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
			require.NoError(t, err)
			require.NoError(t, s1.Close())
			assert.False(t, spy.hasSeenStream(2))

			// Enter shutdownPending: must NOT emit SHUTDOWN while exposed or hidden work remains.
			assoc.lock.Lock()
			assoc.setState(shutdownPending)
			assert.True(t, assoc.hasPendingOrInflightData())
			assoc.lock.Unlock()

			// Drain s1's first 2 fragments while s1's 3rd fragment, hidden marker, and hidden s2 remain.
			for range 2 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(1), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			assoc.lock.RLock()
			assert.Equal(t, shutdownPending, assoc.getState(), "shutdown must wait for remaining s1, hidden s2, and s1's marker")
			assert.True(t, assoc.hasPendingOrInflightData())
			assoc.lock.RUnlock()

			// Gather drains s1's 3rd fragment, exposes and pops s1's marker, and drains hidden s2's 3 fragments
			// without depending on cross-stream push order between s1's marker and s2.
			dataChunks, resetReqs := gatherCustomDataAndResetRequests(t, assoc)
			require.Len(t, resetReqs, 1)
			assert.Equal(t, []uint16{1}, resetReqs[0].streamIdentifiers)
			require.Len(t, dataChunks, 4)
			assert.Equal(t, uint16(1), dataChunks[0].streamIdentifier)
			for _, d := range dataChunks[1:] {
				assert.Equal(t, uint16(2), d.streamIdentifier)
			}

			// Still unacknowledged -> still shutdownPending.
			assoc.lock.RLock()
			assert.Equal(t, shutdownPending, assoc.getState())
			assoc.lock.RUnlock()

			// Acknowledge all of s2 -> transitions to shutdownSent and emits SHUTDOWN!
			ackCumulative(t, assoc, dataChunks[len(dataChunks)-1].tsn, 65536)
			assoc.lock.RLock()
			assert.Equal(t, shutdownSent, assoc.getState())
			assert.False(t, assoc.hasPendingOrInflightData())
			assoc.lock.RUnlock()

			rawShutdown, _ := assoc.gatherOutbound()
			assert.Len(t, decodeGatheredPackets(t, rawShutdown).shutdown, 1)
		})
	})

	t.Run("blocking writer is released only after hidden DATA and hidden marker actually drain", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
			assoc := newCustomInterleavingDriver(
				t,
				1056,
				4096,
				func() InterleavingStreamScheduler { return spy },
				WithBlockWrite(true),
			)

			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			// First write on s1 takes the blocking-write reservation (3 fragments, 3072B).
			_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
			require.NoError(t, err)
			// Queue hidden marker behind s1's active DATA so backlog stays non-empty even after s1 DATA finishes!
			require.NoError(t, s1.Close())

			// Writer on s2 blocks behind s1's reservation.
			write2Done := make(chan error, 1)
			write2Joined := false
			t.Cleanup(func() {
				if !write2Joined {
					assoc.lock.Lock()
					assoc.writeGate.writesInvalidated()
					assoc.lock.Unlock()
					<-write2Done
				}
			})
			go func() {
				_, writeErr := s2.Write(bytes.Repeat([]byte{'B'}, 3072))
				write2Done <- writeErr
			}()
			synctest.Wait()
			select {
			case err := <-write2Done:
				write2Joined = true
				t.Fatalf("s2 writer returned early before backlog drained: %v", err)
			default:
			}

			// Assign first 2 DATA fragments of s1 one at a time.
			// While s1's final fragment and hidden reset marker remain pending, s2 stays blocked.
			for range 2 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(1), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			synctest.Wait()
			select {
			case err := <-write2Done:
				write2Joined = true
				t.Fatalf("s2 writer must not wake while s1's remaining fragment and reset marker are pending: %v", err)
			default:
			}

			// Final gather assigns s1's 3rd fragment, exposes and pops s1's reset marker,
			// empties pendingQueue, and wakes s2!
			dataAfter3, resets := gatherCustomDataAndResetRequests(t, assoc)
			require.Len(t, dataAfter3, 1)
			assert.Equal(t, uint16(1), dataAfter3[0].streamIdentifier)
			require.Len(t, resets, 1)
			assert.Equal(t, []uint16{1}, resets[0].streamIdentifiers)
			ackCumulative(t, assoc, dataAfter3[0].tsn, 65536)

			synctest.Wait()
			select {
			case err := <-write2Done:
				write2Joined = true
				require.NoError(t, err)
			default:
				t.Fatalf("s2 writer did not wake after backlog and reset marker drained")
			}

			// Now verify hidden released DATA (M1 exposed + M2 hidden + hidden marker on same stream)
			// holds the blocking-write reservation until ALL exposed and hidden work actually drains!
			// First drain s2's 3 fragments to free the reservation.
			for range 3 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(2), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}

			// Crossing peer reset detaches s1; replacement on sid 1 parks two 3072-byte writes
			// and a following Close() while s1's outgoing reset request is still outstanding.
			detachStreamsViaInboundReset(t, assoc, 1, 1)
			rep1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = rep1.Write(bytes.Repeat([]byte{'R'}, 3072))
			require.NoError(t, err)
			_, err = rep1.Write(bytes.Repeat([]byte{'S'}, 3072))
			require.NoError(t, err)
			require.NoError(t, rep1.Close())

			// Terminal response releases M1, M2, and rep1's marker together and calls backlogRefilled():
			// M1 (3072B) is exposed immediately, while M2 (3072B) and rep1's marker stay hidden behind M1!
			deliverOutgoingResetResponse(t, assoc, resets[0].reconfigRequestSequenceNumber, reconfigResultSuccessPerformed)

			// Writer on s3 blocks behind the released backlog.
			write3Done := make(chan error, 1)
			write3Joined := false
			t.Cleanup(func() {
				if !write3Joined {
					assoc.lock.Lock()
					assoc.writeGate.writesInvalidated()
					assoc.lock.Unlock()
					<-write3Done
				}
			})
			go func() {
				_, writeErr := s3.Write(bytes.Repeat([]byte{'C'}, 1024))
				write3Done <- writeErr
			}()
			synctest.Wait()
			select {
			case err := <-write3Done:
				write3Joined = true
				t.Fatalf("s3 writer returned early while M1 and hidden M2 remained pending: %v", err)
			default:
			}

			// Drain all 3 fragments of M1: M2 and rep1's marker remain pending -> s3 MUST stay blocked!
			for range 3 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(1), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			synctest.Wait()
			select {
			case err := <-write3Done:
				write3Joined = true
				t.Fatalf("s3 writer woke before hidden M2 drained: %v", err)
			default:
			}

			// Drain first 2 fragments of M2 -> M2's 3rd fragment and hidden marker remain -> s3 stays blocked!
			for range 2 {
				c := gatherOneIData(t, assoc)
				assert.Equal(t, uint16(1), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			synctest.Wait()
			select {
			case err := <-write3Done:
				write3Joined = true
				t.Fatalf("s3 writer woke before M2's final fragment and marker drained: %v", err)
			default:
			}

			// Drain final fragment of M2 and rep1's newly exposed marker -> pendingQueue empties -> s3 wakes!
			dataLast, resetsLast := gatherCustomDataAndResetRequests(t, assoc)
			require.Len(t, dataLast, 1)
			assert.Equal(t, uint16(1), dataLast[0].streamIdentifier)
			require.Len(t, resetsLast, 1)
			assert.Equal(t, []uint16{1}, resetsLast[0].streamIdentifiers)
			synctest.Wait()
			select {
			case err := <-write3Done:
				write3Joined = true
				require.NoError(t, err)
			default:
				t.Fatalf("s3 writer did not wake after hidden M2 and marker drained")
			}
		})
	})

	t.Run("association teardown via Close clears hidden DATA, hidden marker, and resets custom scheduler", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			localConn, peerConn := net.Pipe()
			t.Cleanup(func() {
				_ = peerConn.Close()
			})

			spy := &inspectingFactoryScheduler{InterleavingStreamScheduler: &lifoStreamScheduler{}}
			peer := defaultTestPeer()
			peer.interleaving = true
			peer.receiveCredit = 4096
			assoc := newEstablishedTestAssociation(t, testAssociationSetup{
				config: Config{NetConn: localConn, MTU: 1056, MinCwnd: 65536},
				options: []AssociationOption{
					WithEnableInterleaving(true),
					WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler {
						return spy
					})),
				},
				localTSN:    1000,
				hasLocalTSN: true,
			}, peer)

			go assoc.readLoop()
			t.Cleanup(func() {
				_ = assoc.Close()
			})

			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			// Queue exposed DATA on s1, hidden competing DATA on s2, and hidden reset marker on s1.
			_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
			require.NoError(t, err)
			_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
			require.NoError(t, err)
			require.NoError(t, s1.Close())
			assert.False(t, spy.hasSeenStream(2))

			assoc.lock.RLock()
			policy, ok := assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
			hasHiddenStreams := ok && policy.opaque != nil && len(policy.opaque.streamQueues) > 0
			assoc.lock.RUnlock()
			require.True(t, ok)
			require.NotNil(t, policy.opaque)
			assert.True(t, hasHiddenStreams)

			// Close association -> readLoop teardown runs pendingQueue.reset().
			require.NoError(t, assoc.Close())
			<-assoc.readLoopCloseCh

			assert.Equal(t, 2, spy.resets, "teardown must detach custom scheduler via Reset()")
			assert.Empty(t, policy.opaque.streamQueues, "teardown must clear hidden waiting streams")
			assert.Nil(t, policy.opaque.availableHead)
			assert.Nil(t, policy.opaque.availableTail)
			assert.Zero(t, policy.admission.activeOverlap)
			assert.Empty(t, policy.admission.activeByStream)
			assoc.lock.RLock()
			assert.Zero(t, assoc.pendingQueue.size())
			assert.Zero(t, assoc.pendingQueue.getNumBytes())
			assoc.lock.RUnlock()
		})
	})
}
