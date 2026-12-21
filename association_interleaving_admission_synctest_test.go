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

func TestInterleavingRoundRobinAdmission_ABABAt4096ReadsAndShutdown(t *testing.T) {
	// First evidence: reproduce A B A B at 4096 with two 3072-byte nonblocking writes
	// queued before first gather, MTU 1056, separate open streams.
	// Require peak overlap <= 4096, both complete reads with distinct payloads/PPIDs,
	// and successful graceful Shutdown.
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

		client = newUnestablishedTestAssociation(t, testAssociationSetup{
			config: Config{NetConn: clientLocal, MTU: 1056, MaxReceiveBufferSize: 65536},
			options: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
			},
			localTag:    0x11111111,
			hasLocalTag: true,
			localTSN:    1000,
			hasLocalTSN: true,
		})
		server = newUnestablishedTestAssociation(t, testAssociationSetup{
			config: Config{NetConn: serverLocal, MTU: 1056, MaxReceiveBufferSize: 4096},
			options: []AssociationOption{
				WithEnableInterleaving(true),
				WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
			},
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

		payloadA := bytes.Repeat([]byte("A1B2"), 768) // 3072 bytes
		payloadB := bytes.Repeat([]byte("C3D4"), 768) // 3072 bytes

		// Queue both nonblocking public writes before starting the transport loops
		// so both messages are present in pendingQueue before the first gather runs.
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

		// Accept and read both streams on server under a virtual-time watchdog so a
		// regression that stalls delivery fails fast with captured assignments rather
		// than spinning T3-RTX indefinitely.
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

		// Graceful Shutdown must complete without stalling.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.Shutdown(ctx))

		gotAssignments := snapshotAssignments()
		require.Len(t, gotAssignments, 6)
		peak := peakMessageOverlap(t, gotAssignments, map[[2]uint32]uint64{
			{1, 0}: 3072,
			{2, 0}: 3072,
		})
		assert.LessOrEqual(t, peak, uint64(4096))
	})
}

func TestInterleavingRoundRobinAdmission_LostSACKWitness(t *testing.T) {
	// Lost SACK witness under real loops and controlled virtual time:
	// 1. Fill receiver (MaxReceiveBufferSize=4096) with a readable 4096-byte message and
	//    deliver its zero-credit cumulative SACK while no more DATA is pending.
	// 2. Confirm no retained TSNs, zero sender credit, and let writer settle.
	// 3. Read the message on receiver (read alone sends no SACK).
	// 4. Deliver a duplicate of its DATA to elicit a positive-credit SACK and DROP that SACK.
	// 5. With sender credit still zero and flight empty, enqueue another public write.
	// 6. Observe this wakeup produce a fresh zero-window probe with the next original TSN
	//    and eventual complete delivery of the second message.
	for _, blockWrite := range []bool{false, true} {
		name := "nonblocking"
		if blockWrite {
			name = "blocking-write"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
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

				var (
					mu                  sync.Mutex
					capturedFirstData   []byte
					dropNextPositiveSck bool
					droppedSACK         bool
					zeroCreditSACKSeen  bool
					serverSentAfterRead bool
					watchReadSilence    bool
					watchProbeTSN       bool
					expectedProbeTSN    uint32
					sawFreshProbeTSN    bool
				)

				relay := func(src, dst net.Conn, isClientToServer bool) {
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
						if unmarshalErr := pkt.unmarshal(true, raw); unmarshalErr == nil {
							mu.Lock()
							if isClientToServer {
								for _, c := range pkt.chunks {
									if d, ok := c.(*chunkPayloadData); ok && d.isIData() {
										if capturedFirstData == nil {
											capturedFirstData = append([]byte(nil), raw...)
										}
										if watchProbeTSN && d.tsn == expectedProbeTSN {
											sawFreshProbeTSN = true
										}
									}
								}
							} else {
								if watchReadSilence {
									serverSentAfterRead = true
								}
								drop := false
								for _, c := range pkt.chunks {
									if sack, ok := c.(*chunkSelectiveAck); ok {
										if sack.advertisedReceiverWindowCredit == 0 {
											zeroCreditSACKSeen = true
										}
										if dropNextPositiveSck && sack.advertisedReceiverWindowCredit > 0 {
											dropNextPositiveSck = false
											droppedSACK = true
											drop = true
										}
									}
								}
								if drop {
									mu.Unlock()

									continue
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

				serverErrCh := make(chan error, 1)
				var (
					client            *Association
					server            *Association
					serverErrConsumed bool
				)
				t.Cleanup(func() {
					closeWires()
					if !serverErrConsumed {
						<-serverErrCh
					}
					if client != nil {
						_ = client.Close()
					}
					if server != nil {
						_ = server.Close()
					}
					<-relayDone
					<-relayDone
				})

				go func() {
					var err error
					server, err = ServerWithOptions(
						WithNetConn(serverLocal),
						Config{MTU: 1056, MaxReceiveBufferSize: 4096},
						WithEnableInterleaving(true),
						WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
					)
					serverErrCh <- err
				}()

				var err error
				client, err = ClientWithOptions(
					WithNetConn(clientLocal),
					Config{MTU: 1056, MaxReceiveBufferSize: 65536},
					WithBlockWrite(blockWrite),
					WithEnableInterleaving(true),
					WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
				)
				require.NoError(t, err)
				serverErr := <-serverErrCh
				serverErrConsumed = true
				require.NoError(t, serverErr)

				s1, err := client.OpenStream(1, PayloadTypeWebRTCBinary)
				require.NoError(t, err)

				// 1. Fill receiver with a readable 4096-byte message (4 x 1024-byte I-DATA chunks).
				msg1 := bytes.Repeat([]byte{'1'}, 4096)
				n, err := s1.Write(msg1)
				require.NoError(t, err)
				require.Equal(t, len(msg1), n)

				// Wait for all 4 fragments and their zero-credit cumulative SACK to settle.
				// Under ackModeNormal, a legal interleaving can flush SACK for fragments 0..2
				// and arm the 200ms ackTimer on fragment 3; advance virtual time past ackInterval
				// so any delayed SACK deterministically fires.
				synctest.Wait()
				time.Sleep(ackInterval)
				synctest.Wait()

				mu.Lock()
				gotZeroSACK := zeroCreditSACKSeen
				dupRaw := append([]byte(nil), capturedFirstData...)
				mu.Unlock()
				require.True(t, gotZeroSACK, "receiver must have sent zero-credit cumulative SACK")
				require.NotEmpty(t, dupRaw)

				// 2. Confirm no retained TSNs, zero sender credit, empty pending queue, writer settled.
				client.lock.RLock()
				retained := client.outboundTSNLedger.retainedCount()
				rwnd := client.RWND()
				pending := client.pendingQueue.size()
				nextTSN := client.outboundTSNLedger.nextTSN()
				client.lock.RUnlock()
				require.Zero(t, retained, "sender must have no retained TSNs")
				require.Zero(t, rwnd, "sender live credit must be zero")
				require.Zero(t, pending, "sender pending queue must be empty")

				// 3. Accept and read msg1 on receiver; confirm read alone sends no update.
				mu.Lock()
				watchReadSilence = true
				mu.Unlock()

				srvStream, err := server.AcceptStream()
				require.NoError(t, err)
				readBuf := make([]byte, 4096)
				rn, err := srvStream.Read(readBuf)
				require.NoError(t, err)
				require.Equal(t, msg1, readBuf[:rn])
				synctest.Wait()

				mu.Lock()
				watchReadSilence = false
				sentOnRead := serverSentAfterRead
				dropNextPositiveSck = true
				mu.Unlock()
				assert.False(t, sentOnRead, "reading alone must send no SACK update")

				// 4. Deliver a duplicate of msg1's DATA to receiver to elicit a positive-credit SACK,
				//    and drop that SACK in the relay.
				_, err = serverWire.Write(dupRaw)
				require.NoError(t, err)
				synctest.Wait()

				mu.Lock()
				wasDropped := droppedSACK
				watchProbeTSN = true
				expectedProbeTSN = nextTSN
				mu.Unlock()
				require.True(t, wasDropped, "duplicate DATA must have elicited a positive-credit SACK that we dropped")

				// Confirm sender credit is still zero and flight is still empty.
				client.lock.RLock()
				assert.Zero(t, client.RWND())
				assert.Zero(t, client.outboundTSNLedger.retainedCount())
				client.lock.RUnlock()

				// 5. Enqueue another public write; wakeup must emit a fresh zero-window probe
				//    with the next original TSN and deliver msg2 completely.
				//    In blocking-write mode, writer admission succeeds immediately when the queue
				//    is empty (even though sender RWND is 0), distinguishing admission from transmission.
				msg2 := bytes.Repeat([]byte{'2'}, 3072)
				n2, err := s1.Write(msg2)
				require.NoError(t, err)
				require.Equal(t, len(msg2), n2)

				readBuf2 := make([]byte, 4096)
				rn2, err := srvStream.Read(readBuf2)
				require.NoError(t, err)
				require.Equal(t, msg2, readBuf2[:rn2])

				mu.Lock()
				sawProbe := sawFreshProbeTSN
				mu.Unlock()
				assert.True(t, sawProbe, "wakeup after lost SACK must produce a fresh zero-window probe with the next original TSN")
			})
		})
	}
}

func TestInterleavingRoundRobinAdmission_BlockWriteNoEarlyDrainAndTeardown(t *testing.T) {
	t.Run("no early backlog drain or blocked-writer wake while waiting message remains", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assoc := newRoundRobinInterleavingDriver(t, 1056, 4096, WithBlockWrite(true))
			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2Old, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s3, err := assoc.OpenStream(3, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			// Exercise the second production write path (pushReleasedOutgoingResetEntriesLocked):
			// close s2Old -> gather outgoing reset request -> detach via inbound peer reset ->
			// open replacement s2 -> s2.Write(3072) parks unnumbered under sequence suspension ->
			// s1.Write(3072) takes the blocking-write reservation -> RE-CONFIG Response releases
			// s2's 3072-byte message into pendingQueue behind s1 under B = 4096.
			require.NoError(t, s2Old.Close())
			_, resetReqs := gatherTestDataAndResetRequests(t, assoc)
			require.Len(t, resetReqs, 1)
			rsn := resetReqs[0].reconfigRequestSequenceNumber

			assoc.lock.Lock()
			_, err = assoc.handleReconfig(&chunkReconfig{
				paramA: &paramOutgoingResetRequest{
					reconfigRequestSequenceNumber: 1,
					senderLastTSN:                 assoc.peerLastTSN(),
					streamIdentifiers:             []uint16{2},
				},
			})
			assoc.lock.Unlock()
			require.NoError(t, err)

			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			// Parked write returns immediately without taking the writeGate reservation.
			_, err = s2.Write(bytes.Repeat([]byte{'2'}, 3072))
			require.NoError(t, err)

			// Direct write on s1 enters pendingQueue and takes the blocking-write reservation.
			_, err = s1.Write(bytes.Repeat([]byte{'1'}, 3072))
			require.NoError(t, err)

			// Terminal RE-CONFIG response numbers and releases s2 via pushReleasedOutgoingResetEntriesLocked.
			assoc.lock.Lock()
			_, err = assoc.handleReconfig(&chunkReconfig{
				paramA: &paramReconfigResponse{
					reconfigResponseSequenceNumber: rsn,
					result:                         reconfigResultSuccessPerformed,
				},
			})
			assoc.lock.Unlock()
			require.NoError(t, err)

			// Start a blocked writer on s3 behind the active reservation.
			write3Done := make(chan error, 1)
			write3Consumed := false
			t.Cleanup(func() {
				if !write3Consumed {
					assoc.lock.Lock()
					assoc.writeGate.writesInvalidated()
					assoc.lock.Unlock()
					<-write3Done
				}
			})
			go func() {
				_, wErr := s3.Write(bytes.Repeat([]byte{'3'}, 1024))
				write3Done <- wErr
			}()
			synctest.Wait()
			select {
			case wErr := <-write3Done:
				write3Consumed = true
				t.Fatalf("writer on s3 returned early: %v", wErr)
			default:
			}

			// Drain all 3 fragments of s1; released s2 (3072 bytes) cannot overlap s1 at B = 4096
			// and remains counted in pendingQueue, so writeGate.backlogDrained() must NOT fire early.
			for range 3 {
				c := gatherOneIData(t, assoc)
				require.Equal(t, uint16(1), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			synctest.Wait()

			assert.Equal(t, 3, assoc.pendingQueue.size())
			assert.Equal(t, 3072, assoc.pendingQueue.getNumBytes())
			assert.Equal(t, 3072, assoc.BufferedAmount())
			select {
			case wErr := <-write3Done:
				write3Consumed = true
				t.Fatalf("writer on s3 woke early before waiting message drained: %v", wErr)
			default:
			}

			// Drain all 3 fragments of released s2 -> pendingQueue empties -> s3 wakes and succeeds!
			for range 3 {
				c := gatherOneIData(t, assoc)
				require.Equal(t, uint16(2), c.streamIdentifier)
				ackCumulative(t, assoc, c.tsn, 65536)
			}
			synctest.Wait()

			wErr := <-write3Done
			write3Consumed = true
			require.NoError(t, wErr)
			assert.Equal(t, 1, assoc.pendingQueue.size())
			assert.Equal(t, 1024, assoc.pendingQueue.getNumBytes())
		})
	})

	t.Run("teardown discards active overlap, waiting messages, and bound capacity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			localConn, peerConn := net.Pipe()
			t.Cleanup(func() { _ = peerConn.Close() })

			peer := defaultTestPeer()
			peer.interleaving = true
			peer.receiveCredit = 4096
			assoc := newEstablishedTestAssociation(t, testAssociationSetup{
				config: Config{NetConn: localConn, MTU: 1056, MinCwnd: 65536},
				options: []AssociationOption{
					WithEnableInterleaving(true),
					WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
				},
				localTSN:    1000,
				hasLocalTSN: true,
			}, peer)

			go assoc.readLoop()
			s1, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			s2, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = s1.Write(bytes.Repeat([]byte{'A'}, 3072))
			require.NoError(t, err)
			_, err = s2.Write(bytes.Repeat([]byte{'B'}, 3072))
			require.NoError(t, err)
			_ = gatherOneIData(t, assoc) // s1 active, s2 waiting

			var oldPolicy *interleavingStreamSchedulerPolicy
			func() {
				assoc.lock.RLock()
				defer assoc.lock.RUnlock()

				var ok bool
				oldPolicy, ok = assoc.pendingQueue.policy.(*interleavingStreamSchedulerPolicy)
				require.True(t, ok)
				require.NotNil(t, oldPolicy.admission)
				assert.Equal(t, uint64(4096), oldPolicy.admission.capacity)
				assert.Equal(t, uint64(3072), oldPolicy.admission.activeOverlap)
			}()

			require.NoError(t, assoc.Close())
			synctest.Wait()

			func() {
				assoc.lock.RLock()
				defer assoc.lock.RUnlock()

				assert.Zero(t, assoc.pendingQueue.size())
				assert.Zero(t, assoc.pendingQueue.getNumBytes())
				assert.False(t, assoc.pendingQueue.interleaving)
				assert.Zero(t, oldPolicy.admission.capacity)
				assert.Zero(t, oldPolicy.admission.activeOverlap)
				assert.Empty(t, oldPolicy.admission.activeByStream)
				_, isMsgPolicy := assoc.pendingQueue.policy.(*messagePendingQueuePolicy)
				assert.True(t, isMsgPolicy)
			}()
		})
	})
}
