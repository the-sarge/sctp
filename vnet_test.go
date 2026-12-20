// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/vnet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vNetEnvConfig struct {
	minDelay      time.Duration
	loggerFactory logging.LoggerFactory
	log           logging.LeveledLogger
}

type vNetEnv struct {
	wan                             *vnet.Router
	net0                            *vnet.Net
	net1                            *vnet.Net
	numToDropData                   int
	reconfig, cookieEcho, cookieAck vNetDrop
}

// A nil channel disables the drop. The router serializes filter calls,
// so only the first matching packet closes the channel and is discarded.
type vNetDrop chan struct{}

func (d vNetDrop) take() bool {
	if d == nil {
		return false
	}
	select {
	case <-d:
		return false
	default:
		close(d)

		return true
	}
}

func (venv *vNetEnv) dropNextDataChunk(numToDrop int) {
	venv.numToDropData = numToDrop
}

func buildVNetEnv(t *testing.T, cfg *vNetEnvConfig) (*vNetEnv, error) {
	t.Helper()
	log := cfg.log

	var venv *vNetEnv
	serverIP := "1.1.1.1"
	clientIP := "2.2.2.2"

	wan, err := vnet.NewRouter(&vnet.RouterConfig{
		CIDR:          "0.0.0.0/0",
		MinDelay:      cfg.minDelay,
		MaxJitter:     0 * time.Millisecond,
		LoggerFactory: cfg.loggerFactory,
	})
	if err != nil {
		return nil, err
	}

	tsnAutoLockOnFilter := func() func(vnet.Chunk) bool {
		var lockedOnTSN bool
		var tsn uint32

		return func(c vnet.Chunk) bool {
			var toDrop bool
			p := &packet{}
			if !assert.NoError(t, p.unmarshal(true, c.UserData())) { //nolint:testifylint // runs on vnet router worker goroutine; FailNow would stall routing
				return false
			}

		loop:
			for i := range len(p.chunks) {
				switch chunk := p.chunks[i].(type) {
				case *chunkPayloadData:
					if venv.numToDropData > 0 {
						if !lockedOnTSN {
							tsn = chunk.tsn
							lockedOnTSN = true
							log.Infof("Chunk filter: lock on TSN %d", tsn)
						}
						if chunk.tsn == tsn {
							toDrop = true
							venv.numToDropData--
							log.Infof("Chunk filter:  drop TSN %d", tsn)

							break loop
						}
					}
				case *chunkReconfig:
					if venv.reconfig.take() {
						log.Infof("Chunk filter:  drop RECONFIG %s", chunk.String())

						return false
					}
				case *chunkCookieEcho:
					if venv.cookieEcho.take() {
						log.Infof("Chunk filter:  drop %s", chunk.String())

						return false
					}
				case *chunkCookieAck:
					if venv.cookieAck.take() {
						log.Infof("Chunk filter:  drop %s", chunk.String())

						return false
					}
				}
			}

			return !toDrop
		}
	}
	wan.AddChunkFilter(tsnAutoLockOnFilter())

	net0, err := vnet.NewNet(&vnet.NetConfig{
		StaticIPs: []string{serverIP},
	})
	if err != nil {
		return nil, err
	}

	err = wan.AddNet(net0)
	if err != nil {
		return nil, err
	}

	net1, err := vnet.NewNet(&vnet.NetConfig{
		StaticIPs: []string{clientIP},
	})
	if err != nil {
		return nil, err
	}

	err = wan.AddNet(net1)
	if err != nil {
		return nil, err
	}

	err = wan.Start()
	if err != nil {
		return nil, err
	}

	venv = &vNetEnv{
		wan:  wan,
		net0: net0,
		net1: net1,
	}

	return venv, nil
}

type vNetEndpoint struct {
	open func(Config) (*Association, error)
	run  func(context.Context, *Association) error
}

// runVNetPair owns both endpoints so a failure on one side can interrupt the
// other even while it is still establishing an association. report records
// errors without aborting the test so the runner can still join both workers.
func runVNetPair(
	t *testing.T,
	venv *vNetEnv,
	config Config,
	server, client vNetEndpoint,
	scenario func(context.Context, <-chan struct{}) error,
	report func(error),
) {
	t.Helper()
	serverAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: defaultSCTPSrcDstPort}
	clientAddr := &net.UDPAddr{IP: net.ParseIP("2.2.2.2"), Port: defaultSCTPSrcDstPort}
	serverConn, err := venv.net0.DialUDP("udp4", serverAddr, clientAddr)
	if err != nil {
		report(fmt.Errorf("server dial: %w", err))

		return
	}
	defer serverConn.Close()
	clientConn, err := venv.net1.DialUDP("udp4", clientAddr, serverAddr)
	if err != nil {
		report(fmt.Errorf("client dial: %w", err))

		return
	}
	defer clientConn.Close()

	limit, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	ctx, cancel := context.WithCancelCause(limit)
	defer cancel(nil)
	failureReported := make(chan struct{})

	start := func(side string, conn net.Conn, endpoint vNetEndpoint) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			cfg := config
			cfg.NetConn = conn
			assoc, err := endpoint.open(cfg)
			if err != nil {
				cancel(fmt.Errorf("%s handshake: %w", side, err))

				return
			}
			defer func() {
				if err := assoc.Close(); err != nil {
					cancel(fmt.Errorf("%s association close: %w", side, err))
				}
			}()
			if err := endpoint.run(ctx, assoc); err != nil {
				// Wake the coordinator with the first cause. Let it record the
				// failure before this worker starts closing its association.
				cancel(fmt.Errorf("%s: %w", side, err))
				<-failureReported
			}
		}()

		return done
	}

	serverDone := start("server", serverConn, server)
	clientDone := start("client", clientConn, client)
	err = scenario(ctx, clientDone)
	if err == nil {
		err = waitVNetPhase(ctx, "endpoint shutdown", serverDone, clientDone)
	}
	if err != nil {
		report(err)
		close(failureReported)
		cancel(err)
		// Closing the UDP endpoints unblocks handshake, accept and read calls.
		// The shared context releases workers waiting on scenario channels.
		_ = serverConn.Close()
		_ = clientConn.Close()
		<-serverDone
		<-clientDone
	}
}

func waitVNetPhase(ctx context.Context, phase string, signals ...<-chan struct{}) error {
	for _, signal := range signals {
		select {
		case <-signal:
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w", phase, context.Cause(ctx))
		}
	}

	if err := context.Cause(ctx); err != nil {
		return fmt.Errorf("waiting for %s: %w", phase, err)
	}

	return nil
}

func testRwndFull(t *testing.T, unordered bool) {
	t.Helper()
	loggerFactory := logging.NewDefaultLoggerFactory()
	venv, err := buildVNetEnv(t, &vNetEnvConfig{
		minDelay:      200 * time.Millisecond,
		loggerFactory: loggerFactory,
		log:           loggerFactory.NewLogger("test"),
	})
	require.NoError(t, err)
	defer venv.wan.Stop() //nolint:errcheck // best-effort test network cleanup

	serverHandshakeDone := make(chan struct{})
	clientHandshakeDone := make(chan struct{})
	serverStreamReady := make(chan struct{})
	clientStreamReady := make(chan struct{})
	clientStartWrite := make(chan struct{})
	serverRecvBufFull := make(chan struct{})
	serverStartRead := make(chan struct{})
	serverReadAll := make(chan struct{})
	shutDownClient := make(chan struct{})
	shutDownServer := make(chan struct{})

	const maxReceiveBufferSize = 64 * 1024
	msg := make([]byte, maxReceiveBufferSize/2+int(initialMTU))
	n, err := crand.Read(msg)
	require.NoError(t, err)
	require.Equal(t, len(msg), n)

	server := func(ctx context.Context, assoc *Association) error {
		close(serverHandshakeDone)
		stream, err := assoc.AcceptStream()
		if err != nil {
			return fmt.Errorf("accept stream: %w", err)
		}

		buf := make([]byte, maxReceiveBufferSize)
		n, err := stream.Read(buf)
		if err != nil {
			return fmt.Errorf("read HELLO: %w", err)
		}
		if string(buf[:n]) != "HELLO" {
			return errors.New("unexpected initial message")
		}
		stream.SetReliabilityParams(unordered, ReliabilityTypeReliable, 0)
		close(serverStreamReady)

		ticks := time.NewTicker(50 * time.Millisecond)
		defer ticks.Stop()
		for {
			assoc.lock.RLock()
			credit := assoc.getMyReceiverWindowCredit()
			assoc.lock.RUnlock()
			if credit == 0 {
				break
			}
			select {
			case <-ticks.C:
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		}
		close(serverRecvBufFull)

		if err := waitVNetPhase(ctx, "receive-buffer drain", serverStartRead); err != nil {
			return err
		}
		for i := range 2 {
			n, err := stream.Read(buf)
			if err != nil {
				return fmt.Errorf("read message %d: %w", i, err)
			}
			if !bytes.Equal(msg, buf[:n]) {
				return fmt.Errorf("message %d did not match", i)
			}
		}
		close(serverReadAll)

		return waitVNetPhase(ctx, "server shutdown request", shutDownServer)
	}

	client := func(ctx context.Context, assoc *Association) error {
		close(clientHandshakeDone)
		stream, err := assoc.OpenStream(777, PayloadTypeWebRTCBinary)
		if err != nil {
			return fmt.Errorf("open stream: %w", err)
		}

		if _, err := stream.Write([]byte("HELLO")); err != nil {
			return fmt.Errorf("send HELLO: %w", err)
		}
		stream.SetReliabilityParams(unordered, ReliabilityTypeReliable, 0)
		close(clientStreamReady)
		if err := waitVNetPhase(ctx, "client send request", clientStartWrite); err != nil {
			return err
		}

		// Let both large writes fill the receive window while recovery can still reduce cwnd.
		const targetCWND = uint32(2 * maxReceiveBufferSize)
		assoc.lock.Lock()
		for range 256 {
			cwnd := assoc.CWND()
			if cwnd >= targetCWND {
				break
			}
			ackBytes := cwnd
			if cwnd <= assoc.congestionWindow.slowStartThreshold() {
				ackBytes = targetCWND - cwnd
			}
			assoc.congestionWindow.onAckAdvanced(0, 1, ackBytes, assoc.MTU(), true)
		}
		cwndReady := assoc.CWND()
		assoc.rwnd = targetCWND
		assoc.lock.Unlock()
		if cwndReady < targetCWND {
			return fmt.Errorf("congestion window is %d, want at least %d", cwndReady, targetCWND)
		}

		for i := range 2 {
			if _, err := stream.Write(msg); err != nil {
				return fmt.Errorf("send message %d: %w", i, err)
			}
		}

		return waitVNetPhase(ctx, "client shutdown request", shutDownClient)
	}

	scenario := func(ctx context.Context, clientDone <-chan struct{}) error {
		if err := waitVNetPhase(ctx, "handshakes", clientHandshakeDone, serverHandshakeDone); err != nil {
			return err
		}
		if err := waitVNetPhase(ctx, "streams", clientStreamReady, serverStreamReady); err != nil {
			return err
		}

		venv.dropNextDataChunk(1)
		close(clientStartWrite)
		if err := waitVNetPhase(ctx, "full receive buffer", serverRecvBufFull); err != nil {
			return err
		}
		close(serverStartRead)
		if err := waitVNetPhase(ctx, "server to read both messages", serverReadAll); err != nil {
			return err
		}
		close(shutDownClient)
		if err := waitVNetPhase(ctx, "client shutdown", clientDone); err != nil {
			return err
		}
		close(shutDownServer)

		return nil
	}

	config := Config{MaxReceiveBufferSize: maxReceiveBufferSize, LoggerFactory: loggerFactory}
	runVNetPair(t, venv, config, vNetEndpoint{open: Server, run: server}, vNetEndpoint{open: Client, run: client}, scenario, func(err error) {
		t.Error(err)
	})
}

func TestRwndFull(t *testing.T) {
	t.Run("Ordered", func(t *testing.T) { testRwndFull(t, false) })
	t.Run("Unordered", func(t *testing.T) { testRwndFull(t, true) })
}

func TestStreamClose(t *testing.T) {
	loopBackTest := func(t *testing.T, dropReconfigChunk bool) {
		t.Helper()

		loggerFactory := logging.NewDefaultLoggerFactory()
		log := loggerFactory.NewLogger("test")

		venv, err := buildVNetEnv(t, &vNetEnvConfig{
			loggerFactory: loggerFactory,
			log:           log,
		})
		require.NoError(t, err, "should succeed")
		require.NotNil(t, venv, "should not be nil")
		defer venv.wan.Stop() //nolint:errcheck // best-effort test network cleanup

		if dropReconfigChunk {
			venv.reconfig = make(vNetDrop)
		}

		const numMessages = 10
		const messageSize = 1024
		messages := make([][]byte, 0, numMessages)
		for id := byte(1); id <= numMessages; id++ {
			messages = append(messages, bytes.Repeat([]byte{id}, messageSize))
		}
		readMessages := func(ctx context.Context, stream *Stream, echo bool) error {
			// A reset detaches the stream before publishing EOF. Closing the
			// association cannot wake a detached reader if that notification fails.
			deadline, _ := ctx.Deadline()
			if err := stream.SetReadDeadline(deadline); err != nil {
				return err
			}

			buf := make([]byte, defaultMaxMessageSize)
			for index := 0; ; index++ {
				n, err := stream.Read(buf)
				if errors.Is(err, io.EOF) {
					if index != numMessages {
						return fmt.Errorf("EOF after %d messages, want %d", index, numMessages)
					}

					return nil
				}
				if err != nil {
					return fmt.Errorf("read message %d: %w", index, err)
				}
				if index >= numMessages || !bytes.Equal(messages[index], buf[:n]) {
					return fmt.Errorf("unexpected message at index %d (%d bytes)", index, n)
				}
				if echo {
					if _, err := stream.Write(buf[:n]); err != nil {
						return fmt.Errorf("echo message %d: %w", index, err)
					}
				}
			}
		}

		clientFinished := make(chan struct{})
		server := func(ctx context.Context, assoc *Association) error {
			stream, err := assoc.AcceptStream()
			if err != nil {
				return err
			}
			assert.Equal(t, StreamStateOpen, stream.State())
			if err := readMessages(ctx, stream, true); err != nil {
				return err
			}
			if err := stream.Close(); err != nil {
				return err
			}
			assert.Equal(t, StreamStateClosed, stream.State())

			return waitVNetPhase(ctx, "client reset completion", clientFinished)
		}
		client := func(ctx context.Context, assoc *Association) error {
			stream, err := assoc.OpenStream(777, PayloadTypeWebRTCBinary)
			if err != nil {
				return err
			}
			assert.Equal(t, StreamStateOpen, stream.State())
			stream.SetReliabilityParams(false, ReliabilityTypeReliable, 0)
			for i, message := range messages {
				if _, err := stream.Write(bytes.Clone(message)); err != nil {
					return fmt.Errorf("write message %d: %w", i, err)
				}
			}
			if err := stream.Close(); err != nil {
				return err
			}
			// The reciprocal reset can arrive before Close returns.
			assert.Contains(t, []StreamState{StreamStateClosing, StreamStateClosed}, stream.State())
			if err := readMessages(ctx, stream, false); err != nil {
				return err
			}
			assert.Equal(t, StreamStateClosed, stream.State())
			_, err = stream.Write([]byte{1})
			if err == nil {
				return errors.New("write succeeded after close")
			}
			if !errors.Is(err, ErrStreamClosed) {
				return fmt.Errorf("write after close expected ErrStreamClosed, got %w", err)
			}

			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for {
				assoc.lock.RLock()
				outstanding := assoc.outgoingResets.outstanding()
				assoc.lock.RUnlock()
				if !outstanding {
					close(clientFinished)

					return nil
				}
				select {
				case <-ctx.Done():
					return fmt.Errorf("waiting for reset response: %w", context.Cause(ctx))
				case <-ticker.C:
				}
			}
		}
		scenario := func(ctx context.Context, done <-chan struct{}) error {
			return waitVNetPhase(ctx, "client stream close", done)
		}
		runVNetPair(t, venv, Config{LoggerFactory: loggerFactory}, vNetEndpoint{open: Server, run: server},
			vNetEndpoint{open: Client, run: client}, scenario, func(err error) { t.Error(err) })
		if dropReconfigChunk {
			select {
			case <-venv.reconfig:
			default:
				t.Error("expected RECONFIG discard")
			}
		}
	}

	t.Run("without dropping Reconfig", func(t *testing.T) {
		loopBackTest(t, false)
	})

	t.Run("with dropping Reconfig", func(t *testing.T) {
		loopBackTest(t, true)
	})
}

// this test case reproduces the issue mentioned in
// https://github.com/pion/webrtc/issues/1270#issuecomment-653953743
// and confirmes the fix.
// To reproduce the case mentioned above:
// * Use simultaneous-open (SCTP)
// * Drop both of the first COOKIE-ECHO and COOKIE-ACK.
func TestCookieEchoRetransmission(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()
	venv, err := buildVNetEnv(t, &vNetEnvConfig{
		minDelay:      200 * time.Millisecond,
		loggerFactory: loggerFactory,
		log:           loggerFactory.NewLogger("test"),
	})
	require.NoError(t, err)
	defer venv.wan.Stop() //nolint:errcheck // best-effort test network cleanup

	// To cause the cookie echo retransmission, both COOKIE-ECHO
	// and COOKIE-ACK chunks need to be dropped at the same time.
	venv.cookieEcho = make(vNetDrop)
	venv.cookieAck = make(vNetDrop)

	serverHandshakeDone := make(chan struct{})
	clientHandshakeDone := make(chan struct{})
	bothHandshakesDone := make(chan struct{})
	server := func(ctx context.Context, _ *Association) error {
		close(serverHandshakeDone)

		return waitVNetPhase(ctx, "both handshakes", bothHandshakesDone)
	}
	client := func(ctx context.Context, _ *Association) error {
		close(clientHandshakeDone)

		return waitVNetPhase(ctx, "both handshakes", bothHandshakesDone)
	}
	scenario := func(ctx context.Context, _ <-chan struct{}) error {
		if err := waitVNetPhase(ctx, "handshakes", clientHandshakeDone, serverHandshakeDone); err != nil {
			return err
		}
		// Both peers can complete on COOKIE-ECHO before either ACK is routed.
		if err := waitVNetPhase(ctx, "COOKIE-ECHO discard", venv.cookieEcho); err != nil {
			return err
		}
		if err := waitVNetPhase(ctx, "COOKIE-ACK discard", venv.cookieAck); err != nil {
			return err
		}
		close(bothHandshakesDone)

		return nil
	}

	config := Config{MaxReceiveBufferSize: 64 * 1024, LoggerFactory: loggerFactory}
	// Use Client on both endpoints for simultaneous open.
	runVNetPair(t, venv, config, vNetEndpoint{open: Client, run: server}, vNetEndpoint{open: Client, run: client}, scenario, func(err error) {
		t.Error(err)
	})
}

func TestVNetPairFailureReleasesPeer(t *testing.T) {
	for _, tc := range []struct {
		name          string
		failHandshake bool
	}{
		{name: "setup", failHandshake: true},
		{name: "after readiness"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				loggerFactory := logging.NewDefaultLoggerFactory()
				venv, err := buildVNetEnv(t, &vNetEnvConfig{
					loggerFactory: loggerFactory,
					log:           loggerFactory.NewLogger("test"),
				})
				require.NoError(t, err)
				defer venv.wan.Stop() //nolint:errcheck // best-effort test network cleanup

				clientEntering := make(chan struct{})
				clientUnblocked := make(chan struct{})
				allowClientExit := make(chan struct{})
				reported := make(chan struct{})
				var reportedBeforeUnblock bool
				markUnblocked := func() {
					select {
					case <-reported:
						reportedBeforeUnblock = true
					default:
					}
					close(clientUnblocked)
					<-allowClientExit
				}
				// With no server handshake or incoming stream to complete the
				// operation, quiescence establishes that the client is blocked.
				waitForClientIO := func() {
					<-clientEntering
					synctest.Wait()
				}

				wantErr := errors.New("receiver could not continue")
				wantEndpoint := "server: receiver could not continue"
				serverReadLoopClosed := make(chan (<-chan struct{}), 1)
				server := vNetEndpoint{open: Server, run: func(_ context.Context, assoc *Association) error {
					serverReadLoopClosed <- assoc.readLoopCloseCh
					waitForClientIO()

					return wantErr
				}}
				client := vNetEndpoint{open: Client, run: func(_ context.Context, assoc *Association) error {
					close(clientEntering)
					_, err := assoc.AcceptStream()
					markUnblocked()

					return err
				}}
				if tc.failHandshake {
					wantErr = errMTUTooSmallOption
					wantEndpoint = "server handshake"
					server.open = func(config Config) (*Association, error) {
						waitForClientIO()
						config.MTU = 1

						return Server(config)
					}
					client.open = func(config Config) (*Association, error) {
						close(clientEntering)
						assoc, err := Client(config)
						markUnblocked()

						return assoc, err
					}
				}

				waitForReceiver := func(ctx context.Context, _ <-chan struct{}) error {
					return waitVNetPhase(ctx, "receiver progress", make(chan struct{}))
				}

				var failure error
				pairDone := make(chan struct{})
				go func() {
					defer close(pairDone)
					runVNetPair(t, venv, Config{LoggerFactory: loggerFactory}, server, client, waitForReceiver, func(err error) {
						failure = err
						if !tc.failHandshake {
							synctest.Wait()
							select {
							case closed := <-serverReadLoopClosed:
								select {
								case <-closed:
									t.Error("server tore down its association before the owner reported the failure")
								default:
								}
							default:
								t.Error("expected the server to fail after establishing its association")
							}
						}
						close(reported)
					})
				}()

				<-reported
				// Require the client to leave real I/O without waiting for a
				// handshake or socket timeout to do the cleanup's work.
				synctest.Wait()
				select {
				case <-clientUnblocked:
					assert.True(t, reportedBeforeUnblock, "the owner should report the cause before interrupting the client")
				default:
					t.Error("fixture did not unblock the client before timers advanced")
				}
				select {
				case <-pairDone:
					t.Error("fixture returned before it joined the client")
				default:
				}
				close(allowClientExit)
				<-pairDone
				require.ErrorIs(t, failure, wantErr)
				require.ErrorContains(t, failure, "waiting for receiver progress")
				require.ErrorContains(t, failure, wantEndpoint)
			})
		})
	}
}

func TestRACK_RTTSwitch_Reordering_NoDrop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		senderPeer, receiverPeer := defaultTestPeer(), defaultTestPeer()
		senderPeer.initialTSN = 100
		receiverPeer.initiateTag++
		sender := newEstablishedTestAssociation(t, testAssociationSetup{
			localTag: senderPeer.initiateTag, hasLocalTag: true,
			localTSN: senderPeer.initialTSN, hasLocalTSN: true,
		}, receiverPeer)
		receiver := newEstablishedTestAssociation(t, testAssociationSetup{
			localTag: receiverPeer.initiateTag, hasLocalTag: true,
			localTSN: receiverPeer.initialTSN, hasLocalTSN: true,
		}, senderPeer)
		receiver.ackMode = ackModeNoDelay
		stream, err := sender.OpenStream(1, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		send := func(payload string, tsn uint32) []byte {
			t.Helper()
			n, err := stream.Write([]byte(payload))
			require.NoError(t, err)
			require.Equal(t, len(payload), n)
			packets, ok := sender.gatherOutbound()
			require.True(t, ok)
			require.Len(t, packets, 1)
			var decoded packet
			require.NoError(t, decoded.unmarshal(true, packets[0]))
			require.Len(t, decoded.chunks, 1)
			data, ok := decoded.chunks[0].(*chunkPayloadData)
			require.True(t, ok)
			require.Equal(t, tsn, data.tsn)
			require.Equal(t, []byte(payload), data.userData)

			return packets[0]
		}
		deliver := func(raw []byte, cumulativeTSN uint32, gaps []gapAckBlock) {
			t.Helper()
			require.NoError(t, receiver.handleInbound(raw))
			packets, ok := receiver.gatherOutbound()
			require.True(t, ok)
			require.Len(t, packets, 1)
			var decoded packet
			require.NoError(t, decoded.unmarshal(true, packets[0]))
			require.Len(t, decoded.chunks, 1)
			sack, ok := decoded.chunks[0].(*chunkSelectiveAck)
			require.True(t, ok)
			require.Equal(t, cumulativeTSN, sack.cumulativeTSNAck)
			require.True(t, slices.Equal(gaps, sack.gapAckBlocks), "SACK gap blocks = %v, want %v", sack.gapAckBlocks, gaps)
			require.NoError(t, sender.handleInbound(packets[0]))
		}

		// Equal send times let the warmup pair establish reordering without making either packet a loss candidate.
		first := send("warmup first", 100)
		second := send("warmup second", 101)
		time.Sleep(100 * time.Millisecond)
		deliver(second, 99, []gapAckBlock{{start: 2, end: 2}})
		deliver(first, 101, nil)
		require.True(t, sender.rackDetector.reorderingObserved())
		require.Equal(t, 100*time.Millisecond, sender.rackDetector.minObservedRTT())

		// The held packet arrives at age 24 ms, beyond the newer packet's 20 ms RTT.
		// The 25 ms reordering window established during warmup keeps the sender from marking it lost.
		held := send("held across switch", 102)
		time.Sleep(2 * time.Millisecond)
		fast := send("fast after switch", 103)
		time.Sleep(20 * time.Millisecond)
		deliver(fast, 101, []gapAckBlock{{start: 2, end: 2}})
		require.Equal(t, 20*time.Millisecond, sender.rackDetector.newestRTT())
		require.Equal(t, 20*time.Millisecond, sender.rackDetector.minObservedRTT())
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		packets, ok := sender.gatherOutbound()
		require.True(t, ok)
		require.Empty(t, packets, "reordering within the window must not retransmit the held DATA")
		deliver(held, 103, nil)
		require.Zero(t, stream.BufferedAmount())

		require.Len(t, receiver.acceptCh, 1, "the received DATA must publish its stream")
		inbound, err := receiver.AcceptStream()
		require.NoError(t, err)
		require.NoError(t, inbound.SetReadDeadline(time.Now().Add(time.Second)))
		t.Cleanup(func() { assert.NoError(t, inbound.SetReadDeadline(time.Time{})) })
		buf := make([]byte, 64)
		for _, want := range []string{"warmup first", "warmup second", "held across switch", "fast after switch"} {
			n, err := inbound.Read(buf)
			require.NoError(t, err)
			require.Equal(t, want, string(buf[:n]))
		}
	})
}
