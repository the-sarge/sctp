// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The association test driver builds associations for tests, establishes them
// through the production establishment step and tears them down. It never starts
// the read or write loop. This file carries no build constraint, so fixtures in
// files built for js/wasm can use it.

// testPeer declares the peer an association is established against. Like SNAP,
// the driver applies no minimum to the peer's receive credit.
type testPeer struct {
	initiateTag        uint32
	initialTSN         uint32
	receiveCredit      uint32
	numOutboundStreams uint16
	numInboundStreams  uint16
	forwardTSN         bool
	interleaving       bool // I-DATA
	iForwardTSN        bool
	zeroChecksum       bool
}

// defaultTestPeer returns the peer every fixture starts from: no optional extension.
func defaultTestPeer() testPeer {
	return testPeer{
		initiateTag:        0x22222222,
		initialTSN:         1,
		receiveCredit:      65536,
		numOutboundStreams: 65535,
		numInboundStreams:  65535,
	}
}

// init builds the INIT chunk the peer would send.
func (p testPeer) init() *chunkInit {
	init := &chunkInit{chunkInitCommon: chunkInitCommon{
		initiateTag:                    p.initiateTag,
		advertisedReceiverWindowCredit: p.receiveCredit,
		numOutboundStreams:             p.numOutboundStreams,
		numInboundStreams:              p.numInboundStreams,
		initialTSN:                     p.initialTSN,
	}}

	var extensions []chunkType
	if p.forwardTSN {
		extensions = append(extensions, ctForwardTSN)
	}
	if p.interleaving {
		extensions = append(extensions, ctIData)
	}
	if p.iForwardTSN {
		extensions = append(extensions, ctIForwardTSN)
	}
	if len(extensions) > 0 {
		init.params = append(init.params, &paramSupportedExtensions{ChunkTypes: extensions})
	}
	if p.zeroChecksum {
		init.params = append(init.params, &paramZeroChecksumAcceptable{edmid: dtlsErrorDetectionMethod})
	}

	return init
}

// testAssociationSetup declares how the driver constructs an association.
type testAssociationSetup struct {
	// config and options go through the server settings pipeline. When
	// config.NetConn is nil the driver supplies its own connection.
	config  Config
	options []AssociationOption
	// localTSN pins the local initial TSN when hasLocalTSN is set; otherwise
	// the constructor draws it at random.
	localTSN    uint32
	hasLocalTSN bool
	// localTag pins the association's own verification tag when hasLocalTag is
	// set; otherwise the constructor draws it at random.
	localTag    uint32
	hasLocalTag bool
}

// newUnestablishedTestAssociation constructs a CLOSED association and registers
// the driver's cleanup.
func newUnestablishedTestAssociation(t *testing.T, setup testAssociationSetup) *Association {
	t.Helper()

	var ownConn *driverConn
	cfg := setup.config
	if cfg.NetConn == nil {
		ownConn = newDriverConn()
		cfg.NetConn = ownConn
	}

	serverOpts := make([]ServerOption, 0, len(setup.options)+1)
	serverOpts = append(serverOpts, cfg)
	for _, opt := range setup.options {
		serverOpts = append(serverOpts, opt)
	}
	built, err := resolveServerSettings(serverOpts...)
	require.NoError(t, err)

	// The draws keep production's order: the initial TSN, then the tag.
	tsn := setup.localTSN
	if !setup.hasLocalTSN {
		tsn = globalMathRandomGenerator.Uint32()
	}
	tag := setup.localTag
	if !setup.hasLocalTag {
		tag = generateInitiateTag()
	}
	assoc := newAssociationFromSettingsWithTagAndTSN(built, tag, tsn)

	t.Cleanup(func() {
		assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })
		assoc.closeAllTimers()
		if ownConn != nil {
			_ = ownConn.Close()
		}
	})

	return assoc
}

// peerPacket builds a packet as the association's peer sends it: the port pair
// swapped and the association's own verification tag. It is the inbound
// counterpart of createPacket, which builds the association's outbound packet.
func peerPacket(a *Association, chunks []chunk) *packet {
	return &packet{
		sourcePort:      a.destinationPort,
		destinationPort: a.sourcePort,
		verificationTag: a.myVerificationTag,
		chunks:          chunks,
	}
}

// establishTestAssociationLocked establishes assoc against peer through the
// production establishment step. The caller holds the association lock.
func establishTestAssociationLocked(t *testing.T, assoc *Association, peer testPeer) {
	t.Helper()

	local := &chunkInit{}
	local.initialTSN = assoc.outboundTSNLedger.nextTSN()
	local.numOutboundStreams = assoc.myMaxNumOutboundStreams
	local.numInboundStreams = assoc.myMaxNumInboundStreams
	local.initiateTag = assoc.myVerificationTag
	local.advertisedReceiverWindowCredit = assoc.maxReceiveBufferSize
	setSupportedExtensions(&local.chunkInitCommon, assoc.localInterleaving)
	if assoc.recvZeroChecksum {
		local.params = append(local.params, &paramZeroChecksumAcceptable{edmid: dtlsErrorDetectionMethod})
	}

	require.NoError(t, assoc.establishFromInits(local, peer.init()))
}

// establishTestAssociation takes the association lock and establishes assoc against peer.
func establishTestAssociation(t *testing.T, assoc *Association, peer testPeer) {
	t.Helper()

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	establishTestAssociationLocked(t, assoc, peer)
}

// newEstablishedTestAssociation constructs an association and establishes it against peer.
func newEstablishedTestAssociation(t *testing.T, setup testAssociationSetup, peer testPeer) *Association {
	t.Helper()

	assoc := newUnestablishedTestAssociation(t, setup)
	establishTestAssociation(t, assoc, peer)

	return assoc
}

// requireGatheredChunkTypes runs the writer once and requires one gathered
// packet per want entry, each with exactly those chunk types in order.
func requireGatheredChunkTypes(t *testing.T, assoc *Association, want ...[]chunkType) [][]byte {
	t.Helper()

	raw, _ := assoc.gatherOutbound()
	got := make([][]chunkType, 0, len(raw))
	for _, wire := range raw {
		require.GreaterOrEqual(t, len(wire), packetHeaderSize)
		var types []chunkType
		for offset := packetHeaderSize; offset < len(wire); {
			require.GreaterOrEqual(t, len(wire)-offset, chunkHeaderSize)
			length := int(binary.BigEndian.Uint16(wire[offset+2:]))
			require.GreaterOrEqual(t, length, chunkHeaderSize)
			types = append(types, chunkType(wire[offset]))
			offset += length + getPadding(length)
		}
		got = append(got, types)
	}
	if want == nil {
		want = [][]chunkType{}
	}
	require.Equal(t, want, got)

	return raw
}

// driverConn is the driver's connection: reads block until it is closed and
// writes are discarded.
type driverConn struct {
	closed    chan struct{}
	closeOnce sync.Once
}

func newDriverConn() *driverConn {
	return &driverConn{closed: make(chan struct{})}
}

func (c *driverConn) Read([]byte) (int, error) {
	<-c.closed

	return 0, net.ErrClosed
}

func (c *driverConn) Write(p []byte) (int, error) {
	return len(p), nil
}

func (c *driverConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })

	return nil
}

func (c *driverConn) LocalAddr() net.Addr  { return driverAddr{} }
func (c *driverConn) RemoteAddr() net.Addr { return driverAddr{} }

func (c *driverConn) SetDeadline(time.Time) error      { return nil }
func (c *driverConn) SetReadDeadline(time.Time) error  { return nil }
func (c *driverConn) SetWriteDeadline(time.Time) error { return nil }

type driverAddr struct{}

func (driverAddr) Network() string { return "driver" }
func (driverAddr) String() string  { return "driver" }
