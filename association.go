// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/randutil"
)

// Port 5000 shows up in examples for SDPs used by WebRTC. Since this implementation
// assumes it will be used by DTLS over UDP, the port is only meaningful for de-multiplexing
// but more-so verification.
// Example usage: https://www.rfc-editor.org/rfc/rfc8841.html#section-13.1-2
const defaultSCTPSrcDstPort = 5000

// Use global random generator to properly seed by crypto grade random.
var globalMathRandomGenerator = randutil.NewMathRandomGenerator()

// Generates a non-zero Initiate tag.
func generateInitiateTag() uint32 {
	for {
		if u := globalMathRandomGenerator.Uint32(); u != 0 {
			return u
		}
	}
}

// Association errors.
var (
	ErrChunk                         = errors.New("abort chunk, with following errors")
	ErrShutdownNonEstablished        = errors.New("shutdown called in non-established state")
	ErrAssociationClosedBeforeConn   = errors.New("association closed before connecting")
	ErrAssociationClosed             = errors.New("association closed")
	ErrSilentlyDiscard               = errors.New("silently discard")
	ErrInitNotStoredToSend           = errors.New("the init not stored to send")
	ErrCookieEchoNotStoredToSend     = errors.New("cookieEcho not stored to send")
	ErrSCTPPacketSourcePortZero      = errors.New("sctp packet must not have a source port of 0")
	ErrSCTPPacketDestinationPortZero = errors.New("sctp packet must not have a destination port of 0")
	ErrInitChunkBundled              = errors.New("init chunk must not be bundled with any other chunk")
	ErrInitChunkVerifyTagNotZero     = errors.New(
		"init chunk expects a verification tag of 0 on the packet when out-of-the-blue",
	)
	ErrHandleInitState            = errors.New("todo: handle Init when in state")
	ErrInitAckNoCookie            = errors.New("no cookie in InitAck")
	ErrInflightQueueTSNPop        = errors.New("unable to be popped from inflight queue TSN")
	ErrTSNRequestNotExist         = errors.New("requested non-existent TSN")
	ErrResetPacketInStateNotExist = errors.New("sending reset packet in non-established state")
	ErrParamterType               = errors.New("unexpected parameter type")
	ErrPayloadDataStateNotExist   = errors.New("sending payload data in non-established state")
	ErrChunkTypeUnhandled         = errors.New("unhandled chunk type")
	ErrHandshakeInitAck           = errors.New("handshake failed (INIT ACK)")
	ErrHandshakeCookieEcho        = errors.New("handshake failed (COOKIE ECHO)")
	ErrTooManyReconfigRequests    = errors.New("too many outstanding reconfig requests")

	// ErrStreamIdentifierOutOfRange reports a stream open or write outside the negotiated range.
	ErrStreamIdentifierOutOfRange = errors.New("stream identifier out of range")

	// ErrAssociationRestarted reports a write interrupted by a peer restart.
	ErrAssociationRestarted = errors.New("remote SCTP association restarted")
)

const (
	receiveMTU            uint32 = 8192 // MTU for inbound packet (from DTLS)
	initialMTU            uint32 = 1191 // initial MTU for outgoing packets (to DTLS)
	initialRecvBufSize    uint32 = 1024 * 1024
	commonHeaderSize      uint32 = packetHeaderSize
	dataChunkHeaderSize   uint32 = chunkHeaderSize + payloadDataHeaderSize
	iDataChunkHeaderSize  uint32 = chunkHeaderSize + iDataHeaderSize
	defaultMaxMessageSize uint32 = 65536
)

func payloadDataChunkHeaderSize(useInterleaving bool) uint32 {
	if useInterleaving {
		return iDataChunkHeaderSize
	}

	return dataChunkHeaderSize
}

func maxPayloadSizeForMTU(mtu uint32, useInterleaving bool) uint32 {
	headerSize := commonHeaderSize + payloadDataChunkHeaderSize(useInterleaving)
	if mtu <= headerSize {
		return 0
	}

	payloadSize := mtu - headerSize

	return payloadSize - payloadSize%paddingMultiple
}

func validateMTU(mtu uint32) error {
	if mtu == 0 {
		return errZeroMTUOption
	}
	if maxPayloadSizeForMTU(mtu, true) == 0 {
		return errMTUTooSmallOption
	}

	return nil
}

// PartialReliabilityMode indicates the negotiated partial reliability mode.
type PartialReliabilityMode int

// PartialReliabilityMode values.
const (
	PartialReliabilityModeNone PartialReliabilityMode = iota
	PartialReliabilityModeForwardTSN
	PartialReliabilityModeIForwardTSN
)

// AssociationMetadata describes negotiated association capabilities.
type AssociationMetadata struct {
	// MessageInterleavingEnabled indicates whether RFC 8260 user message interleaving was negotiated.
	MessageInterleavingEnabled bool `json:"messageInterleavingEnabled"`

	// PartialReliabilityMode indicates which FORWARD-TSN variant is active.
	PartialReliabilityMode PartialReliabilityMode `json:"partialReliabilityMode"`

	// ZeroChecksumSendingEnabled indicates whether outgoing packets use zero checksum.
	ZeroChecksumSendingEnabled bool `json:"zeroChecksumSendingEnabled"`

	// ZeroChecksumReceivingEnabled indicates whether incoming packets may use zero checksum.
	ZeroChecksumReceivingEnabled bool `json:"zeroChecksumReceivingEnabled"`
}

// association state enums.
const (
	closed uint32 = iota
	cookieWait
	cookieEchoed
	established
	shutdownAckSent
	shutdownPending
	shutdownReceived
	shutdownSent
)

// retransmission timer IDs.
const (
	timerT1Init int = iota
	timerT1Cookie
	timerT2Shutdown
	timerT3RTX
	timerReconfig
)

// ack mode (for testing).
const (
	ackModeNormal int = iota
	ackModeNoDelay
	ackModeAlwaysDelay
)

// ack transmission state.
const (
	ackStateIdle      int = iota // ack timer is off
	ackStateImmediate            // will send ack immediately
	ackStateDelay                // ack timer is on (ack is being delayed)
)

// other constants.
const (
	acceptChSize = 16
	// avgChunkSize is an estimate of the average chunk size. There is no theory behind
	// this estimate.
	avgChunkSize = 500
	// minTSNOffset is the minimum offset over the cummulative TSN that we will enqueue
	// irrespective of the receive buffer size
	// see getMaxTSNOffset.
	minTSNOffset = 2000
	// maxTSNOffset is the maximum offset over the cummulative TSN that we will enqueue
	// irrespective of the receive buffer size
	// see getMaxTSNOffset.
	maxTSNOffset = 40000
	// maxReconfigRequests is the maximum number of reconfig requests we will keep outstanding.
	maxReconfigRequests = 1000
)

func getAssociationStateString(assoc uint32) string {
	switch assoc {
	case closed:
		return "Closed"
	case cookieWait:
		return "CookieWait"
	case cookieEchoed:
		return "CookieEchoed"
	case established:
		return "Established"
	case shutdownPending:
		return "ShutdownPending"
	case shutdownSent:
		return "ShutdownSent"
	case shutdownReceived:
		return "ShutdownReceived"
	case shutdownAckSent:
		return "ShutdownAckSent"
	default:
		return fmt.Sprintf("Invalid association state %d", assoc)
	}
}

// Association represents an SCTP association
// 13.2.  Parameters Necessary per Association (i.e., the TCB)
//
//	Peer        : Tag value to be sent in every packet and is received
//	Verification: in the INIT or INIT ACK chunk.
//	Tag         :
//	State       : A state variable indicating what state the association
//	            : is in, i.e., COOKIE-WAIT, COOKIE-ECHOED, ESTABLISHED,
//	            : SHUTDOWN-PENDING, SHUTDOWN-SENT, SHUTDOWN-RECEIVED,
//	            : SHUTDOWN-ACK-SENT.
//
// Note: No "CLOSED" state is illustrated since if a
// association is "CLOSED" its TCB SHOULD be removed.
// Note: By nature of an Association being constructed with one net.Conn,
// it is not a multi-home supporting implementation of SCTP.
type Association struct {
	bytesReceived atomic.Uint64
	bytesSent     atomic.Uint64

	lock sync.RWMutex

	netConn          net.Conn
	netConnCloseOnce sync.Once
	netConnCloseErr  error

	peerVerificationTag uint32
	myVerificationTag   uint32
	state               uint32
	initialTSN          uint32
	minTSN2MeasureRTT   uint32 // for RTT measurement
	willSendForwardTSN  bool
	willRetransmitFast  bool

	willSendShutdown         bool
	willSendShutdownAck      bool
	willSendShutdownComplete bool
	shutdownCompletePending  bool

	willSendAbort      bool
	willSendAbortCause errorCause
	abortSentOnce      sync.Once
	abortSentCh        chan struct{}

	// Reconfig
	outgoingResets      outgoingResetOwner
	reconfigRequests    map[uint32]*paramOutgoingResetRequest
	completedPeerRSN    uint32
	hasCompletedPeerRSN bool

	// Non-RFC internal data
	sourcePort              uint16
	destinationPort         uint16
	myMaxNumInboundStreams  uint16
	myMaxNumOutboundStreams uint16
	myCookie                *paramStateCookie
	restartCookies          restartCookieSealer
	restartGeneration       uint64
	inboundTSNLedger        *inboundTSNLedger
	outboundTSNLedger       outboundTSNLedger
	pendingQueue            *pendingQueue
	controlQueue            *controlQueue
	mtu                     uint32
	maxPayloadSize          uint32       // max DATA chunk payload size
	srtt                    atomic.Value // type float64
	useForwardTSN           bool
	useIForwardTSN          bool
	useInterleaving         bool
	localInterleaving       bool
	peerInterleaving        bool
	peerForwardTSN          bool
	peerIForwardTSN         bool
	sendZeroChecksum        bool
	recvZeroChecksum        bool

	// Congestion control parameters
	maxReceiveBufferSize      uint32
	maxMessageSize            uint32
	maxReassemblyQueueEntries uint32
	congestionWindow          congestionWindow
	rwnd                      uint32 // calculated peer's receiver windows size
	fastRtxWnd                uint32 // Send window for fast retransmit

	// RTX & Ack timer
	rtoMgr     *rtoManager
	t1Init     *rtxTimer
	t1Cookie   *rtxTimer
	t2Shutdown *rtxTimer
	t3RTX      *rtxTimer
	tReconfig  *rtxTimer
	ackTimer   *ackTimer

	// RACK / TLP state
	rackDetector rackDetector

	// Unified timer for RACK and PTO driven by a single goroutine.
	// Deadlines and timersClosed are protected with timerMu.
	timerMu       sync.Mutex
	timerUpdateCh chan struct{}
	rackDeadline  time.Time
	ptoDeadline   time.Time
	timersClosed  bool

	// Chunks stored for retransmission
	storedInit       *chunkInit
	storedCookieEcho *chunkCookieEcho

	activeStreamCounts streamCounts
	responderStreams   responderStreamProposal

	streams        map[uint16]*Stream
	dormantInbound dormantInboundStreams

	acceptCh             chan *Stream
	readLoopCloseCh      chan struct{}
	awakeWriteLoopCh     chan struct{}
	closeWriteLoopCh     chan struct{}
	handshakeCompletedCh chan error
	handshakeCompleted   bool

	closeWriteLoopOnce sync.Once

	// local error
	silentError error

	ackState int
	ackMode  int // for testing

	// stats
	stats *associationStats

	// per inbound packet context
	delayedAckTriggered       bool
	immediateAckTriggered     bool
	shutdownResponseTriggered bool
	inboundReplies            *inboundPacketReplies
	closingReplies            []closingReply
	receivingPacket           bool
	shutdownAfterInput        bool

	blockWrite   bool
	writePending bool
	writeNotify  chan struct{}

	name string
	log  logging.LeveledLogger

	burstMitigation burstMitigation
}

type snapConfig struct {
	// Local and remote SCTP init to use for SNAP
	localInit  []byte
	remoteInit []byte
}

// Config collects the arguments to createAssociation construction into
// a single structure.
//
// When passed as a ServerOption or ClientOption, a Config overwrites
// BlockWrite, EnableZeroChecksum, the RACK settings, and the interleaving
// stream scheduler settings (and for clients, the SNAP tokens) even when
// they are zero. Other fields, including RTOMax, apply only when nonzero.
// Place Config before With* options to keep values set by those options.
type Config struct { //nolint:recvcheck // implements ServerOption/ClientOption by value while internal helpers mutate *Config
	LoggerFactory logging.LoggerFactory
	Name          string
	NetConn       net.Conn
	BlockWrite    bool
	// EnableZeroChecksum enables RFC 9653 and should only be used when SCTP is carried over DTLS.
	EnableZeroChecksum bool
	MTU                uint32

	// congestion control configuration
	MaxReceiveBufferSize uint32
	MaxMessageSize       uint32
	// RTOMax is the maximum retransmission timeout in milliseconds.
	// Zero (including negative zero) leaves the default or any earlier value in place;
	// a nonzero value must be finite and representable as a positive time.Duration
	// (at least 1 ns and below 2^63 ns). When RTOMax is set and the minimum is omitted,
	// the resolved minimum yields to min(1000 ms, RTOMax).
	RTOMax float64
	// Minimum congestion window
	MinCwnd uint32
	// Send window for fast retransmit
	FastRtxWnd uint32
	// Step of congestion window increase at Congestion Avoidance
	CwndCAStep uint32

	// RACK config options
	rack rackSettings

	// User message interleaving config options
	interleaving *interleavingSettings

	// Reassembly queue config options
	maxReassemblyQueueEntries uint32

	// Minimum retransmission timeout in milliseconds, set with WithRTOMin.
	// Zero leaves the default in place; when set with an omitted RTOMax,
	// the resolved maximum yields to max(60000 ms, rtoMin).
	rtoMin float64

	// Initial retransmission timeout in milliseconds, set with WithRTOInitial.
	// Zero leaves the package-level default (or any earlier value) in place.
	rtoInitial float64

	// SNAP/sctp-init
	snapConfig *snapConfig

	enableInterleaving    bool
	enableInterleavingSet bool
}

// Server accepts a SCTP stream over a conn.
//
// Deprecated: Use ServerWithOptions instead.
func Server(config Config) (*Association, error) {
	return ServerWithOptions(config)
}

// ServerWithOptions accepts a SCTP stream over a conn.
func ServerWithOptions(opts ...ServerOption) (*Association, error) {
	assoc, err := createServerAssociation(opts...)
	if err != nil {
		return nil, err
	}
	assoc.initServer()

	select {
	case err := <-assoc.handshakeCompletedCh:
		return assoc.finishHandshake(err)
	case <-assoc.readLoopCloseCh:
		return assoc.handshakeResultOrClosed()
	}
}

// Client opens a SCTP stream over a conn.
//
// Deprecated: Use ClientWithOptions instead.
func Client(config Config) (*Association, error) {
	return ClientWithOptions(config)
}

// ClientWithOptions opens a SCTP stream over a conn.
func ClientWithOptions(opts ...ClientOption) (*Association, error) {
	return ClientContext(context.Background(), opts...)
}

// snapEnabled reports whether both SNAP tokens are present, i.e. the handshake was
// negotiated out of band.
func (c *Config) snapEnabled() bool {
	return c.snapConfig != nil && len(c.snapConfig.remoteInit) != 0 && len(c.snapConfig.localInit) != 0
}

// createSNAPAssociation establishes an association using out-of-band handshake tokens.
func createSNAPAssociation(ctx context.Context, config *Config) (*Association, error) {
	// SNAP, aka sctp-init in the SDP.
	remote := &chunkInit{}
	err := remote.unmarshal(config.snapConfig.remoteInit)
	if err != nil {
		return nil, err
	}
	local := &chunkInit{}
	err = local.unmarshal(config.snapConfig.localInit)
	if err != nil {
		return nil, err
	}
	if err = remote.checkStreamCounts(); err != nil {
		return nil, err
	}
	if err = local.checkStreamCounts(); err != nil {
		return nil, err
	}
	assoc := createAssociationFromConfigWithTsn(config, local.initialTSN)
	if err = assoc.initWithOutOfBandTokens(local, remote); err != nil {
		assoc.closeAsync()

		return nil, err
	}
	if err = ctx.Err(); err != nil {
		assoc.closeAsync()

		return nil, err
	}

	return assoc, nil
}

// ClientContext opens a SCTP stream over a conn.
// The context controls establishment only; canceling it after this function
// returns successfully does not close the association.
// If ctx is already done, no association is started and the conn is left open.
// If ctx is done during establishment, ctx.Err() is returned and the association
// is closed in the background so a blocking conn cannot stall the caller.
func ClientContext(ctx context.Context, opts ...ClientOption) (*Association, error) {
	config, err := buildClientConfig(opts...)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if config.snapEnabled() {
		return createSNAPAssociation(ctx, config)
	}
	assoc, err := createAssociationFromConfig(config)
	if err != nil {
		return nil, err
	}

	assoc.initClient()

	select {
	case <-ctx.Done():
		assoc.log.Errorf("[%s] client handshake canceled: state=%s", assoc.name, getAssociationStateString(assoc.getState()))
		assoc.closeAsync()

		return nil, ctx.Err()
	case err := <-assoc.handshakeCompletedCh:
		return assoc.finishHandshake(err)
	case <-assoc.readLoopCloseCh:
		return assoc.handshakeResultOrClosed()
	}
}

// applyDefaults applies default values to the config.
func (c *Config) applyDefaults() {
	if c.LoggerFactory == nil {
		c.LoggerFactory = logging.NewDefaultLoggerFactory()
	}
	if c.MaxReceiveBufferSize == 0 {
		c.MaxReceiveBufferSize = initialRecvBufSize
	}
	if c.MaxMessageSize == 0 {
		c.MaxMessageSize = defaultMaxMessageSize
	}
	if c.MTU == 0 {
		c.MTU = initialMTU
	}
	if !c.enableInterleavingSet {
		c.enableInterleaving = true
	}
	if c.interleaving == nil {
		c.interleaving = &interleavingSettings{}
	}
	if c.interleaving.newStreamScheduler == nil {
		setWeightedFairQueueingStreamScheduler(c.interleaving)
	}
}

func createServerAssociation(opts ...ServerOption) (*Association, error) {
	cfg, err := buildServerConfig(opts...)
	if err != nil {
		return nil, err
	}

	return createAssociationFromConfig(cfg)
}

func (a *Association) initServer() {
	a.lock.Lock()
	defer a.lock.Unlock()

	go a.readLoop()
	go a.writeLoop()
}

func (c Config) applyRTOBounds(cfg *Config) error {
	if c.RTOMax != 0 {
		if !isValidRTOBound(c.RTOMax) {
			return errInvalidRTOMax
		}
		cfg.RTOMax = c.RTOMax
	}
	if c.rtoMin != 0 {
		if !isValidRTOBound(c.rtoMin) {
			return errInvalidRTOMin
		}
		cfg.rtoMin = c.rtoMin
	}
	if c.rtoInitial != 0 {
		if !isValidRTOBound(c.rtoInitial) {
			return errInvalidRTOInitial
		}
		cfg.rtoInitial = c.rtoInitial
	}

	return nil
}

func (c *Config) validateRTOBounds() error {
	if c.rtoMin != 0 && c.RTOMax != 0 && c.rtoMin > c.RTOMax {
		return errInvalidRTOBounds
	}

	return nil
}

// mergeInto merges c, used as a ServerOption or ClientOption, into the
// accumulated settings cfg. It is the single body behind Config.applyServer and
// Config.applyClient, and each field follows one of three rules:
//
//   - Nonzero-wins: LoggerFactory, Name, NetConn, MTU, MaxReceiveBufferSize,
//     MaxMessageSize, maxReassemblyQueueEntries, RTOMax, rtoMin, rtoInitial,
//     MinCwnd, FastRtxWnd and CwndCAStep replace the accumulated value only when
//     nonzero, after validation where a validator exists (MTU and the three RTO
//     values).
//   - Unconditional overwrite: BlockWrite, EnableZeroChecksum, the RACK
//     settings and the interleaving settings replace the accumulated value even
//     when zero. The interleaving settings are cloned; nil becomes empty
//     settings, which the pipeline's second default pass completes.
//   - Flag guard: enableInterleaving replaces the accumulated value only when
//     c's enableInterleavingSet is true.
//
// Checks run in the order MTU, RTOMax, rtoMin, rtoInitial, and the first
// failure is returned. The SNAP tokens are not merged here; applyClient alone
// copies them, and only after mergeInto succeeds.
func (c Config) mergeInto(cfg *Config) error {
	if c.LoggerFactory != nil {
		cfg.LoggerFactory = c.LoggerFactory
	}
	if c.Name != "" {
		cfg.Name = c.Name
	}
	if c.NetConn != nil {
		cfg.NetConn = c.NetConn
	}

	cfg.BlockWrite = c.BlockWrite
	cfg.EnableZeroChecksum = c.EnableZeroChecksum

	if c.MTU != 0 {
		if err := validateMTU(c.MTU); err != nil {
			return err
		}
		cfg.MTU = c.MTU
	}
	if c.MaxReceiveBufferSize != 0 {
		cfg.MaxReceiveBufferSize = c.MaxReceiveBufferSize
	}
	if c.MaxMessageSize != 0 {
		cfg.MaxMessageSize = c.MaxMessageSize
	}
	if c.maxReassemblyQueueEntries != 0 {
		cfg.maxReassemblyQueueEntries = c.maxReassemblyQueueEntries
	}
	if err := c.applyRTOBounds(cfg); err != nil {
		return err
	}
	if c.MinCwnd != 0 {
		cfg.MinCwnd = c.MinCwnd
	}
	if c.FastRtxWnd != 0 {
		cfg.FastRtxWnd = c.FastRtxWnd
	}
	if c.CwndCAStep != 0 {
		cfg.CwndCAStep = c.CwndCAStep
	}

	cfg.rack = c.rack
	cfg.interleaving = cloneInterleavingSettings(c.interleaving)
	if c.enableInterleavingSet {
		cfg.enableInterleaving = c.enableInterleaving
		cfg.enableInterleavingSet = true
	}

	return nil
}

// applyServer allows the exported Config to act as a ServerOption.
func (c Config) applyServer(cfg *Config) error {
	return c.mergeInto(cfg)
}

// settingsRole names the caller settings are resolved for. Only the server and
// client roles require a NetConn; the out-of-band token role never constructs
// an association.
type settingsRole int

const (
	serverSettingsRole settingsRole = iota
	clientSettingsRole
	tokenSettingsRole
)

// resolveSettings is the single pipeline from caller options to settings. It
// applies defaults, then each non-nil option in order with apply, then defaults
// again, then the RTO pair check, then the role's NetConn check. Errors
// therefore come in that order: the first failing option, errInvalidRTOBounds,
// errNilNetConn. It never constructs an association or starts a goroutine.
//
// The type parameter exists only because ServerOption and ClientOption carry
// differently named methods; apply is ServerOption.applyServer or
// ClientOption.applyClient.
func resolveSettings[O any](role settingsRole, opts []O, apply func(O, *Config) error) (*Config, error) {
	cfg := &Config{}
	cfg.applyDefaults()

	for _, opt := range opts {
		if any(opt) == nil {
			continue
		}
		if err := apply(opt, cfg); err != nil {
			return nil, err
		}
	}

	cfg.applyDefaults()

	if err := cfg.validateRTOBounds(); err != nil {
		return nil, err
	}

	if role != tokenSettingsRole && cfg.NetConn == nil {
		return nil, errNilNetConn
	}

	return cfg, nil
}

func buildServerConfig(opts ...ServerOption) (*Config, error) {
	return resolveSettings(serverSettingsRole, opts, ServerOption.applyServer)
}

func (a *Association) initClient() {
	a.lock.Lock()
	defer a.lock.Unlock()

	go a.readLoop()
	go a.writeLoop()

	init := &chunkInit{}
	init.initialTSN = a.outboundTSNLedger.nextTSN()
	init.numOutboundStreams = a.myMaxNumOutboundStreams
	init.numInboundStreams = a.myMaxNumInboundStreams
	init.initiateTag = a.myVerificationTag
	init.advertisedReceiverWindowCredit = a.maxReceiveBufferSize
	setSupportedExtensions(&init.chunkInitCommon, a.localInterleaving)

	if a.recvZeroChecksum {
		init.params = append(init.params, &paramZeroChecksumAcceptable{edmid: dtlsErrorDetectionMethod})
	}

	a.storedInit = init

	err := a.sendInit()
	if err != nil {
		a.log.Errorf("[%s] failed to send init: %s", a.name, err.Error())
	}

	// After sending the INIT chunk, "A" starts the T1-init timer and enters the COOKIE-WAIT state.
	// Note: ideally we would set state after the timer starts but since we don't do this in an atomic
	// set + timer-start, it's safer to just set the state first so that we don't have a timer expiration
	// race.
	a.setState(cookieWait)
	a.t1Init.start(a.rtoMgr.getRTO())
}

// applyClient allows the exported Config to act as a ClientOption. It merges
// like applyServer and then, only when the merge succeeded, overwrites the SNAP
// tokens even when they are nil.
func (c Config) applyClient(cfg *Config) error {
	if err := c.mergeInto(cfg); err != nil {
		return err
	}

	cfg.snapConfig = c.snapConfig

	return nil
}

func buildClientConfig(opts ...ClientOption) (*Config, error) {
	return resolveSettings(clientSettingsRole, opts, ClientOption.applyClient)
}

func createAssociationFromConfig(cfg *Config) (*Association, error) {
	if cfg.MTU != 0 {
		if err := validateMTU(cfg.MTU); err != nil {
			return nil, err
		}
	}

	tsn := globalMathRandomGenerator.Uint32()

	return createAssociationFromConfigWithTsn(cfg, tsn), nil
}

func createAssociationFromConfigWithTsn(cfg *Config, tsn uint32) *Association {
	maxReceiveBufferSize := cfg.MaxReceiveBufferSize
	if maxReceiveBufferSize == 0 {
		maxReceiveBufferSize = initialRecvBufSize
	}

	maxMessageSize := cfg.MaxMessageSize
	if maxMessageSize == 0 {
		maxMessageSize = defaultMaxMessageSize
	}

	mtu := cfg.MTU
	if mtu == 0 {
		mtu = initialMTU
	}

	initialRTO := cfg.rtoInitial
	if initialRTO == 0 {
		initialRTO = defaultRTOInitial()
	}
	rtoMgr := newRTOManager(initialRTO, cfg.rtoMin, cfg.RTOMax)
	rtoMax := rtoMgr.rtoMax
	interleaving := cfg.interleaving
	if interleaving == nil {
		interleaving = &interleavingSettings{}
		setWeightedFairQueueingStreamScheduler(interleaving)
	}

	assoc := &Association{
		netConn:                   cfg.NetConn,
		maxReceiveBufferSize:      maxReceiveBufferSize,
		maxMessageSize:            maxMessageSize,
		maxReassemblyQueueEntries: cfg.maxReassemblyQueueEntries,
		congestionWindow:          newCongestionWindow(cfg.MinCwnd, cfg.CwndCAStep, initialCongestionWindow(mtu)),
		fastRtxWnd:                cfg.FastRtxWnd,

		myMaxNumOutboundStreams: math.MaxUint16,
		myMaxNumInboundStreams:  math.MaxUint16,

		inboundTSNLedger:     newInboundTSNLedger(getMaxTSNOffset(maxReceiveBufferSize), selectiveAckEntryCapacity(mtu)),
		outboundTSNLedger:    newOutboundTSNLedger(tsn),
		pendingQueue:         newPendingQueue(interleaving.newStreamScheduler),
		controlQueue:         newControlQueue(),
		mtu:                  mtu,
		maxPayloadSize:       maxPayloadSizeForMTU(mtu, false),
		myVerificationTag:    generateInitiateTag(),
		initialTSN:           tsn,
		minTSN2MeasureRTT:    tsn,
		state:                closed,
		rtoMgr:               rtoMgr,
		streams:              map[uint16]*Stream{},
		outgoingResets:       newOutgoingResetOwner(tsn),
		reconfigRequests:     map[uint32]*paramOutgoingResetRequest{},
		acceptCh:             make(chan *Stream, acceptChSize),
		readLoopCloseCh:      make(chan struct{}),
		awakeWriteLoopCh:     make(chan struct{}, 1),
		closeWriteLoopCh:     make(chan struct{}),
		handshakeCompletedCh: make(chan error, 1),
		recvZeroChecksum:     cfg.EnableZeroChecksum,
		localInterleaving:    cfg.enableInterleaving,
		silentError:          ErrSilentlyDiscard,
		stats:                &associationStats{},
		log:                  cfg.LoggerFactory.NewLogger("sctp"),
		name:                 cfg.Name,
		blockWrite:           cfg.BlockWrite,
		writeNotify:          make(chan struct{}, 1),
		abortSentCh:          make(chan struct{}),
	}

	assoc.rackDetector = newRACKDetector(cfg.rack)

	assoc.timerUpdateCh = make(chan struct{}, 1)
	go assoc.timerLoop()

	if assoc.name == "" {
		assoc.name = fmt.Sprintf("%p", assoc)
	}

	assoc.log.Tracef("[%s] updated cwnd=%d ssthresh=%d inflight=%d (INI)",
		assoc.name, assoc.CWND(), assoc.congestionWindow.slowStartThreshold(), assoc.outboundTSNLedger.outstandingBytes())

	assoc.srtt.Store(float64(0))
	assoc.t1Init = newRTXTimer(timerT1Init, assoc, &assoc.lock, maxInitRetrans, rtoMax)
	assoc.t1Cookie = newRTXTimer(timerT1Cookie, assoc, &assoc.lock, maxInitRetrans, rtoMax)
	assoc.t2Shutdown = newRTXTimer(timerT2Shutdown, assoc, &assoc.lock, noMaxRetrans, rtoMax)
	assoc.t3RTX = newRTXTimer(timerT3RTX, assoc, &assoc.lock, noMaxRetrans, rtoMax)
	assoc.t3RTX.rtoMgr = assoc.rtoMgr
	assoc.tReconfig = newRTXTimer(timerReconfig, assoc, &assoc.lock, noMaxRetrans, rtoMax)
	assoc.ackTimer = newAckTimer(assoc, &assoc.lock)

	return assoc
}

// streamCounts are always from the local endpoint's perspective.
type streamCounts struct {
	outbound uint16
	inbound  uint16
}

type responderStreamProposal struct {
	counts streamCounts
	cookie *paramStateCookie
}

func (a *Association) currentStreamCounts() streamCounts {
	return streamCounts{outbound: a.myMaxNumOutboundStreams, inbound: a.myMaxNumInboundStreams}
}

func negotiateStreamCounts(local streamCounts, peer *chunkInitCommon) streamCounts {
	return streamCounts{
		outbound: min(local.outbound, peer.numInboundStreams),
		inbound:  min(local.inbound, peer.numOutboundStreams),
	}
}

func (a *Association) initWithOutOfBandTokens(localInit *chunkInit, remoteInit *chunkInit) error {
	a.lock.Lock()
	defer a.lock.Unlock()

	go a.readLoop()
	go a.writeLoop()

	a.sourcePort = defaultSCTPSrcDstPort
	a.destinationPort = defaultSCTPSrcDstPort

	localExtensions := getSupportedExtensions(localInit.params)
	a.localInterleaving = localExtensions.interleaving
	a.setPeerInit(&remoteInit.chunkInitCommon)

	offer := streamCounts{outbound: localInit.numOutboundStreams, inbound: localInit.numInboundStreams}

	return a.establish("init", negotiateStreamCounts(offer, &remoteInit.chunkInitCommon))
}

func (a *Association) setPeerInit(init *chunkInitCommon) {
	a.peerVerificationTag = init.initiateTag
	a.inboundTSNLedger.reset(init.initialTSN - 1)
	a.setRWND(init.advertisedReceiverWindowCredit)
	// RFC 9260 Sec 7.2.1
	//  o  The initial value of ssthresh MAY be arbitrarily high (for
	//     example, implementations MAY use the size of the receiver
	//     advertised window).
	a.congestionWindow.reset(a.MTU(), a.RWND())
	a.log.Debugf("[%s] initial rwnd=%d", a.name, a.RWND())
	extensions := getSupportedExtensions(init.params)
	a.peerForwardTSN = extensions.forwardTSN
	a.peerInterleaving = extensions.interleaving
	a.peerIForwardTSN = extensions.iForwardTSN
	a.sendZeroChecksum = supportsZeroChecksum(init.params)
}

func supportsZeroChecksum(params []param) bool {
	var supported bool
	for _, param := range params {
		if zeroChecksum, ok := param.(*paramZeroChecksumAcceptable); ok {
			supported = zeroChecksum.edmid == dtlsErrorDetectionMethod
		}
	}

	return supported
}

func (a *Association) logNegotiatedExtensions(stage string) {
	switch {
	case a.useInterleaving:
		a.log.Debugf("[%s] use interleaving (on %s)", a.name, stage)
		if !a.useIForwardTSN {
			a.log.Warnf("[%s] not using I-ForwardTSN (on %s)", a.name, stage)
		}
	case a.useForwardTSN:
		a.log.Debugf("[%s] use ForwardTSN (on %s)", a.name, stage)
	default:
		a.log.Warnf("[%s] not using ForwardTSN (on %s)", a.name, stage)
	}
}

// establish finalizes negotiated options and transitions the association to ESTABLISHED.
// The caller should hold the lock.
func (a *Association) establish(stage string, counts streamCounts) error {
	a.t1Init.stop()
	a.t1Cookie.stop()
	a.storedInit, a.storedCookieEcho = nil, nil

	if err := a.updateInterleavingState(); err != nil {
		return err
	}
	a.logNegotiatedExtensions(stage)
	a.myMaxNumOutboundStreams, a.myMaxNumInboundStreams = counts.outbound, counts.inbound
	if a.responderStreams.cookie != nil {
		// Respond to retransmitted COOKIE ECHOs after either exchange completes.
		a.myCookie = a.responderStreams.cookie
	}
	a.activeStreamCounts = streamCounts{}
	a.responderStreams = responderStreamProposal{}
	a.setState(established)

	return nil
}

// caller must hold a.lock.
func (a *Association) sendInit() error {
	a.log.Debugf("[%s] sending INIT", a.name)
	if a.storedInit == nil {
		return ErrInitNotStoredToSend
	}

	outbound := &packet{}
	outbound.verificationTag = 0
	a.sourcePort = defaultSCTPSrcDstPort
	a.destinationPort = defaultSCTPSrcDstPort
	outbound.sourcePort = a.sourcePort
	outbound.destinationPort = a.destinationPort

	outbound.chunks = []chunk{a.storedInit}

	a.controlQueue.push(outbound)
	a.awakeWriteLoop()

	return nil
}

// caller must hold a.lock.
func (a *Association) sendCookieEcho() error {
	if a.storedCookieEcho == nil {
		return ErrCookieEchoNotStoredToSend
	}

	a.log.Debugf("[%s] sending COOKIE-ECHO", a.name)

	outbound := &packet{}
	outbound.verificationTag = a.peerVerificationTag
	outbound.sourcePort = a.sourcePort
	outbound.destinationPort = a.destinationPort
	outbound.chunks = []chunk{a.storedCookieEcho}

	a.controlQueue.push(outbound)
	a.awakeWriteLoop()

	return nil
}

// Shutdown initiates the shutdown sequence. The method blocks until the
// shutdown sequence is completed and the connection is closed, or until the
// passed context is done, in which case the context's error is returned.
func (a *Association) Shutdown(ctx context.Context) error {
	a.log.Debugf("[%s] closing association..", a.name)

	a.lock.Lock()

	state := a.getState()

	if state != established {
		a.lock.Unlock()

		return fmt.Errorf("%w: shutdown %s", ErrShutdownNonEstablished, a.name)
	}

	// Attempt a graceful shutdown.
	a.setState(shutdownPending)
	a.unblockPendingWrites()

	if a.receivingPacket {
		a.shutdownAfterInput = true
		if r := a.inboundReplies; r != nil {
			r.closing = true
			// A final SACK can make SHUTDOWN part of this input. Honor reset
			// results already committed before the local request arrived.
			a.shutdownAfterInput = !a.hasPendingOrInflightData() ||
				r.remaining < chunkHeaderSize+cumulativeTSNAckLength
		}
	} else if !a.hasPendingOrInflightData() {
		// No more outstanding, send shutdown.
		a.willSendShutdown = true
		a.setState(shutdownSent)
	}

	a.awakeWriteLoop()
	a.lock.Unlock()

	select {
	case <-a.closeWriteLoopCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close ends the SCTP Association and cleans up any state.
func (a *Association) Close() error {
	a.log.Debugf("[%s] closing association..", a.name)

	err := a.close()

	// Wait for readLoop to end
	<-a.readLoopCloseCh

	a.log.Debugf("[%s] association closed", a.name)
	a.log.Debugf("[%s] stats nPackets (in) : %d", a.name, a.stats.getNumPacketsReceived())
	a.log.Debugf("[%s] stats nPackets (out) : %d", a.name, a.stats.getNumPacketsSent())
	a.log.Debugf("[%s] stats nDATAs (in) : %d", a.name, a.stats.getNumDATAs())
	a.log.Debugf("[%s] stats nSACKs (in) : %d", a.name, a.stats.getNumSACKsReceived())
	a.log.Debugf("[%s] stats nSACKs (out) : %d", a.name, a.stats.getNumSACKsSent())
	a.log.Debugf("[%s] stats nT3Timeouts : %d", a.name, a.stats.getNumT3Timeouts())
	a.log.Debugf("[%s] stats nAckTimeouts: %d", a.name, a.stats.getNumAckTimeouts())
	a.log.Debugf("[%s] stats nFastRetrans: %d", a.name, a.stats.getNumFastRetrans())

	return err
}

// closeAsync closes the association without waiting for the underlying connection.
// The deadlines unblock pending I/O and shutdown writes performed by Close.
func (a *Association) closeAsync() {
	go a.closeWithDeadlines()
}

func (a *Association) closeWithDeadlines() {
	deadline := time.Now()
	_ = a.netConn.SetReadDeadline(deadline)
	_ = a.netConn.SetWriteDeadline(deadline)

	if err := a.Close(); err != nil {
		a.log.Warnf("[%s] failed to close association: %v", a.name, err)
	}
}

func (a *Association) close() error {
	a.log.Debugf("[%s] closing association..", a.name)

	a.setState(closed)

	err := a.closeNetConn()

	a.closeAllTimers()

	// awake writeLoop to exit
	a.closeWriteLoopOnce.Do(func() { close(a.closeWriteLoopCh) })

	return err
}

func (a *Association) closeNetConn() error {
	a.netConnCloseOnce.Do(func() {
		a.netConnCloseErr = a.netConn.Close()
	})

	return a.netConnCloseErr
}

// Abort sends the abort packet with user initiated abort and immediately
// closes the connection.
func (a *Association) Abort(reason string) {
	a.log.Debugf("[%s] aborting association: %s", a.name, reason)

	a.lock.Lock()

	a.willSendAbort = true
	a.willSendAbortCause = &errorCauseUserInitiatedAbort{
		upperLayerAbortReason: []byte(reason),
	}

	a.lock.Unlock()

	flushTimeout := 200 * time.Millisecond

	// short bound for abort flush.
	_ = a.netConn.SetWriteDeadline(time.Now().Add(flushTimeout))
	a.awakeWriteLoop()

	// Give writeLoop a chance to write the ABORT before we force readLoop to exit
	// (readLoop exit closes closeWriteLoopCh and can race the ABORT send).
	select {
	case <-a.abortSentCh:
	case <-time.After(flushTimeout):
	}

	// unblock readLoop even if the underlying connection is half-open.
	// We want Abort to return promptly during shutdown.
	_ = a.netConn.SetReadDeadline(time.Now())

	// Wait for readLoop to end
	<-a.readLoopCloseCh

	// Ensure ABORT write was at least attempted before returning (bounded).
	select {
	case <-a.abortSentCh:
	case <-time.After(flushTimeout):
	}
}

func (a *Association) closeAllTimers() {
	// Close all retransmission & ack timers
	a.t1Init.close()
	a.t1Cookie.close()
	a.t2Shutdown.close()
	a.t3RTX.close()
	a.tReconfig.close()
	a.ackTimer.close()
	a.closeDeadlineTimers()
}

func (a *Association) readLoop() {
	var closeErr error
	defer func() {
		// also stop writeLoop, otherwise writeLoop can be leaked
		// if connection is lost when there is no writing packet.
		a.closeWriteLoopOnce.Do(func() { close(a.closeWriteLoopCh) })

		a.lock.Lock()
		a.setState(closed)
		a.activeStreamCounts = streamCounts{}
		a.responderStreams = responderStreamProposal{}
		for _, s := range a.streams {
			a.unregisterStream(s, closeErr)
		}
		a.dormantInbound.discard()
		a.pendingQueue.reset()
		a.outgoingResets.reset(0)
		a.unblockPendingWrites()
		a.lock.Unlock()
		close(a.acceptCh)
		close(a.readLoopCloseCh)

		a.log.Debugf("[%s] association closed", a.name)
		a.log.Debugf("[%s] stats nDATAs (in) : %d", a.name, a.stats.getNumDATAs())
		a.log.Debugf("[%s] stats nSACKs (in) : %d", a.name, a.stats.getNumSACKsReceived())
		a.log.Debugf("[%s] stats nT3Timeouts : %d", a.name, a.stats.getNumT3Timeouts())
		a.log.Debugf("[%s] stats nAckTimeouts: %d", a.name, a.stats.getNumAckTimeouts())
		a.log.Debugf("[%s] stats nFastRetrans: %d", a.name, a.stats.getNumFastRetrans())
	}()

	a.log.Debugf("[%s] readLoop entered", a.name)
	buffer := make([]byte, receiveMTU)

	for {
		n, err := a.netConn.Read(buffer)
		if err != nil {
			closeErr = err

			break
		}
		// Make a buffer sized to what we read, then copy the data we
		// read from the underlying transport. We do this because the
		// user data is passed to the reassembly queue without
		// copying.
		inbound := make([]byte, n)
		copy(inbound, buffer[:n])
		a.bytesReceived.Add(uint64(n)) //nolint:gosec // G115
		if err = a.handleInbound(inbound); err != nil {
			closeErr = err

			break
		}
	}

	a.log.Debugf("[%s] readLoop exited %s", a.name, closeErr)
}

func (a *Association) writeLoop() {
	a.log.Debugf("[%s] writeLoop entered", a.name)
	defer a.log.Debugf("[%s] writeLoop exited", a.name)

loop:
	for {
		rawPackets, ok := a.gatherOutbound()

		for _, raw := range rawPackets {
			isAbortPacket := len(raw) > int(commonHeaderSize) && raw[commonHeaderSize] == byte(ctAbort)
			_, err := a.netConn.Write(raw)
			if isAbortPacket {
				a.abortSentOnce.Do(func() { close(a.abortSentCh) })
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					a.log.Warnf("[%s] failed to write packets on netConn: %v", a.name, err)
				}
				a.log.Debugf("[%s] writeLoop ended", a.name)

				// A write failure may be one-sided, leaving readLoop blocked in
				// Read. Close the transport so association teardown can finish.
				_ = a.closeNetConn()

				break loop
			}
			a.bytesSent.Add(uint64(len(raw)))
			a.stats.incPacketsSent()
		}

		if !ok {
			if err := a.close(); err != nil {
				a.log.Warnf("[%s] failed to close association: %v", a.name, err)
			}

			return
		}

		select {
		case <-a.awakeWriteLoopCh:
		case <-a.closeWriteLoopCh:
			a.lock.Lock()
			abortPending := a.willSendAbort
			a.lock.Unlock()
			if abortPending {
				// If an ABORT is pending, prefer sending it even if readLoop has
				// already ended and closed closeWriteLoopCh.
				continue
			}

			break loop
		}
	}

	a.setState(closed)
	a.closeAllTimers()
}

func (a *Association) awakeWriteLoop() {
	select {
	case a.awakeWriteLoopCh <- struct{}{}:
	default:
	}
}

// Mark the association is writable and unblock the waiting write,
// the caller should hold the association write lock.
func (a *Association) notifyBlockWritable() {
	a.writePending = false
	select {
	case a.writeNotify <- struct{}{}:
	default:
	}
}

// unblockPendingWrites wakes all goroutines waiting on the blocked write.
// Note: the caller should hold the association lock.
func (a *Association) unblockPendingWrites() {
	if !a.blockWrite {
		return
	}

	a.writePending = false
	close(a.writeNotify)
	a.writeNotify = make(chan struct{}, 1)
}

// unregisterStream un-registers a stream from the association
// The caller should hold the association write lock.
func (a *Association) unregisterStream(s *Stream, err error) {
	delete(a.streams, s.streamIdentifier)
	s.endReads(err)
}

func (a *Association) marshalPacket(p *packet) ([]byte, error) {
	// Replies to a restarting peer cannot use the old peer's checksum negotiation.
	return p.marshal(p.verificationTag != a.peerVerificationTag || !a.sendZeroChecksum)
}

func (a *Association) unmarshalPacket(raw []byte) (*packet, error) {
	p := &packet{}
	// If we advertised ZCA via (recvZeroChecksum), accept packets that
	// carry a zero checksum (skip CRC32c verification). Packets that
	// still carry a non-zero checksum are verified anyways.
	// Note that INIT / COOKIE ECHO always force verification inside `packet.unmarshal()`.
	state := a.getState()
	if err := p.decode(!a.recvZeroChecksum, raw, isClosingState(state)); err != nil {
		return nil, err
	}

	return p, nil
}

// handleInbound parses incoming raw packets.
func (a *Association) handleInbound(raw []byte) error {
	pkt, err := a.unmarshalPacket(raw)
	if err != nil {
		a.log.Warnf("[%s] unable to parse SCTP packet %s", a.name, err)

		return nil
	}

	if err := checkPacket(pkt); err != nil {
		a.log.Warnf("[%s] failed validating packet %s", a.name, err)

		return nil
	}

	// A restart cookie selects a verification tag and must be the first
	// chunk. Reject a misplaced cookie before committing old-association work.
	if len(pkt.chunks) > 1 {
		for _, c := range pkt.chunks[1:] {
			if _, ok := c.(*chunkCookieEcho); ok {
				return nil
			}
		}
	}

	a.beginInboundPacket(pkt)

	for _, c := range pkt.chunks {
		if err := a.handleChunk(pkt, c); err != nil {
			a.lock.Lock()
			a.inboundReplies = nil
			a.finishLocalShutdownAfterInput()
			a.lock.Unlock()

			return err
		}
	}

	a.handleChunksEnd()

	return nil
}

// handleEmptyData drops a DATA or I-DATA chunk that carries no user data and,
// when this packet is allowed to trigger one, queues a No User Data ABORT.
// The rest of the packet is still processed.
// The caller should hold the lock.
func (a *Association) handleEmptyData(pkt *packet, chunkPayload *chunkPayloadData) {
	for _, c := range pkt.chunks {
		switch c.(type) {
		case *chunkAbort, *chunkInitAck:
			// RFC 9260 sections 9.1 and 5.1, respectively.
			a.log.Debugf("[%s] dropping DATA without user data: tsn=%d", a.name, chunkPayload.tsn)

			return
		}
	}

	if !a.canHandleData(a.getState()) || a.willSendAbort || !a.validPacketForAssociation(pkt, chunkPayload) {
		a.log.Debugf("[%s] dropping DATA without user data: tsn=%d", a.name, chunkPayload.tsn)

		return
	}

	// RFC 9260 sections 6.2 and 3.3.10.9.
	a.log.Warnf("[%s] received DATA without user data, aborting: tsn=%d", a.name, chunkPayload.tsn)
	var tsn [4]byte
	binary.BigEndian.PutUint32(tsn[:], chunkPayload.tsn)
	a.willSendAbort = true
	a.willSendAbortCause = &errorCauseHeader{code: noUserData, raw: tsn[:]}
	a.awakeWriteLoop()
}

// The caller should hold the lock.
func (a *Association) gatherDataPacketsToRetransmit(
	rawPackets [][]byte,
	allowance *dataBurstAllowance,
	now time.Time,
) ([][]byte, bool) {
	groups, abandoned := a.getDataGroupsToRetransmit(allowance, now)
	for _, group := range groups {
		raw, err := a.marshalPacket(a.createPacket(group))
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a DATA packet to be retransmitted", a.name)

			continue
		}
		rawPackets = append(rawPackets, raw)
	}

	return rawPackets, abandoned
}

// The caller should hold the lock.
func (a *Association) gatherOutboundReconfigPackets(rawPackets [][]byte) [][]byte {
	chunks := a.outgoingResets.retransmissions()
	if len(chunks) == 0 {
		return rawPackets
	}

	return a.appendOutboundReconfigChunks(rawPackets, chunks)
}

// The caller should hold the lock.
func (a *Association) appendOutboundReconfigChunks(rawPackets [][]byte, chunks []*chunkReconfig) [][]byte {
	a.log.Debugf("[%s] retransmit %d RECONFIG chunk(s)", a.name, len(chunks))
	for _, c := range chunks {
		p := a.createPacket([]chunk{c})
		raw, err := a.marshalPacket(p)
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a RECONFIG packet to be retransmitted", a.name)
		} else {
			rawPackets = append(rawPackets, raw)
		}
	}

	return rawPackets
}

// The caller should hold the lock.
func (a *Association) gatherOutboundDataAndReconfigPackets(
	rawPackets [][]byte,
	allowance *dataBurstAllowance,
) [][]byte {
	// Pop unsent data chunks from the pending queue to send as much as
	// cwnd and rwnd allow.
	groups, streamsToReset := a.popPendingDataChunksToSend(allowance)

	if len(groups) > 0 {
		// Start timer. (noop if already started)
		a.log.Tracef("[%s] T3-rtx timer start (pt1)", a.name)
		a.t3RTX.start(a.rtoMgr.getRTO())
		for _, group := range groups {
			raw, err := a.marshalPacket(a.createPacket(group))
			if err != nil {
				a.log.Warnf("[%s] failed to serialize a DATA packet", a.name)

				continue
			}
			rawPackets = append(rawPackets, raw)
		}
		// RFC 8985 (RACK) schedule PTO on new data transmission
		a.schedulePTOAfterSendLocked()
	}

	var sentReconfig bool
	if chunks := a.outgoingResets.retransmissions(); len(chunks) > 0 {
		rawPackets = a.appendOutboundReconfigChunks(rawPackets, chunks)
		sentReconfig = true
	}

	if len(streamsToReset) > 0 {
		sisToReset := make([]uint16, len(streamsToReset))
		for i, stream := range streamsToReset {
			sisToReset[i] = stream.streamIdentifier
		}
		tsn := a.outboundTSNLedger.nextTSN() - 1
		c := a.outgoingResets.request(streamsToReset, sisToReset, tsn)
		if req, ok := c.paramA.(*paramOutgoingResetRequest); ok {
			a.log.Debugf("[%s] sending RECONFIG: rsn=%d tsn=%d streams=%v",
				a.name, req.reconfigRequestSequenceNumber, tsn, sisToReset)
		}
		p := a.createPacket([]chunk{c})
		raw, err := a.marshalPacket(p)
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a RECONFIG packet to be transmitted", a.name)
		} else {
			rawPackets = append(rawPackets, raw)
		}
		sentReconfig = true
	}

	if sentReconfig && a.outgoingResets.outstanding() {
		a.tReconfig.start(a.rtoMgr.getRTO())
	}

	return rawPackets
}

// The caller should hold the lock.
func (a *Association) gatherOutboundFastRetransmissionPackets(
	rawPackets [][]byte,
	allowance *dataBurstAllowance,
	now time.Time,
) ([][]byte, bool) {
	if !a.willRetransmitFast {
		return rawPackets, false
	}
	a.willRetransmitFast = false

	packer := dataPacketPacker{mtu: a.MTU(), allowance: allowance}
	fastRetransSize := int64(commonHeaderSize)
	fastRetransWnd := int64(max(a.MTU(), a.fastRtxWnd))
	sendTime := time.Now()
	abandonedAny := false

	for chunkPayload := range a.outboundTSNLedger.outstanding() {
		if chunkPayload.nSent > 1 || chunkPayload.missIndicator < 3 {
			continue
		}

		eligible, abandoned := a.retransmissionCandidateEligible(chunkPayload, now)
		if abandoned {
			abandonedAny = true
		}
		if !eligible {
			continue
		}

		// RFC 4960 Sec 7.2.4 Fast Retransmit on Gap Reports
		//  3)  Determine how many of the earliest (i.e., lowest TSN) DATA chunks
		//      marked for retransmission will fit into a single packet, subject
		//      to constraint of the path MTU of the destination transport
		//      address to which the packet is being sent.  Call this value K.
		//      Retransmit those K DATA chunks in a single packet.  When a Fast
		//      Retransmit is being performed, the sender SHOULD ignore the value
		//      of cwnd and SHOULD NOT delay retransmission for this single
		//		packet.

		chunkBytes := int64(chunkPayload.chunkSizeInPacket())

		// fast retransmit window cap
		if fastRetransWnd < fastRetransSize+chunkBytes {
			break
		}

		if !packer.place(chunkPayload) {
			break
		}

		fastRetransSize += chunkBytes
		a.stats.incFastRetrans()

		a.commitRetransmission(chunkPayload, sendTime)
		a.log.Tracef("[%s] fast-retransmit: tsn=%d sent=%d htna=%d",
			a.name, chunkPayload.tsn, chunkPayload.nSent, a.congestionWindow.exitPoint())
	}

	for _, group := range packer.groups {
		raw, err := a.marshalPacket(a.createPacket(group))
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a DATA packet to be fast-retransmitted", a.name)

			continue
		}
		rawPackets = append(rawPackets, raw)
	}

	return rawPackets, abandonedAny
}

// The caller should hold the lock.
func (a *Association) gatherOutboundSackPackets(rawPackets [][]byte) [][]byte {
	if a.inboundReplies != nil && a.getState() != established {
		return rawPackets
	}
	if a.ackState == ackStateImmediate {
		a.ackState = ackStateIdle
		sack := a.createSelectiveAckChunk()
		a.stats.incSACKsSent()
		a.log.Debugf("[%s] sending SACK: %s", a.name, sack)
		raw, err := a.marshalPacket(a.createPacket([]chunk{sack}))
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a SACK packet", a.name)
		} else {
			rawPackets = append(rawPackets, raw)
		}
	}

	return rawPackets
}

// The caller should hold the lock.
func (a *Association) gatherOutboundForwardTSNPackets(rawPackets [][]byte) [][]byte {
	if a.willSendForwardTSN {
		a.willSendForwardTSN = false
		if sna32GT(a.outboundTSNLedger.advancedPeerAckPoint(), a.outboundTSNLedger.cumulativeTSN()) {
			var fwdtsn chunk
			if a.useIForwardTSN {
				fwdtsn = a.createIForwardTSN()
			} else if a.useForwardTSN {
				fwdtsn = a.createForwardTSN()
			}
			if fwdtsn == nil {
				return rawPackets
			}
			raw, err := a.marshalPacket(a.createPacket([]chunk{fwdtsn}))
			if err != nil {
				a.log.Warnf("[%s] failed to serialize a Forward TSN packet", a.name)
			} else {
				rawPackets = append(rawPackets, raw)
			}
		}
	}

	return rawPackets
}

func (a *Association) gatherOutboundShutdownPackets(rawPackets [][]byte) ([][]byte, bool) {
	ok := true

	switch {
	case a.willSendShutdownComplete:
		a.willSendShutdownComplete = false
		a.willSendShutdownAck = false
		a.willSendShutdown = false

		shutdownComplete := &chunkShutdownComplete{}

		raw, err := a.marshalPacket(a.createPacket([]chunk{shutdownComplete}))
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a ShutdownComplete packet", a.name)
		} else {
			rawPackets = append(rawPackets, raw)
			ok = false
		}
	case a.willSendShutdownAck:
		a.willSendShutdownAck = false
		a.willSendShutdown = false

		shutdownAck := &chunkShutdownAck{}

		raw, err := a.marshalPacket(a.createPacket([]chunk{shutdownAck}))
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a ShutdownAck packet", a.name)
		} else {
			a.t2Shutdown.start(a.rtoMgr.getRTO())
			rawPackets = append(rawPackets, raw)
		}
	case a.willSendShutdown:
		a.willSendShutdown = false

		tsn := a.peerLastTSN()
		if r := a.inboundReplies; r != nil {
			tsn = r.previousTSN
		}
		shutdown := &chunkShutdown{cumulativeTSNAck: tsn}

		raw, err := a.marshalPacket(a.createPacket([]chunk{shutdown}))
		if err != nil {
			a.log.Warnf("[%s] failed to serialize a Shutdown packet", a.name)
		} else {
			a.t2Shutdown.start(a.rtoMgr.getRTO())
			rawPackets = append(rawPackets, raw)
		}
	}

	return rawPackets, ok
}

func (a *Association) gatherAbortPacket() ([]byte, error) {
	cause := a.willSendAbortCause

	a.willSendAbort = false
	a.willSendAbortCause = nil

	abort := &chunkAbort{}

	if cause != nil {
		abort.errorCauses = []errorCause{cause}
	}

	raw, err := a.marshalPacket(a.createPacket([]chunk{abort}))

	return raw, err
}

// The caller should hold the lock. The final bool reports whether the
// returned packets terminate the association and suppress all other output.
func (a *Association) gatherOutboundPriorityPackets() ([][]byte, bool, bool) {
	if a.willSendAbort {
		pkt, err := a.gatherAbortPacket()
		if err != nil {
			a.log.Warnf("[%s] failed to serialize an abort packet", a.name)
			// If we can't marshal the ABORT, no write will occur, but Abort() may
			// still be waiting on abortSentCh. Signal completion of the ABORT attempt
			// (even though it failed) to avoid unnecessary delays.
			a.abortSentOnce.Do(func() { close(a.abortSentCh) })

			return nil, false, true
		}

		return [][]byte{pkt}, false, true
	}

	// Once SHUTDOWN ACK has been received, SHUTDOWN COMPLETE is the only
	// protocol response left to send. Do not let queued control or DATA
	// traffic delay the terminal response.
	if a.shutdownCompletePending && !a.willSendShutdownComplete {
		return nil, true, true
	}
	if a.willSendShutdownComplete {
		rawPackets, ok := a.gatherOutboundShutdownPackets(nil)

		return rawPackets, ok, true
	}

	if a.getState() == closed {
		a.closingReplies = nil
	}
	if a.inboundReplies == nil {
		a.queueDueSACKBeforeShutdown()
	} else if a.ackState == ackStateImmediate && a.hasQueuedShutdown() {
		// The timer expired during this input. Packet completion wakes the
		// writer after the acknowledgment state becomes publishable.
		return nil, true, true
	}
	var rawPackets [][]byte
	if len(a.closingReplies) != 0 {
		rawPackets = a.gatherClosingReplies()
	}

	// A retransmitted or crossed SHUTDOWN must not sit behind unrelated
	// control traffic while the peer is waiting for SHUTDOWN ACK.
	if a.getState() == shutdownAckSent && a.willSendShutdownAck {
		rawPackets = a.gatherOutboundSackPackets(rawPackets)
		rawPackets, ok := a.gatherOutboundShutdownPackets(rawPackets)

		return rawPackets, ok, false
	}

	// DATA received after sending SHUTDOWN requires an immediate updated
	// SHUTDOWN response, plus a SACK when gaps or duplicates require one.
	if a.getState() == shutdownSent && a.willSendShutdown {
		rawPackets = a.gatherOutboundSackPackets(rawPackets)
		rawPackets, ok := a.gatherOutboundShutdownPackets(rawPackets)

		return rawPackets, ok, false
	}

	return rawPackets, true, false
}

// gatherOutboundData runs the DATA stages of one outbound gather in order:
// ordinary retransmissions, new DATA and RECONFIG, then fast retransmissions,
// all sharing one burst allowance, followed by the advance over abandoned
// chunks when either retransmission stage abandoned one.
//
// The gather reads the clock three ways, deliberately. now is the single
// instant against which both retransmission stages judge timed abandonment, the
// burst allowance is built from it, and ordinary retransmissions are stamped
// with it. New DATA reads the clock per chunk at TSN assignment. The fast stage
// takes its own reading at stage entry, after the last new DATA chunk was
// stamped. The readings are monotonic and the gather runs under the association
// lock, so within one gather a chunk's send time is never earlier than that of
// any chunk transmitted before it in that gather.
//
// The fast stage's own reading matters to RACK through the newest delivered
// send time, not through the transmission-order list: RACK's loss pass skips
// retransmitted chunks, so only first transmissions, stamped in order by the
// new DATA stage, reach its send-time test. When a fast retransmission is the
// newest delivered chunk, new DATA sent before it in the same gather is a loss
// candidate only if that DATA's send time is strictly earlier. Stamped with now
// it never would be; stamped with its own reading it is whenever the clock
// advanced after the new DATA was stamped.
// TestTimedAbandonmentFastRetransmissionSendTimestampOrder (its
// rack_marks_lost_new_data_when_fast_retransmission_is_acked subtest) fails if
// the fast stage stops taking its own reading.
//
// The caller should hold the lock.
func (a *Association) gatherOutboundData(rawPackets [][]byte) [][]byte {
	now := time.Now()
	budget, active := a.burstMitigation.allowance(now, a.srttDuration(), a.MTU())
	allowance := dataBurstAllowance{
		enabled: active, remaining: budget,
	}
	var rtxAbandoned, fastAbandoned bool
	rawPackets, rtxAbandoned = a.gatherDataPacketsToRetransmit(rawPackets, &allowance, now)
	rawPackets = a.gatherOutboundDataAndReconfigPackets(rawPackets, &allowance)
	rawPackets, fastAbandoned = a.gatherOutboundFastRetransmissionPackets(rawPackets, &allowance, now)
	if rtxAbandoned || fastAbandoned {
		a.advanceAbandonedPeerAckPoint()
	}

	return rawPackets
}

// gatherOutbound gathers outgoing packets. The returned bool value set to
// false means the association should be closed down after the final send.
func (a *Association) gatherOutbound() ([][]byte, bool) {
	a.lock.Lock()
	defer a.lock.Unlock()

	rawPackets, ok, terminal := a.gatherOutboundPriorityPackets()
	if terminal {
		return rawPackets, ok
	}

	if a.controlQueue.size() > 0 {
		for _, p := range a.controlQueue.popAll() {
			raw, err := a.marshalPacket(p)
			if err != nil {
				a.log.Warnf("[%s] failed to serialize a control packet", a.name)

				continue
			}
			rawPackets = append(rawPackets, raw)
		}
	}

	state := a.getState()

	switch state {
	case established:
		rawPackets = a.gatherOutboundData(rawPackets)

		// control traffic shouldn't be limited.
		rawPackets = a.gatherOutboundSackPackets(rawPackets)
		rawPackets = a.gatherOutboundForwardTSNPackets(rawPackets)
	case shutdownPending, shutdownReceived:
		hadOutboundWork := a.hasPendingOrInflightData()
		rawPackets = a.gatherOutboundData(rawPackets)
		if a.receivingPacket {
			// A final SACK may already have drained the ledger before unlocking
			// for a stream callback. Only claim a drain performed by this gather.
			if hadOutboundWork && !a.hasPendingOrInflightData() {
				a.shutdownAfterInput = true
			}
		} else {
			a.advanceShutdownAfterDataDrain(state)
		}

		rawPackets = a.gatherOutboundSackPackets(rawPackets)
		rawPackets = a.gatherOutboundForwardTSNPackets(rawPackets)
		rawPackets, ok = a.gatherOutboundShutdownPackets(rawPackets)
	case shutdownSent:
		rawPackets = a.gatherOutboundSackPackets(rawPackets)
		rawPackets, ok = a.gatherOutboundShutdownPackets(rawPackets)
		rawPackets = a.gatherOutboundReconfigPackets(rawPackets)
	case shutdownAckSent:
		rawPackets = a.gatherOutboundSackPackets(rawPackets)
		rawPackets, ok = a.gatherOutboundShutdownPackets(rawPackets)
		rawPackets = a.gatherOutboundReconfigPackets(rawPackets)
	}

	return rawPackets, ok
}

func checkPacket(pkt *packet) error {
	// All packets must adhere to these rules

	// This is the SCTP sender's port number.  It can be used by the
	// receiver in combination with the source IP address, the SCTP
	// destination port, and possibly the destination IP address to
	// identify the association to which this packet belongs.  The port
	// number 0 MUST NOT be used.
	if pkt.sourcePort == 0 {
		return ErrSCTPPacketSourcePortZero
	}

	// This is the SCTP port number to which this packet is destined.
	// The receiving host will use this port number to de-multiplex the
	// SCTP packet to the correct receiving endpoint/application.  The
	// port number 0 MUST NOT be used.
	if pkt.destinationPort == 0 {
		return ErrSCTPPacketDestinationPortZero
	}

	// Check values on the packet that are specific to a particular chunk type
	for _, c := range pkt.chunks {
		switch c.(type) { //nolint:gocritic // type switch keeps chunk-kind check explicit
		case *chunkInit:
			// An INIT or INIT ACK chunk MUST NOT be bundled with any other chunk.
			// They MUST be the only chunks present in the SCTP packets that carry
			// them.
			if len(pkt.chunks) != 1 {
				return ErrInitChunkBundled
			}

			// A packet containing an INIT chunk MUST have a zero Verification
			// Tag.
			if pkt.verificationTag != 0 {
				return ErrInitChunkVerifyTagNotZero
			}
		}
	}

	return nil
}

func max32(a, b uint32) uint32 {
	if a > b {
		return a
	}

	return b
}

func min32(a, b uint32) uint32 {
	if a < b {
		return a
	}

	return b
}

// peerLastTSN return last received cumulative TSN.
func (a *Association) peerLastTSN() uint32 {
	return a.inboundTSNLedger.cumulative()
}

// setState atomically sets the state of the Association.
// The caller should hold the lock.
func (a *Association) setState(newState uint32) {
	oldState := atomic.SwapUint32(&a.state, newState)
	if newState != oldState {
		a.log.Debugf("[%s] state change: '%s' => '%s'",
			a.name,
			getAssociationStateString(oldState),
			getAssociationStateString(newState))
	}
}

// getState atomically returns the state of the Association.
func (a *Association) getState() uint32 {
	return atomic.LoadUint32(&a.state)
}

// BytesSent returns the number of bytes sent.
func (a *Association) BytesSent() uint64 {
	return a.bytesSent.Load()
}

// BytesReceived returns the number of bytes received.
func (a *Association) BytesReceived() uint64 {
	return a.bytesReceived.Load()
}

// MTU returns the association's current MTU.
func (a *Association) MTU() uint32 {
	return atomic.LoadUint32(&a.mtu)
}

// CWND returns the association's current congestion window (cwnd).
func (a *Association) CWND() uint32 {
	return a.congestionWindow.window()
}

// RWND returns the association's current receiver window (rwnd).
func (a *Association) RWND() uint32 {
	return atomic.LoadUint32(&a.rwnd)
}

func (a *Association) setRWND(rwnd uint32) {
	atomic.StoreUint32(&a.rwnd, rwnd)
}

// SRTT returns the latest smoothed round-trip time (srrt).
func (a *Association) SRTT() float64 {
	return a.srtt.Load().(float64) //nolint:forcetypeassert // srtt always stores float64
}

// Metadata returns negotiated association metadata. The ok return value is false
// until the SCTP handshake has completed.
func (a *Association) Metadata() (AssociationMetadata, bool) {
	a.lock.RLock()
	defer a.lock.RUnlock()

	if a.getState() != established {
		return AssociationMetadata{}, false
	}

	partialReliabilityMode := PartialReliabilityModeNone
	switch {
	case a.useIForwardTSN:
		partialReliabilityMode = PartialReliabilityModeIForwardTSN
	case a.useForwardTSN:
		partialReliabilityMode = PartialReliabilityModeForwardTSN
	}

	return AssociationMetadata{
		MessageInterleavingEnabled:   a.useInterleaving,
		PartialReliabilityMode:       partialReliabilityMode,
		ZeroChecksumSendingEnabled:   a.sendZeroChecksum,
		ZeroChecksumReceivingEnabled: a.recvZeroChecksum,
	}, true
}

// getMaxTSNOffset returns the maximum offset over the current cummulative TSN that
// we are willing to enqueue. This ensures that we keep the bytes utilized in the receive
// buffer within a small multiple of the user provided max receive buffer size.
func getMaxTSNOffset(maxReceiveBufferSize uint32) uint32 {
	// 4 is a magic number here. There is no theory behind this.
	offset := min(max((maxReceiveBufferSize*4)/avgChunkSize, minTSNOffset), maxTSNOffset)

	return offset
}

func setSupportedExtensions(init *chunkInitCommon, enableInterleaving bool) {
	// TODO RFC5061 https://tools.ietf.org/html/rfc6525#section-5.2
	// An implementation supporting this (Supported Extensions Parameter)
	// extension MUST list the ASCONF, the ASCONF-ACK, and the AUTH chunks
	// in its INIT and INIT-ACK parameters.
	chunkTypes := []chunkType{ctReconfig, ctForwardTSN}
	if enableInterleaving {
		chunkTypes = append(chunkTypes, ctIData, ctIForwardTSN)
	}
	init.params = append(init.params, &paramSupportedExtensions{
		ChunkTypes: chunkTypes,
	})
}

type supportedExtensions struct {
	forwardTSN   bool
	interleaving bool
	iForwardTSN  bool
}

func getSupportedExtensions(params []param) supportedExtensions {
	var extensions supportedExtensions
	for _, param := range params {
		if supported, ok := param.(*paramSupportedExtensions); ok {
			parsed := supportedExtensionsFromChunkTypes(supported.ChunkTypes)
			extensions.forwardTSN = extensions.forwardTSN || parsed.forwardTSN
			extensions.interleaving = extensions.interleaving || parsed.interleaving
			extensions.iForwardTSN = extensions.iForwardTSN || parsed.iForwardTSN
		}
	}

	return extensions
}

func supportedExtensionsFromChunkTypes(chunkTypes []chunkType) supportedExtensions {
	var extensions supportedExtensions
	for _, t := range chunkTypes {
		switch t {
		case ctForwardTSN:
			extensions.forwardTSN = true
		case ctIData:
			extensions.interleaving = true
		case ctIForwardTSN:
			extensions.iForwardTSN = true
		default:
		}
	}

	return extensions
}

func (a *Association) updateInterleavingState() error {
	useInterleaving := a.localInterleaving && a.peerInterleaving
	if err := a.pendingQueue.setInterleaving(useInterleaving); err != nil {
		return err
	}
	a.useInterleaving = useInterleaving
	a.maxPayloadSize = maxPayloadSizeForMTU(a.mtu, useInterleaving)

	if useInterleaving {
		a.useIForwardTSN = a.peerIForwardTSN && a.localInterleaving
		a.useForwardTSN = false
	} else {
		a.useIForwardTSN = false
		a.useForwardTSN = a.peerForwardTSN
	}

	return nil
}

func (a *Association) partialReliabilityEnabled() bool {
	return a.useForwardTSN || a.useIForwardTSN
}

// The caller should hold the lock.
func (a *Association) abortProtocolViolation(reason string) {
	a.log.Warnf("[%s] protocol violation: %s", a.name, reason)
	a.willSendAbort = true
	a.willSendAbortCause = &errorCauseProtocolViolation{
		code:                  protocolViolation,
		additionalInformation: []byte(reason),
	}
	a.awakeWriteLoop()
}

// The caller should hold the lock.
func (a *Association) retransmitShutdownAck() {
	if a.shutdownCompletePending {
		return
	}

	if a.inboundReplies == nil {
		a.t2Shutdown.stop()
	}
	a.willSendShutdown = false
	a.requestClosingChunk(&chunkShutdownAck{})
	a.awakeWriteLoop()
}

// The caller should hold the lock.
func (a *Association) handleInit(pkt *packet, initChunk *chunkInit) ([]*packet, error) {
	state := a.getState()
	a.log.Debugf("[%s] chunkInit received in state '%s'", a.name, getAssociationStateString(state))

	if state == shutdownAckSent {
		// RFC 9260 Section 9.2: only an INIT whose SCTP port pair belongs
		// to this association triggers a retransmission of SHUTDOWN ACK.
		if a.sourcePort == pkt.destinationPort && a.destinationPort == pkt.sourcePort {
			a.retransmitShutdownAck()
		}

		return nil, nil
	}

	// https://tools.ietf.org/html/rfc4960#section-5.2.1
	// Upon receipt of an INIT in the COOKIE-WAIT state, an endpoint MUST
	// respond with an INIT ACK using the same parameters it sent in its
	// original INIT chunk (including its Initiate Tag, unchanged).  When
	// responding, the endpoint MUST send the INIT ACK back to the same
	// address that the original INIT (sent by this endpoint) was sent.

	if state == established &&
		a.sourcePort == pkt.destinationPort &&
		a.destinationPort == pkt.sourcePort &&
		a.peerVerificationTag == initChunk.initiateTag {
		// An INIT retransmitted by the peer can arrive after its COOKIE ECHO
		// established this association. It belongs to the current handshake,
		// so it must not tear down or mutate the live TCB.
		a.log.Debugf("[%s] ignoring duplicate INIT for established association", a.name)

		return nil, nil
	}

	if state == established || state == shutdownPending || state == shutdownSent || state == shutdownReceived {
		return a.handleRestartInit(pkt, initChunk)
	}

	if state != closed && state != cookieWait && state != cookieEchoed {
		// 5.2.2.  Unexpected INIT in States Other than CLOSED, COOKIE-ECHOED,
		//        COOKIE-WAIT, and SHUTDOWN-ACK-SENT
		return nil, fmt.Errorf("%w: %s", ErrHandleInitState, getAssociationStateString(state))
	}

	// NOTE: Setting these prior to a reception of a COOKIE ECHO chunk containing
	// our cookie is not compliant with https://www.rfc-editor.org/rfc/rfc9260#section-5.1-2.2.3.
	// It makes us more vulnerable to resource attacks, albeit minimally so.
	a.sourcePort = pkt.destinationPort
	a.destinationPort = pkt.sourcePort

	a.setPeerInit(&initChunk.chunkInitCommon)

	if err := a.updateInterleavingState(); err != nil {
		return nil, err
	}
	a.logNegotiatedExtensions("init")

	// Until establishment these counts still hold the original local offer,
	// even after the active exchange has released its stored INIT.
	local := a.currentStreamCounts()
	counts := negotiateStreamCounts(local, &initChunk.chunkInitCommon)
	if a.responderStreams.cookie == nil || a.responderStreams.counts != counts {
		// NOTE: Ordinary state cookies use the existing opaque random format.
		cookie, err := newRandomStateCookie()
		if err != nil {
			return nil, err
		}
		a.responderStreams = responderStreamProposal{counts: counts, cookie: cookie}
	}

	return pack(a.createInitAck(a.peerVerificationTag, chunkInitCommon{
		initialTSN: a.outboundTSNLedger.nextTSN(), initiateTag: a.myVerificationTag,
		numOutboundStreams: counts.outbound,
	}, a.responderStreams.cookie)), nil
}

// Build INIT ACK identically for an initial handshake and a peer restart.
func (a *Association) createInitAck(peerTag uint32, local chunkInitCommon, cookie *paramStateCookie) *packet {
	// Advertise the local receive ceiling; the peer may offer fewer outbound streams.
	local.numInboundStreams = a.myMaxNumInboundStreams
	local.advertisedReceiverWindowCredit = a.maxReceiveBufferSize
	local.params = []param{cookie}
	if a.recvZeroChecksum {
		local.params = append(local.params, &paramZeroChecksumAcceptable{edmid: dtlsErrorDetectionMethod})
	}
	setSupportedExtensions(&local, a.localInterleaving)

	return &packet{
		sourcePort: a.sourcePort, destinationPort: a.destinationPort, verificationTag: peerTag,
		chunks: []chunk{&chunkInitAck{chunkInitCommon: local}},
	}
}

func (a *Association) handleRestartInit(pkt *packet, init *chunkInit) ([]*packet, error) {
	if pkt.destinationPort != a.sourcePort || pkt.sourcePort != a.destinationPort {
		return nil, ErrHandleInitState
	}
	// This single-transport implementation does not negotiate additional SCTP
	// addresses. Reject attempts to add them during restart.
	// https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.2
	for _, p := range init.unrecognizedParams {
		if p.typ == ipV4Addr || p.typ == ipV6Addr || p.typ == hostNameAddr {
			return pack(&packet{
				sourcePort: a.sourcePort, destinationPort: a.destinationPort,
				verificationTag: init.initiateTag, chunks: []chunk{&chunkAbort{errorCauses: []errorCause{
					&errorCauseHeader{code: restartOfAnAssociationWithNewAddresses},
				}}},
			}), nil
		}
	}
	tag := generateInitiateTag()
	for tag == a.myVerificationTag {
		tag = generateInitiateTag()
	}
	candidate := restartCandidate{
		localTieTag: a.myVerificationTag,
		peerTieTag:  a.peerVerificationTag,
		localTag:    tag,
		localTSN:    a.outboundTSNLedger.nextTSN(),
	}
	sealed, err := a.restartCookies.seal(candidate, &init.chunkInitCommon, time.Now())
	if err != nil {
		return nil, err
	}
	cookie := &paramStateCookie{cookie: sealed}

	counts := negotiateStreamCounts(a.currentStreamCounts(), &init.chunkInitCommon)

	return pack(a.createInitAck(init.initiateTag, chunkInitCommon{
		initiateTag: candidate.localTag, initialTSN: candidate.localTSN,
		numOutboundStreams: counts.outbound,
	}, cookie)), nil
}

func (a *Association) restartAssociation(candidate restartCandidate, init *chunkInitCommon, cookie []byte) error {
	// Validate the new scheduler before discarding the live association state.
	pending := newPendingQueue(a.pendingQueue.newStreamScheduler)
	if err := pending.setInterleaving(a.localInterleaving && getSupportedExtensions(init.params).interleaving); err != nil {
		return err
	}

	a.t2Shutdown.stop()
	a.t3RTX.stop()
	a.tReconfig.stop()
	a.ackTimer.stop()
	a.stopRackTimer()
	a.stopPTOTimer()

	a.closingReplies = nil
	a.shutdownAfterInput = false
	a.restartGeneration++
	a.inboundReplies = nil
	var callbacks []func()
	for sid, stream := range a.streams {
		disposition, lowWaterCallback := stream.restartTo(a.restartGeneration)
		if lowWaterCallback != nil {
			callbacks = append(callbacks, lowWaterCallback)
		}
		if disposition == streamRestartRetire {
			delete(a.streams, sid)
		}
	}

	a.unblockPendingWrites()
	a.inboundTSNLedger = newInboundTSNLedger(getMaxTSNOffset(a.maxReceiveBufferSize), selectiveAckEntryCapacity(a.mtu))
	a.outboundTSNLedger.reset(candidate.localTSN)
	a.pendingQueue = pending
	a.controlQueue = newControlQueue()
	a.outgoingResets.reset(candidate.localTSN)
	clear(a.reconfigRequests)
	a.completedPeerRSN = 0
	a.hasCompletedPeerRSN = false
	a.dormantInbound.discard()

	a.myVerificationTag = candidate.localTag
	a.initialTSN = candidate.localTSN
	a.minTSN2MeasureRTT = candidate.localTSN
	a.myCookie = &paramStateCookie{cookie: append([]byte(nil), cookie...)}
	a.willSendForwardTSN, a.willRetransmitFast = false, false
	a.willSendShutdown, a.willSendShutdownAck = false, false
	a.willSendShutdownComplete, a.shutdownCompletePending = false, false
	a.ackState, a.delayedAckTriggered, a.immediateAckTriggered = ackStateIdle, false, false
	a.shutdownResponseTriggered = false

	a.setPeerInit(init)

	a.rtoMgr.reset()
	a.srtt.Store(float64(0))

	a.rackDetector.reset()

	a.burstMitigation = burstMitigation{}

	err := a.establish("restart", negotiateStreamCounts(a.currentStreamCounts(), init))
	if len(callbacks) != 0 {
		a.lock.Unlock()
		for _, callback := range callbacks {
			callback()
		}
		a.lock.Lock()
	}

	return err
}

// The caller should hold the lock. Reflected tags are permitted on ABORT and SHUTDOWN COMPLETE.
// https://www.rfc-editor.org/rfc/rfc9260.html#section-8.5.1
func (a *Association) validPacketForAssociation(pkt *packet, received chunk) bool {
	if pkt.sourcePort != a.destinationPort || pkt.destinationPort != a.sourcePort {
		return false
	}
	expected := a.myVerificationTag
	switch received := received.(type) {
	case *chunkInit, *chunkCookieEcho:
		return true // INIT uses zero.
	case *chunkAbort:
		if received.flags&1 != 0 {
			expected = a.peerVerificationTag
		}
	case *chunkShutdownComplete:
		if received.flags&1 != 0 {
			expected = a.peerVerificationTag
		}
	}

	return pkt.verificationTag == expected
}

// The caller should hold the lock.
func (a *Association) handleInitAck(pkt *packet, initChunkAck *chunkInitAck) error {
	state := a.getState()
	a.log.Debugf("[%s] chunkInitAck received in state '%s'", a.name, getAssociationStateString(state))
	if state != cookieWait {
		// RFC 4960
		// 5.2.3.  Unexpected INIT ACK
		//   If an INIT ACK is received by an endpoint in any state other than the
		//   COOKIE-WAIT state, the endpoint should discard the INIT ACK chunk.
		//   An unexpected INIT ACK usually indicates the processing of an old or
		//   duplicated INIT chunk.
		return nil
	}

	if a.sourcePort != pkt.destinationPort ||
		a.destinationPort != pkt.sourcePort {
		a.log.Warnf("[%s] handleInitAck: port mismatch", a.name)

		return nil
	}

	a.setPeerInit(&initChunkAck.chunkInitCommon)

	a.log.Tracef("[%s] updated cwnd=%d ssthresh=%d inflight=%d (INI)",
		a.name, a.CWND(), a.congestionWindow.slowStartThreshold(), a.outboundTSNLedger.outstandingBytes())

	a.t1Init.stop()
	a.storedInit = nil

	a.log.Debugf("[%s] sendZeroChecksum=%t (on initAck)", a.name, a.sendZeroChecksum)

	if err := a.updateInterleavingState(); err != nil {
		return err
	}
	a.logNegotiatedExtensions("initAck")

	var cookieParam *paramStateCookie
	for _, param := range initChunkAck.params {
		if cookie, ok := param.(*paramStateCookie); ok {
			cookieParam = cookie
		}
	}
	if cookieParam == nil {
		return ErrInitAckNoCookie
	}

	a.activeStreamCounts = negotiateStreamCounts(a.currentStreamCounts(), &initChunkAck.chunkInitCommon)
	a.storedCookieEcho = &chunkCookieEcho{cookie: cookieParam.cookie}

	err := a.sendCookieEcho()
	if err != nil {
		a.log.Errorf("[%s] failed to send init: %s", a.name, err.Error())
	}

	a.t1Cookie.start(a.rtoMgr.getRTO())
	a.setState(cookieEchoed)

	return nil
}

// The caller should hold the lock.
func (a *Association) handleHeartbeat(c *chunkHeartbeat) []*packet {
	a.log.Tracef("[%s] chunkHeartbeat", a.name)

	if len(c.params) == 0 {
		a.log.Warnf("[%s] Heartbeat without ParamHeartbeatInfo (no params)", a.name)

		return nil
	}

	info, ok := c.params[0].(*paramHeartbeatInfo)
	if !ok {
		a.log.Warnf("[%s] Heartbeat without ParamHeartbeatInfo (got %T)", a.name, c.params[0])

		return nil
	}

	return pack(&packet{
		verificationTag: a.peerVerificationTag,
		sourcePort:      a.sourcePort,
		destinationPort: a.destinationPort,
		chunks: []chunk{&chunkHeartbeatAck{
			params: []param{
				&paramHeartbeatInfo{
					heartbeatInformation: info.heartbeatInformation,
				},
			},
		}},
	})
}

// The caller should hold the lock.
func (a *Association) handleHeartbeatAck(c *chunkHeartbeatAck) {
	a.log.Tracef("[%s] chunkHeartbeatAck", a.name)

	if len(c.params) == 0 {
		return
	}

	info, ok := c.params[0].(*paramHeartbeatInfo)
	if !ok {
		a.log.Warnf("[%s] HeartbeatAck without ParamHeartbeatInfo", a.name)

		return
	}

	// active RTT probe: if heartbeatInformation is exactly 8 bytes, treat it
	// as a big-endian unix nano timestamp.
	if len(info.heartbeatInformation) == 8 {
		ns := binary.BigEndian.Uint64(info.heartbeatInformation)
		if ns > math.MaxInt64 {
			// Malformed or future-unsafe value; ignore this heartbeat-ack.
			a.log.Warnf("[%s] HB RTT: timestamp overflows int64, ignoring", a.name)

			return
		}

		sentNanos := int64(ns)
		sent := time.Unix(0, sentNanos)
		now := time.Now()

		if !sent.IsZero() && !now.Before(sent) {
			rttMs := now.Sub(sent).Seconds() * 1000.0
			srtt := a.rtoMgr.setNewRTT(rttMs)
			a.srtt.Store(srtt)

			a.rackDetector.rttSample(now.Sub(sent), now)

			a.log.Tracef("[%s] HB RTT: measured=%.3fms srtt=%.3fms rto=%.3fms",
				a.name, rttMs, srtt, a.rtoMgr.getRTO())
		}
	}
}

// The caller should hold the lock.
func (a *Association) handleCookieEcho(pkt *packet, echo *chunkCookieEcho) []*packet {
	if a.willSendAbort || a.shutdownCompletePending {
		return nil
	}
	state := a.getState()
	a.log.Debugf("[%s] COOKIE-ECHO received in state '%s'", a.name, getAssociationStateString(state))

	cookie := a.myCookie
	if a.responderStreams.cookie != nil {
		cookie = a.responderStreams.cookie
	}
	if cookie != nil && bytes.Equal(cookie.cookie, echo.cookie) {
		// A completed restart uses a new verification tag, including on retransmissions.
		if a.restartGeneration != 0 && (state == closed ||
			pkt.verificationTag != a.myVerificationTag ||
			pkt.sourcePort != a.destinationPort || pkt.destinationPort != a.sourcePort) {
			return nil
		}
		switch state {
		case established:
		case closed, cookieWait, cookieEchoed:
			if a.responderStreams.cookie == nil {
				return nil
			}
			if err := a.establish("cookieEcho", a.responderStreams.counts); err != nil {
				a.completeHandshake(err)

				return nil
			}
			if !a.completeHandshake(nil) {
				return nil
			}
		default:
			return nil
		}

		return pack(a.createPacket([]chunk{&chunkCookieAck{}}))
	}

	switch state {
	case established, shutdownPending, shutdownSent, shutdownReceived, shutdownAckSent:
	default:
		return nil
	}

	opened, authentic := a.restartCookies.open(echo.cookie, time.Now())
	if !authentic {
		return nil
	}

	if pkt.verificationTag != opened.candidate.localTag ||
		pkt.destinationPort != a.sourcePort || pkt.sourcePort != a.destinationPort {
		return nil
	}
	// Only Action A: both verification tags differ and both tie-tags match.
	// https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.4
	// Old cookies, including cookies from competing INITs, cannot roll back state.
	if opened.candidate.localTieTag != a.myVerificationTag || opened.candidate.peerTieTag != a.peerVerificationTag ||
		opened.candidate.localTag == a.myVerificationTag || opened.peerInit.initiateTag == a.peerVerificationTag {
		return nil
	}
	response := a.createPacket(nil)
	response.verificationTag = opened.peerInit.initiateTag
	if !opened.fresh {
		stale := make([]byte, 4)
		binary.BigEndian.PutUint32(stale, opened.staleness)

		response.chunks = []chunk{&chunkError{errorCauses: []errorCause{
			&errorCauseHeader{code: staleCookieError, raw: stale},
		}}}

		if r := a.inboundReplies; r != nil && isClosingState(state) && r.bundled {
			r.cookieReply = response
			return nil
		}
		return pack(response)
	}
	if state == shutdownAckSent {
		a.retransmitShutdownAck()

		response.chunks = []chunk{&chunkError{errorCauses: []errorCause{
			&errorCauseHeader{code: cookieReceivedWhileShuttingDown},
		}}}

		if r := a.inboundReplies; r != nil && r.bundled {
			response.verificationTag = a.peerVerificationTag
			r.cookieReply = response
			return nil
		}

		return pack(response)
	}
	if err := a.restartAssociation(opened.candidate, &opened.peerInit, echo.cookie); err != nil {
		a.log.Errorf("Failed to restart association: %v", err)

		return nil
	}

	return pack(a.createPacket([]chunk{&chunkCookieAck{}}))
}

// The caller should hold the lock.
func (a *Association) handleCookieAck() {
	state := a.getState()
	a.log.Debugf("[%s] COOKIE-ACK received in state '%s'", a.name, getAssociationStateString(state))
	if state != cookieEchoed {
		// RFC 4960
		// 5.2.5.  Handle Duplicate COOKIE-ACK.
		//   At any state other than COOKIE-ECHOED, an endpoint should silently
		//   discard a received COOKIE ACK chunk.
		return
	}

	if err := a.establish("cookieAck", a.activeStreamCounts); err != nil {
		a.completeHandshake(err)

		return
	}
	a.completeHandshake(nil)
}

func isDataReceiveState(state uint32) bool {
	return state == established || state == shutdownPending || state == shutdownSent
}

func (a *Association) canHandleData(state uint32) bool {
	return !a.shutdownCompletePending && isDataReceiveState(state)
}

// The caller should hold the lock.
func (a *Association) handleData(chunkPayload *chunkPayloadData) []*packet {
	state := a.getState()
	if !a.canHandleData(state) {
		return nil
	}

	// A staged reset can change the stream generation and free receive credit
	// for any stream. Keep their original order until capacity is known.
	if a.inboundReplies.deferReceiveChunk(chunkPayload, state) {
		if state == shutdownSent {
			a.shutdownResponseTriggered = true
		}
		return nil
	}
	return a.receiveData(chunkPayload, state)
}

func (a *Association) receiveData(chunkPayload *chunkPayloadData, state uint32) []*packet {
	if chunkPayload.isIData() != a.useInterleaving {
		if chunkPayload.isIData() {
			a.abortProtocolViolation("received I-DATA without interleaving negotiated")
		} else {
			a.abortProtocolViolation("received DATA with interleaving negotiated")
		}

		return nil
	}

	a.log.Tracef("[%s] DATA: tsn=%d immediateSack=%v len=%d",
		a.name, chunkPayload.tsn, chunkPayload.immediateSack, len(chunkPayload.userData))
	a.stats.incDATAs()

	if state == shutdownSent {
		// RFC 9260 Sections 6 and 9.2 require DATA received in
		// SHUTDOWN-SENT to be acknowledged without delay and answered with a
		// SHUTDOWN. Publish both at packet completion and restart T2 when
		// the SHUTDOWN is sent.
		a.shutdownResponseTriggered = true
		if a.inboundReplies == nil {
			a.t2Shutdown.stop()
		}
	}

	tsnClass := a.inboundTSNLedger.classify(chunkPayload.tsn)
	if tsnClass == inboundTSNFresh {
		if !a.acceptPayloadData(chunkPayload) {
			if state == shutdownSent {
				return a.handlePeerLastTSNAndAcknowledgement(a.peerLastTSN(), true)
			}

			return nil
		}
	}

	// Upon the reception of a new DATA chunk, an endpoint shall examine the
	// continuity of the TSNs received.  If the endpoint detects a gap in
	// the received DATA chunk sequence, it SHOULD send a SACK with Gap Ack
	// Blocks immediately.  The data receiver continues sending a SACK after
	// receipt of each SCTP packet that doesn't fill the gap.
	//  https://datatracker.ietf.org/doc/html/rfc4960#section-6.7
	expectedTSN := a.peerLastTSN() + 1
	gapDetected := sna32GT(chunkPayload.tsn, expectedTSN)

	// RFC 9260 section 6.2: acknowledge packets carrying duplicate DATA without delay.
	// Beyond-horizon TSNs also trigger an immediate SACK without recording or reporting a duplicate.
	sackNow := chunkPayload.immediateSack || gapDetected || tsnClass != inboundTSNFresh
	if state == shutdownSent {
		sackNow = true
	}

	return a.handlePeerLastTSNAndAcknowledgement(a.peerLastTSN(), sackNow)
}

// The caller should hold the lock.
func (a *Association) acceptPayloadData(chunkPayload *chunkPayloadData) bool {
	if chunkPayload.streamIdentifier >= a.myMaxNumInboundStreams {
		var value [4]byte
		binary.BigEndian.PutUint16(value[:], chunkPayload.streamIdentifier)
		diagnostic := &chunkError{errorCauses: []errorCause{
			&errorCauseHeader{code: invalidStreamIdentifier, raw: value[:]},
		}}
		if replies := a.inboundReplies; replies != nil {
			replies.diagnostics = append(replies.diagnostics, diagnostic)
		} else {
			a.controlQueue.push(a.createPacket([]chunk{diagnostic}))
			a.awakeWriteLoop()
		}

		if a.canRecordPayloadTSN(chunkPayload) {
			a.inboundTSNLedger.record(chunkPayload.tsn)
		}

		return true
	}

	stream := a.getOrCreateStream(chunkPayload.streamIdentifier, true, PayloadTypeUnknown)
	if stream == nil {
		// silently discard the data. (sender will retry on T3-rtx timeout)
		// see pion/sctp#30
		a.log.Debugf("[%s] discard %d", a.name, chunkPayload.streamSequenceNumber)

		return false
	}

	if !a.canRecordPayloadTSN(chunkPayload) {
		return true
	}

	return a.pushPayloadDataToStream(stream, chunkPayload)
}

// canRecordPayloadTSN applies the receive-window rule to a new TSN admitted by the queue.
// The caller should hold the lock.
func (a *Association) canRecordPayloadTSN(chunkPayload *chunkPayloadData) bool {
	if a.getMyReceiverWindowCredit() > 0 {
		return true
	}

	// At zero credit, accept a missing TSN below the highest already held.
	lastTSN, ok := a.inboundTSNLedger.highestHeld()
	if !ok || !sna32LT(chunkPayload.tsn, lastTSN) {
		a.log.Debugf(
			"[%s] receive buffer full. dropping DATA with tsn=%d ssn=%d",
			a.name, chunkPayload.tsn, chunkPayload.streamSequenceNumber,
		)

		return false
	}

	a.log.Debugf(
		"[%s] receive buffer full, but accepted as this is a missing chunk with tsn=%d ssn=%d",
		a.name, chunkPayload.tsn, chunkPayload.streamSequenceNumber,
	)

	return true
}

// The caller should hold the lock.
func (a *Association) pushPayloadDataToStream(stream *Stream, chunkPayload *chunkPayloadData) bool {
	a.inboundTSNLedger.record(chunkPayload.tsn)
	if err := stream.handleData(chunkPayload); err != nil {
		a.abortProtocolViolation(err.Error())

		return false
	}

	return true
}

// A common routine for handleData and handleForwardTSN routines
// The caller should hold the lock.
func (a *Association) handlePeerLastTSNAndAcknowledgement(previousTSN uint32, sackImmediately bool) []*packet {
	var reply []*packet

	// Try to advance peerLastTSN

	// From RFC 3758 Sec 3.6:
	//   .. and then MUST further advance its cumulative TSN point locally
	//   if possible
	// Meaning, if peerLastTSN+1 points to a chunk that is received,
	// advance peerLastTSN until peerLastTSN+1 points to unreceived chunk.
	a.inboundTSNLedger.advance()
	if a.peerLastTSN() != previousTSN {
		// Revisit pending resets once after advancing the cumulative TSN.
		// Requests that are still pending already received an In Progress reply.
		for _, rstReq := range a.reconfigRequests {
			if !sna32LTE(rstReq.senderLastTSN, a.peerLastTSN()) {
				continue
			}
			resp := a.resetStreamsIfAny(rstReq)
			if resp != nil {
				a.log.Debugf("[%s] RESET RESPONSE: %+v", a.name, resp)
				reply = append(reply, resp)
			}
		}
	}

	hasPacketLoss := a.inboundTSNLedger.hasGaps()
	if hasPacketLoss {
		a.log.Tracef("[%s] packetloss: %s", a.name, a.inboundTSNLedger.gapAckBlocksString())
	}

	// RFC 4960 $6.7: SHOULD ack immediately when detecting a gap.
	if sackImmediately || hasPacketLoss || a.ackMode == ackModeNoDelay {
		a.immediateAckTriggered = true

		return reply
	}

	if a.ackMode == ackModeAlwaysDelay || (a.ackMode == ackModeNormal && a.ackState != ackStateImmediate) {
		if a.ackState == ackStateIdle {
			a.delayedAckTriggered = true
		} else {
			a.immediateAckTriggered = true
		}

		return reply
	}

	a.immediateAckTriggered = true

	return reply
}

// The caller should hold the lock.
func (a *Association) getMyReceiverWindowCredit() uint32 {
	var bytesQueued uint32
	for _, s := range a.streams {
		bytesQueued += uint32(s.getNumBytesInReassemblyQueue()) //nolint:gosec // G115
	}

	if bytesQueued >= a.maxReceiveBufferSize {
		return 0
	}

	return a.maxReceiveBufferSize - bytesQueued
}

// OpenStream opens a stream.
func (a *Association) OpenStream(
	streamIdentifier uint16,
	defaultPayloadType PayloadProtocolIdentifier,
) (*Stream, error) {
	a.lock.Lock()
	defer a.lock.Unlock()

	switch a.getState() {
	case shutdownAckSent, shutdownPending, shutdownReceived, shutdownSent, closed:
		return nil, ErrAssociationClosed
	case established:
		if a.streams[streamIdentifier] == nil &&
			streamIdentifier >= a.myMaxNumOutboundStreams && streamIdentifier >= a.myMaxNumInboundStreams {
			return nil, ErrStreamIdentifierOutOfRange
		}
	}

	return a.getOrCreateStream(streamIdentifier, false, defaultPayloadType), nil
}

// AcceptStream accepts a stream.
func (a *Association) AcceptStream() (*Stream, error) {
	s, ok := <-a.acceptCh
	if !ok {
		return nil, io.EOF // no more incoming streams
	}

	return s, nil
}

// createStream creates a stream. The caller should hold the lock and check no stream exists for this id.
func (a *Association) createStream(streamIdentifier uint16, accept bool) *Stream {
	nextSSN, nextMID := a.dormantInbound.initialCursors(streamIdentifier)
	stream := newStream(
		a,
		streamIdentifier,
		a.restartGeneration,
		a.maxReassemblyQueueEntries,
		nextSSN,
		nextMID,
		a.log,
		fmt.Sprintf("%d:%s", streamIdentifier, a.name),
	)

	if accept {
		select {
		case a.acceptCh <- stream:
			a.streams[streamIdentifier] = stream
			a.log.Debugf("[%s] accepted a new stream (streamIdentifier: %d)",
				a.name, streamIdentifier)
		default:
			a.log.Debugf("[%s] dropped a new stream (acceptCh size: %d)",
				a.name, len(a.acceptCh))

			return nil
		}
	} else {
		a.streams[streamIdentifier] = stream
	}

	a.dormantInbound.consume(streamIdentifier)

	return stream
}

// getOrCreateStream gets or creates a stream. The caller should hold the lock.
func (a *Association) getOrCreateStream(
	streamIdentifier uint16,
	accept bool,
	defaultPayloadType PayloadProtocolIdentifier,
) *Stream {
	if s, ok := a.streams[streamIdentifier]; ok {
		s.SetDefaultPayloadType(defaultPayloadType)

		return s
	}

	s := a.createStream(streamIdentifier, accept)
	if s != nil {
		s.SetDefaultPayloadType(defaultPayloadType)
	}

	return s
}

// measureRTT applies RFC 9260 section 6.3.1 C4/C5: sample once per round trip
// and exclude retransmitted or abandoned DATA (Karn's algorithm). The caller holds the lock.
func (a *Association) measureRTT(c *chunkPayloadData, now time.Time) {
	if c.nSent != 1 || c.abandoned() || sna32LT(c.tsn, a.minTSN2MeasureRTT) {
		return
	}
	a.minTSN2MeasureRTT = a.outboundTSNLedger.nextTSN()
	rtt := now.Sub(c.since)
	srtt := a.rtoMgr.setNewRTT(rtt.Seconds() * 1000)
	a.srtt.Store(srtt)
	// Keep a windowed minimum so RACK can adapt when the path RTT changes.
	a.rackDetector.rttSample(rtt, now)
	a.log.Tracef("[%s] SACK: measured-rtt=%f srtt=%f new-rto=%f",
		a.name, rtt.Seconds()*1000, srtt, a.rtoMgr.getRTO())
}

// The caller should hold the association lock.
func (a *Association) streamForAcknowledgedChunk(acked ackedChunk) *Stream {
	if acked.stream != nil {
		return acked.stream
	}

	return a.streams[acked.chunk.streamIdentifier]
}

// The caller should hold the lock.
func (a *Association) onCumulativeTSNAckPointAdvanced(prevCumAck, newCumAck, totalBytesAcked uint32) {
	// RFC 4960, sec 6.3.2.  Retransmission Timer Rules
	//   R2)  Whenever all outstanding data sent to an address have been
	//        acknowledged, turn off the T3-rtx timer of that address.
	if a.outboundTSNLedger.retainedCount() == 0 {
		a.log.Tracef("[%s] SACK: no more packet in-flight (pending=%d)", a.name, a.pendingQueue.size())
		a.t3RTX.stop()
		a.stopPTOTimer()
		a.stopRackTimer()
	} else {
		a.log.Tracef("[%s] T3-rtx timer start (pt2)", a.name)
		a.t3RTX.start(a.rtoMgr.getRTO())
	}

	prevCWND := a.CWND()
	inSlowStart := prevCWND <= a.congestionWindow.slowStartThreshold()
	backlogPending := a.pendingQueue.size() > 0

	if a.congestionWindow.onAckAdvanced(prevCumAck, newCumAck, totalBytesAcked, a.MTU(), backlogPending) {
		a.log.Debugf("[%s] exit fast-recovery", a.name)
		a.rackDetector.recordCompletedRecovery()
	}

	if inSlowStart {
		if !a.congestionWindow.inFastRecovery() && backlogPending {
			a.log.Tracef("[%s] updated cwnd=%d ssthresh=%d acked=%d (SS)",
				a.name, a.CWND(), a.congestionWindow.slowStartThreshold(), totalBytesAcked)
		} else {
			a.log.Tracef("[%s] cwnd did not grow: cwnd=%d ssthresh=%d acked=%d FR=%v pending=%d",
				a.name, a.CWND(), a.congestionWindow.slowStartThreshold(), totalBytesAcked,
				a.congestionWindow.inFastRecovery(), a.pendingQueue.size())
		}
	} else if a.CWND() != prevCWND {
		a.log.Tracef("[%s] updated cwnd=%d ssthresh=%d acked=%d (CA)",
			a.name, a.CWND(), a.congestionWindow.slowStartThreshold(), totalBytesAcked)
	}
}

// The caller should hold the lock.
func (a *Association) processFastRetransmission(
	cumTSNAckPoint uint32,
	htna uint32,
	highestReportedGapEnd uint32,
	cumTSNAckPointAdvanced bool,
	inFastRecoveryBeforeAck bool,
) error {
	// RFC 9260 Sec 7.2.4:
	// Count miss indications on every SACK for missing TSNs prior to HTNA.
	// When already in Fast Recovery before this SACK and the Cumulative TSN
	// Ack Point advanced, count every missing TSN prior to the highest
	// reported gap end instead.
	inFastRecoveryAtWalk := a.congestionWindow.inFastRecovery()
	maxTSN := htna
	if inFastRecoveryBeforeAck && cumTSNAckPointAdvanced {
		maxTSN = highestReportedGapEnd
	}

	shouldWake := false
	for tsn := cumTSNAckPoint + 1; sna32LT(tsn, maxTSN); tsn++ {
		chunk, ok := a.outboundTSNLedger.retained(tsn)
		if !ok {
			return fmt.Errorf("%w: %v", ErrTSNRequestNotExist, tsn)
		}
		if chunk.acked || chunk.abandoned() {
			continue
		}

		if chunk.missIndicator < 3 {
			chunk.missIndicator++
			if chunk.missIndicator == 3 {
				a.burstMitigation.onLoss(time.Now(), a.srttDuration())

				if !a.congestionWindow.inFastRecovery() {
					// 2)  If not in Fast Recovery, adjust the ssthresh and cwnd of the
					//     destination address(es) to which the missing DATA chunks were
					//     last sent, according to the formula described in Section 7.2.3.
					// 6)  If not in Fast Recovery, enter Fast Recovery and mark the highest
					//     outstanding TSN as the Fast Recovery exit point (RFC 9260).
					exitChunk := a.outboundTSNLedger.latestOutstanding()
					if exitChunk == nil {
						return fmt.Errorf("%w: %v", ErrTSNRequestNotExist, tsn)
					}
					if a.congestionWindow.onLoss(exitChunk.tsn, a.MTU()) {
						a.willRetransmitFast = true
						shouldWake = true

						a.log.Tracef("[%s] updated cwnd=%d ssthresh=%d inflight=%d (FR)",
							a.name, a.CWND(), a.congestionWindow.slowStartThreshold(), a.outboundTSNLedger.outstandingBytes())
					}
				}
			}
		}

		if inFastRecoveryAtWalk && chunk.missIndicator >= 3 && chunk.nSent == 1 && !chunk.retransmit {
			chunk.retransmit = true
			shouldWake = true
		}
	}

	if shouldWake {
		a.awakeWriteLoop()
	}

	return nil
}

type acknowledgementResult struct {
	htna                    uint32
	highestReportedGapEnd   uint32
	ackTime                 time.Time
	newestDeliveredSendTime time.Time
	newestDeliveredOrigTSN  uint32
	processed               bool
	cumTSNAckPointAdvanced  bool
	deliveredFound          bool
	inFastRecoveryBeforeAck bool
}

// processAcknowledgement applies the fields shared by SACK and SHUTDOWN.
// The caller should hold the lock.
func (a *Association) processAcknowledgement(
	selectiveAckChunk *chunkSelectiveAck,
) (acknowledgementResult, error) {
	// Capture acknowledgement receipt time before any synchronous buffer-release
	// callback runs so RTT measurements exclude callback latency.
	ackTime := time.Now()
	inFastRecoveryBeforeAck := a.congestionWindow.inFastRecovery()

	ackRes, err := a.outboundTSNLedger.applySack(
		selectiveAckChunk.cumulativeTSNAck,
		selectiveAckChunk.gapAckBlocks,
	)
	if err != nil {
		return acknowledgementResult{}, err
	}
	if !ackRes.processed {
		// RFC 4960 sec 6.2.1.  Processing a Received SACK
		// D)
		//   i) If Cumulative TSN Ack is less than the Cumulative TSN Ack
		//      Point, then drop the SACK.  Since Cumulative TSN Ack is
		//      monotonically increasing, a SACK whose Cumulative TSN Ack is
		//      less than the Cumulative TSN Ack Point indicates an out-of-
		//      order SACK.
		a.log.Debugf("[%s] SACK Cumulative ACK %v is older than ACK point %v",
			a.name,
			selectiveAckChunk.cumulativeTSNAck,
			ackRes.prevCumulative)

		return acknowledgementResult{}, nil
	}

	// RFC 9260 section 6.3.2 R3: cancel the old deadline before updating RTT
	// and before any unlock. After processing this valid SACK, the caller
	// restarts T3 if DATA remains.
	if ackRes.stopT3 {
		a.t3RTX.stop()
	}

	bytesAckedPerStream, totalBytesAcked,
		newestDeliveredSendTime, newestDeliveredOrigTSN,
		deliveredFound := a.consumeAcknowledgedChunks(ackRes.newlyAcked, ackTime)

	cumTSNAckPointAdvanced := ackRes.cumulativeAdvanced()
	if cumTSNAckPointAdvanced {
		a.log.Tracef("[%s] SACK: cumTSN advanced: %d -> %d",
			a.name,
			ackRes.prevCumulative,
			ackRes.newCumulative)
		a.onCumulativeTSNAckPointAdvanced(ackRes.prevCumulative, ackRes.newCumulative, totalBytesAcked)
	}

	for stream, nBytesAcked := range bytesAckedPerStream {
		a.lock.Unlock()
		stream.onBufferReleased(nBytesAcked)
		a.lock.Lock()
	}

	return acknowledgementResult{
		htna:                    ackRes.htna,
		highestReportedGapEnd:   ackRes.highestReportedGapEnd,
		ackTime:                 ackTime,
		newestDeliveredSendTime: newestDeliveredSendTime,
		newestDeliveredOrigTSN:  newestDeliveredOrigTSN,
		processed:               true,
		cumTSNAckPointAdvanced:  cumTSNAckPointAdvanced,
		deliveredFound:          deliveredFound,
		inFastRecoveryBeforeAck: inFastRecoveryBeforeAck,
	}, nil
}

// consumeAcknowledgedChunks applies per-chunk RACK removal, stream credit, RTT
// sampling, and newest delivered send time tracking in delivery order.
// The caller should hold the lock.
func (a *Association) consumeAcknowledgedChunks(
	newlyAcked []ackedChunk,
	ackTime time.Time,
) (
	bytesAckedPerStream map[*Stream]int,
	totalBytesAcked uint32,
	newestDeliveredSendTime time.Time,
	newestDeliveredOrigTSN uint32,
	deliveredFound bool,
) {
	bytesAckedPerStream = make(map[*Stream]int)
	for _, acked := range newlyAcked {
		// RACK: remove from xmit-time list since it's delivered.
		a.rackDetector.delivered(acked.chunk)

		// Sum acknowledged bytes against the stream instance that sent the
		// chunk, not a later stream that reused its identifier.
		if stream := a.streamForAcknowledgedChunk(acked); stream != nil {
			bytesAckedPerStream[stream] += acked.bytesAcked
			totalBytesAcked += uint32(acked.bytesAcked) //nolint:gosec // G115
		}

		if acked.chunk.acked {
			a.log.Tracef("[%s] tsn=%d has been sacked", a.name, acked.chunk.tsn)
		}

		a.measureRTT(acked.chunk, ackTime)

		// RFC 8985 (RACK) sec 5.2: RACK.segment is the most recently sent
		// segment that has been delivered, including retransmissions.
		if acked.chunk.since.After(newestDeliveredSendTime) {
			newestDeliveredSendTime = acked.chunk.since
			newestDeliveredOrigTSN = acked.chunk.tsn
			deliveredFound = true
		}
	}

	return bytesAckedPerStream, totalBytesAcked, newestDeliveredSendTime, newestDeliveredOrigTSN, deliveredFound
}

// finishAcknowledgement applies acknowledgement processing that does not
// depend on SACK-only fields.
// The caller should hold the lock.
func (a *Association) finishAcknowledgement(
	selectiveAckChunk *chunkSelectiveAck,
	result acknowledgementResult,
) error {
	err := a.processFastRetransmission(
		selectiveAckChunk.cumulativeTSNAck,
		result.htna,
		result.highestReportedGapEnd,
		result.cumTSNAckPointAdvanced,
		result.inFastRecoveryBeforeAck,
	)
	if err != nil {
		return err
	}

	if a.partialReliabilityEnabled() {
		a.advanceAbandonedPeerAckPoint()
		a.awakeWriteLoop()
	}

	return nil
}

// advanceAbandonedPeerAckPoint applies RFC 3758 Sec 3.5 C2-C3: advance the
// advanced peer ack point over consecutive abandoned chunks and schedule
// FORWARD-TSN when it exceeds the cumulative TSN ack point.
// The caller should hold the lock.
func (a *Association) advanceAbandonedPeerAckPoint() {
	if !a.partialReliabilityEnabled() {
		return
	}

	if a.outboundTSNLedger.advanceAbandoned() {
		a.willSendForwardTSN = true
	}
}

// The caller should hold the lock.
func (a *Association) handleSack(selectiveAckChunk *chunkSelectiveAck) error {
	a.log.Tracef(
		"[%s] SACK: cumTSN=%d a_rwnd=%d",
		a.name, selectiveAckChunk.cumulativeTSNAck, selectiveAckChunk.advertisedReceiverWindowCredit,
	)
	state := a.getState()
	if state != established && state != shutdownPending && state != shutdownReceived {
		return nil
	}

	a.stats.incSACKsReceived()

	result, err := a.processAcknowledgement(selectiveAckChunk)
	if err != nil || !result.processed {
		return err
	}

	// New rwnd value
	// RFC 4960 sec 6.2.1.  Processing a Received SACK
	// D)
	//   ii) Set rwnd equal to the newly received a_rwnd minus the number
	//       of bytes still outstanding after processing the Cumulative
	//       TSN Ack and the Gap Ack Blocks.

	// Acknowledged bytes were already subtracted by applySack.
	bytesOutstanding := uint32(a.outboundTSNLedger.outstandingBytes()) //nolint:gosec // G115
	if bytesOutstanding >= selectiveAckChunk.advertisedReceiverWindowCredit {
		a.setRWND(0)
	} else {
		a.setRWND(selectiveAckChunk.advertisedReceiverWindowCredit - bytesOutstanding)
	}

	if err = a.finishAcknowledgement(selectiveAckChunk, result); err != nil {
		return err
	}

	a.postprocessSack(state, result.cumTSNAckPointAdvanced)
	if r := a.inboundReplies; r != nil && state == shutdownPending && a.getState() == shutdownSent && result.cumTSNAckPointAdvanced {
		r.finalDataAcknowledged = true
	}

	// RACK
	a.onRackAfterSACK(
		result.deliveredFound,
		result.newestDeliveredSendTime,
		result.newestDeliveredOrigTSN,
		result.ackTime,
		selectiveAckChunk,
	)

	// adaptive burst mitigation
	ackProgress := result.cumTSNAckPointAdvanced || result.deliveredFound
	a.burstMitigation.onAck(a.outboundTSNLedger.cumulativeTSN(), ackProgress)

	return nil
}

// The caller must hold the lock. This method was only added because the
// linter was complaining about the "cognitive complexity" of handleSack.
func (a *Association) postprocessSack(state uint32, shouldAwakeWriteLoop bool) {
	switch {
	case a.outboundTSNLedger.retainedCount() > 0:
		// Start timer. (noop if already started)
		a.log.Tracef("[%s] T3-rtx timer start (pt3)", a.name)
		a.t3RTX.start(a.rtoMgr.getRTO())
	case a.pendingQueue.size() > 0:
		// The SACK opened room for DATA accepted before shutdown started.
		shouldAwakeWriteLoop = true
	default:
		// No more queued or outstanding DATA; advance shutdown if needed.
		if a.advanceShutdownAfterDataDrain(state) {
			shouldAwakeWriteLoop = true
		}
	}

	if shouldAwakeWriteLoop {
		a.awakeWriteLoop()
	}
}

// The caller should hold the lock.
func (a *Association) advanceShutdownAfterDataDrain(state uint32) bool {
	if a.shutdownAfterInput || a.hasPendingOrInflightData() {
		return false
	}

	switch state {
	case shutdownPending:
		a.requestClosingChunk(&chunkShutdown{})
		a.setState(shutdownSent)
	case shutdownReceived:
		a.requestClosingChunk(&chunkShutdownAck{})
		a.setState(shutdownAckSent)
	default:
		return false
	}

	return true
}

// The caller should hold the lock.
func (a *Association) hasPendingOrInflightData() bool {
	return a.pendingQueue.size() > 0 || a.outboundTSNLedger.retainedCount() > 0 || a.outgoingResets.hasParked()
}

// processShutdownAcknowledgement processes the Cumulative TSN Ack carried by
// a SHUTDOWN without applying SACK-only fields such as a_rwnd.
// The caller should hold the lock.
func (a *Association) processShutdownAcknowledgement(c *chunkShutdown) error {
	// RFC 9260 Section 9.2 permits SHUTDOWN to cumulatively acknowledge
	// contiguous DATA without a separate SACK.
	ack := &chunkSelectiveAck{cumulativeTSNAck: c.cumulativeTSNAck}
	result, err := a.processAcknowledgement(ack)
	if err != nil {
		return err
	}
	if result.processed {
		if err = a.finishAcknowledgement(ack, result); err != nil {
			return err
		}

		a.onRackAfterSACK(
			result.deliveredFound,
			result.newestDeliveredSendTime,
			result.newestDeliveredOrigTSN,
			result.ackTime,
			ack,
		)
		a.burstMitigation.onAck(a.outboundTSNLedger.cumulativeTSN(), result.cumTSNAckPointAdvanced || result.deliveredFound)
	}

	return nil
}

func isShutdownHandleState(state uint32) bool {
	switch state {
	case established, shutdownPending, shutdownReceived, shutdownSent:
		return true
	default:
		return false
	}
}

func entersShutdownReceived(state uint32) bool {
	return state == established || state == shutdownPending
}

// The caller should hold the lock.
func (a *Association) finishShutdownHandling(state uint32) {
	switch state {
	case established, shutdownPending, shutdownReceived:
		if a.hasPendingOrInflightData() {
			a.setState(shutdownReceived)
			if a.pendingQueue.size() > 0 {
				a.awakeWriteLoop()
			}
		} else {
			// No more queued or outstanding DATA, send shutdown ack.
			a.requestClosingChunk(&chunkShutdownAck{})
			a.setState(shutdownAckSent)

			a.awakeWriteLoop()
		}
	}
}

// The caller should hold the lock.
func (a *Association) handleShutdown(shutdown *chunkShutdown) error {
	if a.shutdownCompletePending {
		return nil
	}

	state := a.getState()
	if state == shutdownAckSent {
		// Continue responding to retransmitted SHUTDOWN chunks after reaching
		// SHUTDOWN-RECEIVED, as required by RFC 9260 Section 9.2.
		a.retransmitShutdownAck()

		return nil
	}

	if state == shutdownSent {
		// RFC 9260 Section 9.2 requires an immediate SHUTDOWN ACK for a
		// crossed shutdown. Since SHUTDOWN-SENT is entered only after all
		// outbound DATA has been acknowledged, the peer's cumulative TSN ACK
		// cannot release any additional DATA and must not delay the response.
		a.t2Shutdown.stop()
		a.willSendShutdown = false
		a.requestClosingChunk(&chunkShutdownAck{})
		a.setState(shutdownAckSent)

		a.awakeWriteLoop()

		return nil
	}

	if !isShutdownHandleState(state) {
		return nil
	}

	if entersShutdownReceived(state) {
		// Reject new user DATA before acknowledgement processing can release
		// a.lock and invoke a stream's OnBufferedAmountLow callback.
		a.setState(shutdownReceived)
	}

	previousCumulativeTSN := a.outboundTSNLedger.cumulativeTSN()
	if err := a.processShutdownAcknowledgement(shutdown); err != nil {
		// Invalid acknowledgement fields are rejected before the transmit
		// acknowledgement point advances. Restore the pre-SHUTDOWN state so a
		// malformed chunk cannot strand the association in SHUTDOWN-RECEIVED.
		if a.outboundTSNLedger.cumulativeTSN() == previousCumulativeTSN {
			a.setState(state)
		}

		return err
	}

	if entersShutdownReceived(state) {
		a.unblockPendingWrites()
	}
	a.finishShutdownHandling(state)

	return nil
}

// The caller should hold the lock.
func (a *Association) handleShutdownAck(_ *chunkShutdownAck) {
	state := a.getState()
	if state == shutdownSent || state == shutdownAckSent {
		a.t2Shutdown.stop()
		a.willSendShutdown = false
		a.willSendShutdownAck = false
		a.shutdownCompletePending = true
		if a.inboundReplies == nil {
			a.willSendShutdownComplete = true
		}

		a.awakeWriteLoop()
	}
}

func (a *Association) handleShutdownComplete(_ *chunkShutdownComplete) error {
	state := a.getState()
	if state == shutdownAckSent {
		a.t2Shutdown.stop()
		a.closingReplies = nil

		return a.close()
	}

	return nil
}

func (a *Association) handleAbort(c *chunkAbort) error {
	var errStr strings.Builder
	hasUserInitiatedAbort := false
	for _, e := range c.errorCauses {
		fmt.Fprintf(&errStr, "(%s)", e)
		if e.errorCauseCode() == userInitiatedAbort {
			hasUserInitiatedAbort = true
		}
	}

	_ = a.close()

	if hasUserInitiatedAbort {
		return fmt.Errorf("[%s] %w: %w: %s", a.name, ErrChunk, ErrUserInitiatedAbort, errStr.String())
	}

	return fmt.Errorf("[%s] %w: %s", a.name, ErrChunk, errStr.String())
}

// createForwardTSN generates a FORWARD TSN chunk reporting ordered streams only.
// The caller should hold the lock.
func (a *Association) createForwardTSN() *chunkForwardTSN {
	// RFC 3758: report the highest SSN per ordered stream (3.5 C4); unordered is excluded (3.2).
	streamMap := map[uint16]uint16{} // to report only once per SI
	cumTSN := a.outboundTSNLedger.cumulativeTSN()
	advTSN := a.outboundTSNLedger.advancedPeerAckPoint()
	for i := cumTSN + 1; sna32LTE(i, advTSN); i++ {
		chunkPayload, ok := a.outboundTSNLedger.retained(i)
		if !ok {
			break
		}
		if chunkPayload.unordered {
			continue
		}

		ssn, ok := streamMap[chunkPayload.streamIdentifier]
		if !ok {
			streamMap[chunkPayload.streamIdentifier] = chunkPayload.streamSequenceNumber
		} else if sna16LT(ssn, chunkPayload.streamSequenceNumber) {
			// to report only once with greatest SSN
			streamMap[chunkPayload.streamIdentifier] = chunkPayload.streamSequenceNumber
		}
	}

	fwdtsn := &chunkForwardTSN{
		newCumulativeTSN: advTSN,
		streams:          []chunkForwardTSNStream{},
	}

	var streamStr strings.Builder
	for si, ssn := range streamMap {
		fmt.Fprintf(&streamStr, "(si=%d ssn=%d)", si, ssn)
		fwdtsn.streams = append(fwdtsn.streams, chunkForwardTSNStream{
			identifier: si,
			sequence:   ssn,
		})
	}
	a.log.Tracef(
		"[%s] building fwdtsn: newCumulativeTSN=%d cumTSN=%d - %s",
		a.name, fwdtsn.newCumulativeTSN, cumTSN, streamStr.String(),
	)

	return fwdtsn
}

// createIForwardTSN generates I-FORWARD-TSN chunk.
// The caller should hold the lock.
func (a *Association) createIForwardTSN() *chunkIForwardTSN {
	ordered := map[uint16]uint32{}
	unordered := map[uint16]uint32{}
	cumTSN := a.outboundTSNLedger.cumulativeTSN()
	advTSN := a.outboundTSNLedger.advancedPeerAckPoint()
	for i := cumTSN + 1; sna32LTE(i, advTSN); i++ {
		c, ok := a.outboundTSNLedger.retained(i)
		if !ok {
			break
		}
		if c.unordered {
			mid, ok := unordered[c.streamIdentifier]
			if !ok || sna32LT(mid, c.messageIdentifier) {
				unordered[c.streamIdentifier] = c.messageIdentifier
			}
		} else {
			mid, ok := ordered[c.streamIdentifier]
			if !ok || sna32LT(mid, c.messageIdentifier) {
				ordered[c.streamIdentifier] = c.messageIdentifier
			}
		}
	}

	fwdtsn := &chunkIForwardTSN{
		newCumulativeTSN: advTSN,
		streams:          []chunkIForwardTSNStream{},
	}

	for si, mid := range ordered {
		fwdtsn.streams = append(fwdtsn.streams, chunkIForwardTSNStream{
			identifier:        si,
			unordered:         false,
			messageIdentifier: mid,
		})
	}
	for si, mid := range unordered {
		fwdtsn.streams = append(fwdtsn.streams, chunkIForwardTSNStream{
			identifier:        si,
			unordered:         true,
			messageIdentifier: mid,
		})
	}

	return fwdtsn
}

// createPacket wraps chunks in a packet.
// The caller should hold the read lock.
func (a *Association) createPacket(cs []chunk) *packet {
	return &packet{
		verificationTag: a.peerVerificationTag,
		sourcePort:      a.sourcePort,
		destinationPort: a.destinationPort,
		chunks:          cs,
	}
}

// The caller should hold the lock.
func (a *Association) handleReconfig(reconfigChunk *chunkReconfig) ([]*packet, error) {
	a.log.Tracef("[%s] handleReconfig", a.name)

	// RFC 6525 Section 3.1:
	//   If a sender transmits an unsupported combination, the receiver SHOULD
	//   send an ERROR chunk with a Protocol Violation cause.
	// Validate before handling any parameter so that a rejected chunk leaves
	// the association untouched.
	if err := reconfigChunk.validateCombination(); err != nil {
		a.log.Warnf("[%s] rejecting RE-CONFIG chunk: %v", a.name, err)

		return []*packet{a.createPacket([]chunk{&chunkError{
			errorCauses: []errorCause{&errorCauseProtocolViolation{
				additionalInformation: []byte(ErrChunkReconfigInvalidCombination.Error()),
			}},
		}})}, nil
	}

	pp := make([]*packet, 0)

	pkt, err := a.handleReconfigParam(reconfigChunk.paramA)
	if err != nil {
		return nil, err
	}
	if pkt != nil {
		pp = append(pp, pkt)
	}

	if reconfigChunk.paramB != nil {
		pkt, err = a.handleReconfigParam(reconfigChunk.paramB)
		if err != nil {
			return nil, err
		}
		if pkt != nil {
			pp = append(pp, pkt)
		}
	}

	return pp, nil
}

// The caller should hold the lock.
func (a *Association) handleForwardTSN(chunkTSN *chunkForwardTSN) []*packet {
	a.log.Tracef("[%s] FwdTSN: %s", a.name, chunkTSN.String())

	if a.useInterleaving {
		a.abortProtocolViolation("received FORWARD-TSN with interleaving enabled")

		return nil
	}

	if !a.useForwardTSN {
		a.log.Warn("[%s] received FwdTSN but not enabled")
		// Return an error chunk
		cerr := &chunkError{
			errorCauses: []errorCause{&errorCauseUnrecognizedChunkType{}},
		}
		outbound := &packet{}
		outbound.verificationTag = a.peerVerificationTag
		outbound.sourcePort = a.sourcePort
		outbound.destinationPort = a.destinationPort
		outbound.chunks = []chunk{cerr}

		return []*packet{outbound}
	}

	// From RFC 3758 Sec 3.6:
	//   Note, if the "New Cumulative TSN" value carried in the arrived
	//   FORWARD TSN chunk is found to be behind or at the current cumulative
	//   TSN point, the data receiver MUST treat this FORWARD TSN as out-of-
	//   date and MUST NOT update its Cumulative TSN.  The receiver SHOULD
	//   send a SACK to its peer (the sender of the FORWARD TSN) since such a
	//   duplicate may indicate the previous SACK was lost in the network.

	if a.inboundReplies.deferReceiveChunk(chunkTSN, a.getState()) {
		return nil
	}

	a.log.Tracef("[%s] should send ack? newCumTSN=%d peerLastTSN=%d",
		a.name, chunkTSN.newCumulativeTSN, a.peerLastTSN())
	previousTSN := a.peerLastTSN()
	if a.inboundTSNLedger.forward(chunkTSN.newCumulativeTSN) {
		a.log.Tracef("[%s] sending ack on Forward TSN", a.name)
		a.immediateAckTriggered = true

		return nil
	}

	// From RFC 3758 Sec 3.6:
	//   the receiver MUST perform the same TSN handling, including duplicate
	//   detection, gap detection, SACK generation, cumulative TSN
	//   advancement, etc. as defined in RFC 2960 [2]---with the following
	//   exceptions and additions.
	//
	//   When a FORWARD TSN chunk arrives, the data receiver MUST first update
	//   its cumulative TSN point to the value carried in the FORWARD TSN
	//   chunk,

	// Report new peerLastTSN value and abandoned largest SSN value to
	// corresponding streams so that the abandoned chunks can be removed
	// from the reassemblyQueue.
	for _, forwarded := range chunkTSN.streams {
		if s, ok := a.streams[forwarded.identifier]; ok {
			s.handleForwardTSNForOrdered(forwarded.sequence)

			continue
		}
		a.dormantInbound.advanceSSN(forwarded.identifier, forwarded.sequence)
	}

	// TSN may be forewared for unordered chunks. ForwardTSN chunk does not
	// report which stream identifier it skipped for unordered chunks.
	// Therefore, we need to broadcast this event to all existing streams for
	// unordered chunks.
	// See https://github.com/pion/sctp/issues/106
	for _, s := range a.streams {
		s.handleForwardTSNForUnordered(chunkTSN.newCumulativeTSN)
	}

	return a.handlePeerLastTSNAndAcknowledgement(previousTSN, false)
}

// The caller should hold the lock.
func (a *Association) handleIForwardTSN(chunkTSN *chunkIForwardTSN) []*packet {
	a.log.Tracef("[%s] I-FwdTSN: %s", a.name, chunkTSN.String())

	if !a.useIForwardTSN {
		a.abortProtocolViolation("received I-FORWARD-TSN without support")

		return nil
	}

	if a.inboundReplies.deferReceiveChunk(chunkTSN, a.getState()) {
		return nil
	}

	a.log.Tracef("[%s] should send ack? newCumTSN=%d peerLastTSN=%d",
		a.name, chunkTSN.newCumulativeTSN, a.peerLastTSN())
	previousTSN := a.peerLastTSN()
	if a.inboundTSNLedger.forward(chunkTSN.newCumulativeTSN) {
		a.log.Tracef("[%s] sending ack on I-Forward TSN", a.name)
		a.immediateAckTriggered = true

		return nil
	}

	for _, forwarded := range chunkTSN.streams {
		if s, ok := a.streams[forwarded.identifier]; ok {
			if forwarded.unordered {
				s.handleForwardTSNForUnorderedMID(forwarded.messageIdentifier)
			} else {
				s.handleForwardTSNForOrderedMID(forwarded.messageIdentifier)
			}

			continue
		}
		if !forwarded.unordered {
			a.dormantInbound.advanceMID(forwarded.identifier, forwarded.messageIdentifier)
		}
	}

	return a.handlePeerLastTSNAndAcknowledgement(previousTSN, false)
}

func (a *Association) sendResetRequest(stream *Stream) error {
	a.lock.Lock()
	defer a.lock.Unlock()

	state := a.getState()
	if state != established {
		return fmt.Errorf("%w: state=%s", ErrResetPacketInStateNotExist,
			getAssociationStateString(state))
	}

	if stream.streamIdentifier >= a.myMaxNumOutboundStreams {
		return nil // There is no outgoing stream to reset.
	}

	// Create DATA chunk which only contains valid stream identifier with
	// nil userData and use it as a reset marker from the stream instance.
	marker := &chunkPayloadData{
		stream:            stream,
		streamIdentifier:  stream.streamIdentifier,
		beginningFragment: true,
		endingFragment:    true,
		userData:          nil,
	}

	if a.outgoingResets.pending(stream.streamIdentifier) {
		a.outgoingResets.park(stream.streamIdentifier, []*chunkPayloadData{marker})

		return nil
	}

	a.pendingQueue.push(marker)
	a.outgoingResets.admitMarker(stream.streamIdentifier)
	a.awakeWriteLoop()

	return nil
}

// The caller must hold a.lock.
func (a *Association) relayBlockWritableLocked(woken bool) {
	if !woken || !a.blockWrite || a.writePending {
		return
	}
	// Pass the consumed notification to another waiter when the reservation remains free.
	select {
	case a.writeNotify <- struct{}{}:
	default:
	}
}

// pushReleasedOutgoingResetEntriesLocked numbers released writes through their
// producing stream instances and pushes released writes and reset markers into
// pendingQueue in order. The caller must hold a.lock.
func (a *Association) pushReleasedOutgoingResetEntriesLocked(released [][]*chunkPayloadData) {
	var (
		pushedData bool
		pushedAny  bool
	)

	for _, entry := range released {
		if len(entry) == 0 {
			continue
		}
		if len(entry) == 1 && entry[0].isResetMarker() {
			a.pendingQueue.push(entry[0])
			pushedAny = true

			continue
		}
		entry[0].stream.numberWrite(entry)
		for _, c := range entry {
			a.pendingQueue.push(c)
		}
		pushedData = true
		pushedAny = true
	}

	if pushedData && a.blockWrite {
		a.writePending = true
	}
	if pushedAny {
		a.awakeWriteLoop()
	}
}

// The caller should hold the lock.
func (a *Association) handleReconfigParam(raw param) (*packet, error) {
	switch par := raw.(type) {
	case *paramOutgoingResetRequest:
		a.log.Tracef("[%s] handleReconfigParam (OutgoingResetRequest)", a.name)
		rsn := par.reconfigRequestSequenceNumber
		if r := a.inboundReplies; r != nil && (a.willSendAbort || r.included[rsn]) {
			return nil, nil //nolint:nilnil // Terminal input or an already reserved result.
		}
		if a.hasCompletedPeerRSN && rsn == a.completedPeerRSN {
			// Reserve the replay before a later reset can replace completedPeerRSN.
			if r := a.inboundReplies; r != nil && r.closing {
				r.stageReset(rsn, nil)
				return nil, nil //nolint:nilnil // Publish the replay at packet completion.
			}
			response, _ := a.reservePerformedReset(rsn)

			return response, nil
		}
		if pending, ok := a.reconfigRequests[rsn]; ok {
			return a.resetStreamsIfAny(pending), nil
		}
		mustWait := !sna32LTE(par.senderLastTSN, a.peerLastTSN()) || (a.inboundReplies != nil && a.inboundReplies.remaining < resetResponseSize)
		if (mustWait || (a.inboundReplies != nil && a.inboundReplies.closing)) && len(a.reconfigRequests) >= maxReconfigRequests {
			// We have too many reconfig requests outstanding. Drop the request and let
			// the peer retransmit. A well behaved peer should only have 1 outstanding
			// reconfig request.
			//
			// RFC 6525: https://www.rfc-editor.org/rfc/rfc6525.html#section-5.1.1
			//    At any given time, there MUST NOT be more than one request in flight.
			//    So, if the Re-configuration Timer is running and the RE-CONFIG chunk
			//    contains at least one request parameter, the chunk MUST be buffered.
			// chrome:
			// https://chromium.googlesource.com/external/webrtc/+/refs/heads/main/net/dcsctp/socket/stream_reset_handler.cc#271
			return nil, fmt.Errorf("%w: %d", ErrTooManyReconfigRequests, len(a.reconfigRequests))
		}
		a.reconfigRequests[rsn] = par

		return a.resetStreamsIfAny(par), nil
	case *paramReconfigResponse:
		a.log.Tracef("[%s] handleReconfigParam (ReconfigResponse)", a.name)
		timerAction, released := a.outgoingResets.onResponse(par.reconfigResponseSequenceNumber, par.result)
		switch timerAction {
		case outgoingResetTimerRearm:
			// RFC 6525: https://www.rfc-editor.org/rfc/rfc6525.html#section-5.2.7
			//
			//   If the Result field indicates "In progress", the timer for the
			//   Re-configuration Request Sequence Number is started again.  If
			//   the timer runs out, the RE-CONFIG chunk MUST be retransmitted
			//   but the corresponding error counters MUST NOT be incremented.
			a.tReconfig.stop()
			a.tReconfig.start(a.rtoMgr.getRTO())
		case outgoingResetTimerStop:
			a.tReconfig.stop()
		case outgoingResetTimerNone:
		}
		a.pushReleasedOutgoingResetEntriesLocked(released)

		return nil, nil //nolint:nilnil // no reply packet to send for a reconfig response
	default:
		return nil, fmt.Errorf("%w: %t", ErrParamterType, par)
	}
}

// The caller should hold the lock.
func (a *Association) resetStreamsIfAny(resetRequest *paramOutgoingResetRequest) *packet {
	rsn := resetRequest.reconfigRequestSequenceNumber
	if !sna32LTE(resetRequest.senderLastTSN, a.peerLastTSN()) {
		a.log.Debugf("[%s] resetStream(): senderLastTSN=%d > peerLastTSN=%d",
			a.name, resetRequest.senderLastTSN, a.peerLastTSN())

		return a.replyToReset(rsn, reconfigResultInProgress)
	}

	if r := a.inboundReplies; r != nil && r.closing {
		if r.completing {
			if !r.included[rsn] && r.reserveReset(rsn) {
				r.detached = append(r.detached, a.applyInboundReset(resetRequest)...)
			}
		} else {
			r.stageReset(rsn, resetRequest)
		}
		return nil
	}
	response, fits := a.reservePerformedReset(rsn)
	if !fits {
		return nil
	}

	detached := a.applyInboundReset(resetRequest)
	if len(detached) != 0 {
		a.lock.Unlock()
		notifyInboundResets(detached)
		a.lock.Lock()
	}
	return response
}

func notifyInboundResets(detached []*Stream) {
	for _, stream := range detached {
		stream.onInboundStreamReset()
	}
}

func (a *Association) applyInboundReset(resetRequest *paramOutgoingResetRequest) []*Stream {
	rsn := resetRequest.reconfigRequestSequenceNumber
	a.log.Debugf("[%s] resetStream(): senderLastTSN=%d <= peerLastTSN=%d",
		a.name, resetRequest.senderLastTSN, a.peerLastTSN())
	var detached []*Stream
	detach := func(id uint16) {
		a.dormantInbound.suppress(id)
		if stream, ok := a.streams[id]; ok {
			a.log.Debugf("[%s] deleting stream %d", a.name, id)
			detached = append(detached, stream)
			delete(a.streams, id)
		}
	}

	if len(resetRequest.streamIdentifiers) == 0 {
		a.dormantInbound.suppressKnown()
		for id := range a.streams {
			detach(id)
		}
	} else {
		for _, id := range resetRequest.streamIdentifiers {
			detach(id)
		}
	}

	delete(a.reconfigRequests, rsn)
	a.completedPeerRSN = rsn
	a.hasCompletedPeerRSN = true

	return detached
}

// The caller should hold the lock.
func (a *Association) replyToReset(rsn uint32, result reconfigResult) *packet {
	response := &paramReconfigResponse{reconfigResponseSequenceNumber: rsn, result: result}
	if r := a.inboundReplies; r != nil {
		r.otherResets = append(r.otherResets, response)

		return nil
	}

	return a.createPacket([]chunk{&chunkReconfig{paramA: response}})
}

// Move the chunk peeked with a.pendingQueue.peek() to the outbound TSN ledger.
// The caller should hold the lock.
func (a *Association) movePendingDataChunkToInflightQueue(chunkPayload *chunkPayloadData) {
	if err := a.pendingQueue.pop(chunkPayload); err != nil {
		a.log.Errorf("[%s] failed to pop from pending queue: %s", a.name, err.Error())
	}

	// Assign TSN and original send time
	now := time.Now()
	chunkPayload.since = now
	chunkPayload.recordMessageLifetimeStart(now)
	chunkPayload.nSent = 1
	a.outboundTSNLedger.assign(chunkPayload)

	a.checkPartialReliabilityStatus(chunkPayload)

	a.log.Tracef(
		"[%s] sending ppi=%d tsn=%d ssn=%d sent=%d len=%d (%v,%v)",
		a.name,
		chunkPayload.payloadType,
		chunkPayload.tsn,
		chunkPayload.streamSequenceNumber,
		chunkPayload.nSent,
		len(chunkPayload.userData),
		chunkPayload.beginningFragment,
		chunkPayload.endingFragment,
	)

	// RACK: track outstanding original transmissions by send time. Register
	// after checkPartialReliabilityStatus so a zero-retransmission-limit
	// fragment whose sibling fragments are still pending stays tracked until
	// the full message is in flight and effectively abandoned.
	a.rackDetector.sent(chunkPayload)
}

// popPendingDataChunksToSend pops chunks from the pending queues as many as
// the cwnd and rwnd allows to send.
// The caller should hold the lock.
func (a *Association) popPendingDataChunksToSend(
	allowance *dataBurstAllowance,
) ([][]chunk, []*Stream) {
	packer := dataPacketPacker{mtu: a.MTU(), allowance: allowance}
	var streamsToReset []*Stream

	if a.pendingQueue.size() > 0 {
		// RFC 4960 sec 6.1.  Transmission of DATA Chunks
		//   A) At any given time, the data sender MUST NOT transmit new data to
		//      any destination transport address if its peer's rwnd indicates
		//      that the peer has no buffer space (i.e., rwnd is 0; see Section
		//      6.2.1).  However, regardless of the value of rwnd (including if it
		//      is 0), the data sender can always have one DATA chunk in flight to
		//      the receiver if allowed by cwnd (see rule B, below).

		for {
			chunkPayload := a.pendingQueue.peek()
			if chunkPayload == nil {
				break // no more pending data
			}

			if chunkPayload.isResetMarker() {
				err := a.pendingQueue.pop(chunkPayload)
				if err != nil {
					a.log.Errorf("failed to pop from pending queue: %s", err.Error())
				} else {
					streamsToReset = append(streamsToReset, chunkPayload.stream)
				}

				continue
			}

			dataLen := uint32(len(chunkPayload.userData)) //nolint:gosec // G115

			if uint32(a.outboundTSNLedger.outstandingBytes())+dataLen > a.CWND() { //nolint:gosec // G115
				break // would exceeds cwnd
			}

			if dataLen > a.RWND() {
				break // no more rwnd
			}

			if !packer.place(chunkPayload) {
				break
			}

			a.setRWND(a.RWND() - dataLen)

			a.movePendingDataChunkToInflightQueue(chunkPayload)
		}

		// allow one DATA chunk if nothing is inflight to the receiver.
		if len(packer.groups) == 0 && a.outboundTSNLedger.retainedCount() == 0 {
			// Send one zero-window probe without debiting RWND.
			c := a.pendingQueue.peek()
			if c != nil && !c.isResetMarker() && len(c.userData) > 0 && packer.place(c) {
				a.movePendingDataChunkToInflightQueue(c)
			}
		}
		if a.blockWrite && a.writePending && a.pendingQueue.size() == 0 {
			a.log.Tracef("[%s] all pending data have been sent, notify writable", a.name)
			a.notifyBlockWritable()
		}
	}

	return packer.groups, streamsToReset
}

// validateStreamWrite checks the live association and stream while both locks are held.
func (a *Association) validateStreamWrite(stream *Stream, generation uint64) error {
	if state := a.getState(); state != established {
		return fmt.Errorf("%w: state=%s", ErrPayloadDataStateNotExist,
			getAssociationStateString(state))
	}
	if generation != a.restartGeneration {
		return ErrAssociationRestarted
	}
	if stream.state != StreamStateOpen {
		return ErrStreamClosed
	}
	if stream.streamIdentifier >= a.myMaxNumOutboundStreams {
		return ErrStreamIdentifierOutOfRange
	}

	return nil
}

// sendPayloadData queues the chunks of a nonempty public stream write.
func (a *Association) sendPayloadData(
	ctx context.Context,
	stream *Stream,
	generation uint64,
	chunks []*chunkPayloadData,
) error {
	a.lock.Lock()

	var waitedOn chan struct{}
	woken := false
	for {
		// Close marks the stream before taking a.lock to queue the reset.
		// Rechecking under a.lock orders this write before the reset or rejects it.
		stream.lock.RLock()
		err := a.validateStreamWrite(stream, generation)
		stream.lock.RUnlock()
		if err != nil {
			// Restart and shutdown replace the notification channel under this lock.
			a.relayBlockWritableLocked(woken && waitedOn == a.writeNotify)
			a.lock.Unlock()

			return err
		}
		if !a.blockWrite || !a.writePending {
			break
		}
		waitedOn = a.writeNotify
		a.lock.Unlock()
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case _, ok := <-waitedOn:
			woken = ok
		}
		a.lock.Lock()
	}
	if a.outgoingResets.pending(stream.streamIdentifier) {
		a.outgoingResets.park(stream.streamIdentifier, chunks)
		a.relayBlockWritableLocked(woken)
		a.lock.Unlock()

		return nil
	}
	if a.blockWrite {
		a.writePending = true
	}

	stream.numberWrite(chunks)

	// Push the chunks into the pending queue first.
	for _, c := range chunks {
		a.pendingQueue.push(c)
	}

	a.lock.Unlock()
	a.awakeWriteLoop()

	return nil
}

// The caller should hold the lock.
func (a *Association) checkPartialReliabilityStatus(chunkPayload *chunkPayloadData) {
	if !a.partialReliabilityEnabled() || chunkPayload.stream == nil {
		return
	}

	if chunkPayload.stream.retransmissionLimitReached(chunkPayload.payloadType, chunkPayload.nSent) {
		chunkPayload.setAbandoned(true)
		a.rackDetector.abandoned(chunkPayload)
		a.log.Tracef(
			"[%s] marked as abandoned: tsn=%d ppi=%d (remix: %d)",
			a.name, chunkPayload.tsn, chunkPayload.payloadType, chunkPayload.nSent,
		)
	}
}

// commitRetransmission updates the send state of a retransmitted chunk once it
// has been placed in a packet. Each retransmission loop passes its own send
// time. The partial-reliability check runs after the send count and the RACK
// update.
// The caller should hold the lock.
func (a *Association) commitRetransmission(chunkPayload *chunkPayloadData, sendTime time.Time) {
	chunkPayload.nSent++
	chunkPayload.since = sendTime
	a.rackDetector.retransmitted(chunkPayload)

	a.checkPartialReliabilityStatus(chunkPayload)
}

// retransmissionCandidateEligible decides whether a selected retransmission
// candidate may be placed on the wire, evaluating timed abandonment against the
// message's stable lifetime reference before any congestion window, peer's
// receive credit, packet capacity, burst allowance or send-state update.
// The caller should hold the lock.
func (a *Association) retransmissionCandidateEligible(
	chunkPayload *chunkPayloadData,
	now time.Time,
) (eligible bool, abandoned bool) {
	if chunkPayload.acked {
		chunkPayload.retransmit = false

		return false, false
	}

	if chunkPayload.abandoned() {
		chunkPayload.retransmit = false
		a.rackDetector.abandoned(chunkPayload)

		return false, false
	}

	if !chunkPayload.allInflight() || !a.partialReliabilityEnabled() || chunkPayload.stream == nil {
		return true, false
	}

	lifetimeStart := chunkPayload.messageLifetimeStart()
	if chunkPayload.stream.messageExpired(chunkPayload.payloadType, lifetimeStart, now) {
		chunkPayload.setAbandoned(true)
		a.rackDetector.abandoned(chunkPayload)
		chunkPayload.retransmit = false
		a.log.Tracef(
			"[%s] marked as abandoned: tsn=%d ppi=%d (timed: %d)",
			a.name, chunkPayload.tsn, chunkPayload.payloadType, now.Sub(lifetimeStart).Milliseconds(),
		)

		return false, true
	}

	return true, false
}

// getDataGroupsToRetransmit packs outstanding chunks marked for retransmission.
// The caller should hold the lock.
func (a *Association) getDataGroupsToRetransmit(allowance *dataBurstAllowance, now time.Time) ([][]chunk, bool) {
	awnd := int64(min32(a.CWND(), a.RWND()))
	packer := dataPacketPacker{mtu: a.MTU(), allowance: allowance}
	var bytesToSend int64
	abandonedAny := false

	probeTSN := a.outboundTSNLedger.cumulativeTSN() + 1
	for chunkPayload := range a.outboundTSNLedger.outstanding() {
		if !chunkPayload.retransmit {
			continue
		}

		eligible, abandoned := a.retransmissionCandidateEligible(chunkPayload, now)
		if abandoned {
			abandonedAny = true
		}
		if !eligible {
			continue
		}

		dataLen := int64(len(chunkPayload.userData))
		if chunkPayload.tsn == probeTSN && int64(a.RWND()) < dataLen {
			// allow as zero window probe
		} else if bytesToSend+dataLen > awnd {
			break
		}

		if !packer.place(chunkPayload) {
			break
		}

		chunkPayload.retransmit = false
		bytesToSend += dataLen

		a.commitRetransmission(chunkPayload, now)

		a.log.Tracef(
			"[%s] retransmitting tsn=%d ssn=%d sent=%d",
			a.name, chunkPayload.tsn, chunkPayload.streamSequenceNumber, chunkPayload.nSent,
		)
	}

	return packer.groups, abandonedAny
}

func (a *Association) createSelectiveAckChunk() *chunkSelectiveAck {
	cum, gaps, duplicates := a.inboundTSNLedger.sack()

	return &chunkSelectiveAck{
		cumulativeTSNAck:               cum,
		advertisedReceiverWindowCredit: a.getMyReceiverWindowCredit(),
		gapAckBlocks:                   gaps,
		duplicateTSN:                   duplicates,
	}
}

func pack(p *packet) []*packet {
	return []*packet{p}
}

func (a *Association) handleChunksStart() {
	a.beginInboundPacket(nil)
}

func (a *Association) beginInboundPacket(pkt *packet) {
	a.lock.Lock()
	defer a.lock.Unlock()

	state := a.getState()
	a.receivingPacket = pkt != nil
	if pkt != nil && ((len(pkt.chunks) > 1 && state == established) || isClosingState(state)) {
		a.queueDueSACKBeforeShutdown()
		a.inboundReplies = newInboundReplies(pkt, state, a.mtu)
		a.inboundReplies.previousTSN = a.peerLastTSN()
	}
	a.stats.incPacketsReceived()

	a.delayedAckTriggered = false
	a.immediateAckTriggered = false
	a.shutdownResponseTriggered = false
}

func (a *Association) handleChunksEnd() {
	var detached []*Stream
	defer func() { notifyInboundResets(detached) }()
	a.lock.Lock()
	defer a.lock.Unlock()

	defer a.finishLocalShutdownAfterInput()
	if a.ackState == ackStateImmediate {
		a.awakeWriteLoop()
	}
	if r := a.inboundReplies; r != nil {
		a.inboundReplies = nil
		if a.shutdownCompletePending {
			a.closingReplies = nil
			a.willSendShutdownComplete = true
			a.awakeWriteLoop()
			return
		}
		if a.willSendAbort || a.getState() == closed {
			return
		}
		a.queueDueSACKBeforeShutdown()
		if a.shutdownResponseTriggered && a.getState() == shutdownSent {
			r.shutdown = &chunkShutdown{}
		}
		if a.publishClosingReply(r) {
			detached = r.detached
			return
		}
		if len(r.heartbeats) > 0 {
			a.controlQueue.pushAll(r.heartbeats)
			a.awakeWriteLoop()
		}
		if chunks := r.finish(); len(chunks) > 0 {
			a.controlQueue.push(a.createPacket(chunks))
			a.awakeWriteLoop()
		}
	}
	if a.immediateAckTriggered {
		a.ackState = ackStateImmediate
		if a.shutdownResponseTriggered && a.getState() == shutdownSent && !a.shutdownCompletePending {
			// An earlier SHUTDOWN may have rearmed T2 during packet processing.
			a.t2Shutdown.stop()
			a.willSendShutdown = true
		}
		a.ackTimer.stop()
		a.awakeWriteLoop()
	} else if a.delayedAckTriggered && a.ackState != ackStateImmediate {
		// Will send delayed ack in the next ack timeout
		a.ackState = ackStateDelay
		a.ackTimer.start()
	}
}

func (a *Association) handleChunk(receivedPacket *packet, receivedChunk chunk) error {
	a.lock.Lock()
	defer a.lock.Unlock()

	if _, abort := receivedChunk.(*chunkAbort); a.shutdownCompletePending && !abort {
		return nil
	}
	if r := a.inboundReplies; r != nil && r.cookieReply != nil {
		return nil
	}
	if a.restartGeneration != 0 && !a.validPacketForAssociation(receivedPacket, receivedChunk) {
		return nil
	}

	var packets []*packet
	var err error

	var abort bool
	if abort, err = receivedChunk.check(); err != nil {
		a.log.Errorf("[%s] failed validating chunk: %s ", a.name, err)
		if abort && shouldAbortOnChunkValidationError(receivedChunk) {
			a.abortProtocolViolation(err.Error())
		}

		return nil
	}

	isAbort := false

	switch receivedChunk := receivedChunk.(type) {
	// Note: We do not do the following for chunkInit, chunkInitAck, and chunkCookieEcho:
	// If an endpoint receives an INIT, INIT ACK, or COOKIE ECHO chunk but decides not to establish the
	// new association due to missing mandatory parameters in the received INIT or INIT ACK chunk, invalid
	// parameter values, or lack of local resources, it SHOULD respond with an ABORT chunk.

	case *chunkInit:
		packets, err = a.handleInit(receivedPacket, receivedChunk)

	case *chunkInitAck:
		err = a.handleInitAck(receivedPacket, receivedChunk)

	case *chunkAbort:
		isAbort = true
		err = a.handleAbort(receivedChunk)

	case *chunkError:
		var errStr strings.Builder
		for _, e := range receivedChunk.errorCauses {
			fmt.Fprintf(&errStr, "(%s)", e)
		}
		a.log.Debugf("[%s] Error chunk, with following errors: %s", a.name, errStr.String())

	case *chunkHeartbeat:
		packets = a.handleHeartbeat(receivedChunk)
		if r := a.inboundReplies; r != nil && (r.closing || r.holdHeartbeat) {
			r.heartbeats = append(r.heartbeats, packets...)
			packets = nil
		}

	case *chunkHeartbeatAck:
		if len(receivedPacket.chunks) == 1 && !isClosingState(a.getState()) {
			a.handleHeartbeatAck(receivedChunk)
		}

	case *chunkCookieEcho:
		packets = a.handleCookieEcho(receivedPacket, receivedChunk)

	case *chunkCookieAck:
		a.handleCookieAck()

	case *chunkPayloadData:
		if len(receivedChunk.userData) == 0 {
			a.handleEmptyData(receivedPacket, receivedChunk)
		} else {
			packets = a.handleData(receivedChunk)
		}

	case *chunkSelectiveAck:
		err = a.handleSack(receivedChunk)

	case *chunkReconfig:
		packets, err = a.handleReconfig(receivedChunk)

	case *chunkForwardTSN:
		packets = a.handleForwardTSN(receivedChunk)
	case *chunkIForwardTSN:
		packets = a.handleIForwardTSN(receivedChunk)

	case *chunkShutdown:
		err = a.handleShutdown(receivedChunk)
	case *chunkShutdownAck:
		a.handleShutdownAck(receivedChunk)
	case *chunkShutdownComplete:
		err = a.handleShutdownComplete(receivedChunk)

	default:
		err = ErrChunkTypeUnhandled
	}

	// Log and return, the only condition that is fatal is a ABORT chunk
	if err != nil {
		if isAbort {
			return err
		}

		a.log.Errorf("Failed to handle chunk: %v", err)

		return nil
	}

	if r := a.inboundReplies; r != nil && len(packets) == 1 && len(packets[0].chunks) == 1 && packets[0].verificationTag == a.peerVerificationTag {
		if diagnostic, ok := packets[0].chunks[0].(*chunkError); ok {
			r.diagnostics = append(r.diagnostics, diagnostic)
			return nil
		}
	}
	if len(packets) > 0 {
		a.controlQueue.pushAll(packets)
		a.awakeWriteLoop()
	}

	return nil
}

func shouldAbortOnChunkValidationError(receivedChunk chunk) bool {
	switch receivedChunk.(type) {
	case *chunkInit, *chunkInitAck, *chunkCookieEcho:
		return false
	default:
		return true
	}
}

// The caller should hold the lock.
func (a *Association) onShutdownTimeout(nRtos uint) {
	a.log.Debugf("[%s] retransmission of shutdown timeout (nRtos=%d): %v", a.name, nRtos)
	if a.shutdownCompletePending {
		return
	}

	switch a.getState() {
	case shutdownSent:
		a.willSendShutdown = true
		a.awakeWriteLoop()
	case shutdownAckSent:
		a.willSendShutdownAck = true
		a.awakeWriteLoop()
	}
}

// The caller must hold a.lock (with the timer mutex released).
func (a *Association) onRetransmissionTimeout(id int, nRtos uint) {
	if id == timerT1Init {
		err := a.sendInit()
		if err != nil {
			a.log.Debugf("[%s] failed to retransmit init (nRtos=%d): %v", a.name, nRtos, err)
		}

		return
	}

	if id == timerT1Cookie {
		err := a.sendCookieEcho()
		if err != nil {
			a.log.Debugf("[%s] failed to retransmit cookie-echo (nRtos=%d): %v", a.name, nRtos, err)
		}

		return
	}

	if id == timerT2Shutdown {
		a.onShutdownTimeout(nRtos)

		return
	}

	if id == timerT3RTX {
		a.stats.incT3Timeouts()

		// RFC 4960 sec 6.3.3
		//  E1)  For the destination address for which the timer expires, adjust
		//       its ssthresh with rules defined in Section 7.2.3 and set the
		//       cwnd <- MTU.
		// RFC 9260 sec 7.2.3
		//   When the T3-rtx timer expires on an address, SCTP should perform slow
		//   start by:
		//      ssthresh = max(cwnd/2, 4*MTU)
		//      cwnd = 1*MTU
		//      partial_bytes_acked = 0

		endedFastRecovery := a.congestionWindow.onRTO(a.MTU())
		a.log.Tracef("[%s] updated cwnd=%d ssthresh=%d inflight=%d (RTO)",
			a.name, a.CWND(), a.congestionWindow.slowStartThreshold(), a.outboundTSNLedger.outstandingBytes())
		if endedFastRecovery {
			a.willRetransmitFast = false
			a.rackDetector.recordCompletedRecovery()
			a.log.Debugf("[%s] exit fast-recovery (RTO)", a.name)
		}

		// RFC 3758 sec 3.5
		//  A5) Any time the T3-rtx timer expires, on any destination, the sender
		//  SHOULD try to advance the "Advanced.Peer.Ack.Point" by following
		//  the procedures outlined in C2 - C5.
		a.advanceAbandonedPeerAckPoint()

		a.log.Debugf("[%s] T3-rtx timed out: nRtos=%d cwnd=%d ssthresh=%d",
			a.name, nRtos, a.CWND(), a.congestionWindow.slowStartThreshold())

		for chunk := range a.outboundTSNLedger.outstanding() {
			if chunk.abandoned() {
				continue
			}
			chunk.retransmit = true
		}
		a.awakeWriteLoop()

		return
	}

	if id == timerReconfig {
		a.outgoingResets.onExpiry()
		if a.outgoingResets.outstanding() {
			a.awakeWriteLoop()
		}
	}
}

// The caller must hold a.lock (with the timer mutex released).
func (a *Association) onRetransmissionFailure(id int) {
	if id == timerT1Init {
		a.log.Errorf("[%s] retransmission failure: T1-init", a.name)
		a.completeHandshake(ErrHandshakeInitAck)

		return
	}

	if id == timerT1Cookie {
		a.log.Errorf("[%s] retransmission failure: T1-cookie", a.name)
		a.completeHandshake(ErrHandshakeCookieEcho)

		return
	}

	if id == timerT2Shutdown {
		a.log.Errorf("[%s] retransmission failure: T2-shutdown", a.name)

		return
	}

	if id == timerT3RTX {
		// T3-rtx timer will not fail by design
		// Justifications:
		//  * ICE would fail if the connectivity is lost
		//  * WebRTC spec is not clear how this incident should be reported to ULP
		a.log.Errorf("[%s] retransmission failure: T3-rtx (DATA)", a.name)

		return
	}
}

// The caller must hold a.lock (with the timer mutex released).
func (a *Association) onAckTimeout() {
	if a.ackState != ackStateDelay {
		return
	}

	a.log.Tracef("[%s] ack timed out (ackState: %d)", a.name, a.ackState)
	a.stats.incAckTimeouts()

	a.ackState = ackStateImmediate
	a.awakeWriteLoop()
}

// BufferedAmount returns total amount (in bytes) of currently buffered user data.
func (a *Association) BufferedAmount() int {
	a.lock.RLock()
	defer a.lock.RUnlock()

	return a.pendingQueue.getNumBytes() + a.outboundTSNLedger.outstandingBytes() + a.outgoingResets.parkedBytes()
}

// MaxMessageSize returns the maximum message size you can send.
func (a *Association) MaxMessageSize() uint32 {
	return atomic.LoadUint32(&a.maxMessageSize)
}

// SetMaxMessageSize sets the maximum message size you can send.
func (a *Association) SetMaxMessageSize(maxMsgSize uint32) {
	atomic.StoreUint32(&a.maxMessageSize, maxMsgSize)
}

// finishHandshake transfers the association to the caller on success and
// releases the constructor's resources before returning a handshake error.
func (a *Association) finishHandshake(err error) (*Association, error) {
	if err != nil {
		a.closeWithDeadlines()

		return nil, err
	}

	return a, nil
}

// handshakeResultOrClosed returns the first published handshake result when one
// is already buffered on handshakeCompletedCh, or ErrAssociationClosedBeforeConn
// if readLoop exited before any result was published.
func (a *Association) handshakeResultOrClosed() (*Association, error) {
	select {
	case err := <-a.handshakeCompletedCh:
		return a.finishHandshake(err)
	default:
		return a.finishHandshake(ErrAssociationClosedBeforeConn)
	}
}

// completeHandshake publishes the first handshake result to handshakeCompletedCh
// without blocking, unless the association has started closing or a result has
// already been published. The caller must hold a.lock.
func (a *Association) completeHandshake(handshakeErr error) bool {
	if a.handshakeCompleted {
		return false
	}
	select {
	case <-a.closeWriteLoopCh: // check the read/write sides for closure
		return false
	case <-a.readLoopCloseCh:
		return false
	default:
	}

	// Note: This is a future place where the user could be notified (COMMUNICATION UP)
	select {
	case a.handshakeCompletedCh <- handshakeErr:
		a.handshakeCompleted = true

		return true
	default:
		return false
	}
}

func (a *Association) pokeTimerLoop() {
	// enqueue a single wake-up without blocking.
	select {
	case a.timerUpdateCh <- struct{}{}:
	default:
	}
}

func (a *Association) startRackTimerAt(deadline time.Time) {
	a.timerMu.Lock()
	if a.timersClosed {
		a.timerMu.Unlock()

		return
	}

	a.rackDeadline = deadline
	a.timerMu.Unlock()

	a.pokeTimerLoop()
}

func (a *Association) startRackTimer(dur time.Duration) {
	if dur <= 0 {
		a.startRackTimerAt(time.Time{})

		return
	}

	a.startRackTimerAt(time.Now().Add(dur))
}

func (a *Association) stopRackTimer() {
	a.timerMu.Lock()
	a.rackDeadline = time.Time{}
	a.timerMu.Unlock()

	a.pokeTimerLoop()
}

func (a *Association) startPTOTimer(dur time.Duration) {
	a.timerMu.Lock()
	if a.timersClosed {
		a.timerMu.Unlock()

		return
	}

	if dur <= 0 {
		a.ptoDeadline = time.Time{}
	} else {
		a.ptoDeadline = time.Now().Add(dur)
	}

	a.timerMu.Unlock()

	a.pokeTimerLoop()
}

func (a *Association) stopPTOTimer() {
	a.timerMu.Lock()
	a.ptoDeadline = time.Time{}
	a.timerMu.Unlock()

	a.pokeTimerLoop()
}

func (a *Association) closeDeadlineTimers() {
	a.timerMu.Lock()
	a.timersClosed = true
	a.rackDeadline = time.Time{}
	a.ptoDeadline = time.Time{}
	a.timerMu.Unlock()

	a.pokeTimerLoop()
}

// drainTimer safely stops a timer and drains its channel if needed.
func drainTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

// timerLoop runs one goroutine per association for RACK and PTO deadlines.
// this only runs if RACK is enabled.
func (a *Association) timerLoop() {
	// begin with a disarmed timer.
	timer := time.NewTimer(time.Hour)
	drainTimer(timer)
	armed := false

	for {
		// compute the earliest non-zero deadline.
		a.timerMu.Lock()
		rackDeadline := a.rackDeadline
		ptoDeadline := a.ptoDeadline
		a.timerMu.Unlock()

		var next time.Time
		switch {
		case rackDeadline.IsZero():
			next = ptoDeadline
		case ptoDeadline.IsZero():
			next = rackDeadline
		default:
			if rackDeadline.Before(ptoDeadline) {
				next = rackDeadline
			} else {
				next = ptoDeadline
			}
		}

		if next.IsZero() {
			if armed {
				drainTimer(timer)
				armed = false
			}
		} else {
			d := time.Until(next)

			if d <= 0 {
				d = time.Nanosecond
			}

			if armed {
				drainTimer(timer)
			}

			timer.Reset(d)
			armed = true
		}

		select {
		case <-a.closeWriteLoopCh:
			if armed {
				drainTimer(timer)
			}

			return

		case <-a.timerUpdateCh:
			// re-compute deadlines and (re)arm in next loop iteration.

		case <-timer.C:
			armed = false

			// Decide and dispatch under a.lock so any stop, re-arm, or teardown
			// cancels a stale expiry.
			a.lock.Lock()

			select {
			case <-a.closeWriteLoopCh:
				a.lock.Unlock()

				return
			default:
			}

			currTime := time.Now()
			var fireRack, firePTO bool

			a.timerMu.Lock()

			if !a.timersClosed {
				if !a.rackDeadline.IsZero() && !currTime.Before(a.rackDeadline) {
					fireRack = true
					a.rackDeadline = time.Time{}
				}

				if !a.ptoDeadline.IsZero() && !currTime.Before(a.ptoDeadline) {
					firePTO = true
					a.ptoDeadline = time.Time{}
				}
			}

			a.timerMu.Unlock()

			// fire callbacks without holding timerMu, keeping a.lock held.
			if fireRack {
				a.onRackTimeoutLocked()
			}

			if firePTO {
				a.onPTOTimerLocked()
			}

			a.lock.Unlock()
		}
	}
}

// onRackAfterSACK delegates RACK state updates and loss detection to
// rackDetector and applies the resulting retransmission marks, TLR loss
// reaction, and RACK/PTO timer updates.
func (a *Association) onRackAfterSACK(
	deliveredFound bool,
	newestDeliveredSendTime time.Time,
	newestDeliveredOrigTSN uint32,
	ackTime time.Time,
	sack *chunkSelectiveAck,
) {
	// Capture the current pass time for window maintenance and elapsed loss
	// detection; measure newest delivered RTT against ackTime so synchronous
	// buffer-release callbacks do not inflate the RTT sample.
	currTime := time.Now()
	srttMs := a.SRTT()
	duplicates := len(sack.duplicateTSN) > 0

	lost, deadline := a.rackDetector.onAck(
		currTime,
		rackDeliveredNewest{
			found:          deliveredFound,
			sendTime:       newestDeliveredSendTime,
			origTSN:        newestDeliveredOrigTSN,
			ackReceiptTime: ackTime,
		},
		duplicates,
		rackRecoveryInput{
			inFastRecovery: a.congestionWindow.inFastRecovery(),
			t3Running:      a.t3RTX.isRunning(),
		},
		srttMs,
	)
	if duplicates && a.rackDetector.minObservedRTT() > 0 {
		a.log.Tracef("[%s] RACK: DSACK/dupTSN seen, inflate reoWnd to %v", a.name, a.rackDetector.reorderingWindow())
	}

	a.applyRACKLossResultLocked(currTime, a.srttDuration(), lost, deadline)
	a.schedulePTOAfterSendLocked()
}

// schedulePTOAfterSendLocked starts/restarts the PTO timer when new data is
// transmitted or acknowledged. Caller must hold a.lock.
func (a *Association) schedulePTOAfterSendLocked() {
	pto := a.rackDetector.ptoDuration(a.SRTT(), a.outboundTSNLedger.retainedCount())
	if pto <= 0 {
		a.stopPTOTimer()

		return
	}

	a.startPTOTimer(pto)
}

// applyRACKLossResultLocked marks chunks judged lost by rackDetector for
// retransmission, notifies burst mitigation, wakes the write loop, and arms
// or stops the RACK timer at the returned deadline. Caller must hold a.lock.
func (a *Association) applyRACKLossResultLocked(
	currTime time.Time,
	srtt time.Duration,
	lost []*chunkPayloadData,
	deadline time.Time,
) {
	if len(lost) > 0 {
		newestSendTime := a.rackDetector.newestDeliveredSendTime()
		newestRTT := a.rackDetector.newestRTT()
		reorderingWindow := a.rackDetector.reorderingWindow()
		for _, chunk := range lost {
			chunk.retransmit = true
			a.log.Tracef("[%s] RACK: mark lost tsn=%d (sent=%v, delivered=%v, rackRTT=%v, reoWnd=%v)",
				a.name, chunk.tsn, chunk.since, newestSendTime, newestRTT, reorderingWindow)
		}

		a.burstMitigation.onLoss(currTime, srtt)
		a.awakeWriteLoop()
	}

	if !deadline.IsZero() {
		a.startRackTimerAt(deadline)
	} else {
		a.stopRackTimer()
	}
}

// onRackTimeoutLocked is fired to avoid waiting for the next ACK.
// Caller must hold a.lock.
func (a *Association) onRackTimeoutLocked() {
	now := time.Now()
	lost, deadline := a.rackDetector.onTimer(now)
	a.applyRACKLossResultLocked(now, a.srttDuration(), lost, deadline)
}

// onPTOTimerLocked handles a due probe timeout.
// Caller must hold a.lock.
func (a *Association) onPTOTimerLocked() {
	// if nothing is inflight, PTO should not drive TLR.
	// use PTO as a chance to probe RTT via HEARTBEAT instead of retransmitting DATA.
	if a.outboundTSNLedger.retainedCount() == 0 {
		a.stopPTOTimer()
		a.log.Tracef("[%s] PTO idle: sending active HEARTBEAT for RTT probe", a.name)
		a.sendActiveHeartbeatLocked()

		return
	}

	a.burstMitigation.onProbeTimeout(time.Now(), a.srttDuration(), a.outboundTSNLedger.nextTSN()-1)

	// If we have unsent data, PTO should just wake the writer.
	if a.pendingQueue.size() > 0 {
		a.awakeWriteLoop()

		return
	}

	// otherwise retransmit most recently sent in-flight DATA.
	var latest *chunkPayloadData
	for chunk := range a.outboundTSNLedger.outstanding() {
		if chunk.abandoned() {
			continue
		}

		latest = chunk
	}

	if latest != nil && !latest.retransmit {
		latest.retransmit = true
		a.log.Tracef("[%s] PTO fired: probe tsn=%d", a.name, latest.tsn)
		a.awakeWriteLoop()
	}
}

func (a *Association) srttDuration() time.Duration {
	if srttMs := a.SRTT(); srttMs > 0 {
		return time.Duration(srttMs * 1e6)
	}

	return 0
}

// ActiveHeartbeat sends a HEARTBEAT chunk on the association to perform an
// on-demand RTT measurement without application payload.
//
// It is safe to call from outside; it will take the association lock and
// be a no-op if the association is not established.
func (a *Association) ActiveHeartbeat() {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.getState() != established {
		return
	}

	a.sendActiveHeartbeatLocked()
}

// caller must hold a.lock.
func (a *Association) sendActiveHeartbeatLocked() {
	now := time.Now().UnixNano()
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(now))

	info := &paramHeartbeatInfo{heartbeatInformation: buf}

	hb := &chunkHeartbeat{
		typ:    ctHeartbeat,
		flags:  0,
		params: []param{info},
	}

	a.controlQueue.push(&packet{
		verificationTag: a.peerVerificationTag,
		sourcePort:      a.sourcePort,
		destinationPort: a.destinationPort,
		chunks:          []chunk{hb},
	})
	a.awakeWriteLoop()
}

// GenerateOutOfBandToken generates an out-of-band connection token (i.e. a
// serialized SCTP INIT chunk) for use with SNAP.
func GenerateOutOfBandToken(opts ...ClientOption) ([]byte, error) {
	config, err := resolveSettings(tokenSettingsRole, opts, ClientOption.applyClient)
	if err != nil {
		return nil, err
	}

	init := &chunkInit{}
	init.initialTSN = globalMathRandomGenerator.Uint32()
	init.numOutboundStreams = math.MaxUint16
	init.numInboundStreams = math.MaxUint16
	init.initiateTag = generateInitiateTag()
	init.advertisedReceiverWindowCredit = config.MaxReceiveBufferSize
	setSupportedExtensions(&init.chunkInitCommon, config.enableInterleaving)

	if config.EnableZeroChecksum {
		init.params = append(init.params, &paramZeroChecksumAcceptable{edmid: dtlsErrorDetectionMethod})
	}
	_, err = init.check()
	if err != nil {
		return nil, err
	}

	return init.marshal()
}
