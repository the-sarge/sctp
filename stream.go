// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/deadline"
)

const (
	// ReliabilityTypeReliable is used for reliable transmission.
	ReliabilityTypeReliable byte = 0
	// ReliabilityTypeRexmit is used for partial reliability by retransmission count.
	ReliabilityTypeRexmit byte = 1
	// ReliabilityTypeTimed is used for partial reliability by retransmission duration.
	ReliabilityTypeTimed byte = 2
)

// StreamState is an enum for SCTP Stream state field
// This field identifies the state of stream.
type StreamState int

// StreamState enums.
const (
	StreamStateOpen    StreamState = iota // Stream object starts with StreamStateOpen
	StreamStateClosing                    // Outgoing stream is being reset
	StreamStateClosed                     // Stream has been closed
)

type streamRestartDisposition uint8

const (
	streamRestartRetain streamRestartDisposition = iota
	streamRestartRetire
)

func (ss StreamState) String() string {
	switch ss {
	case StreamStateOpen:
		return "open"
	case StreamStateClosing:
		return "closing"
	case StreamStateClosed:
		return "closed"
	}

	return "unknown"
}

// SCTP stream errors.
var (
	ErrOutboundPacketTooLarge = errors.New("outbound packet larger than maximum message size")
	ErrStreamClosed           = errors.New("stream closed")
	ErrReadDeadlineExceeded   = fmt.Errorf("read deadline exceeded: %w", os.ErrDeadlineExceeded)
)

// Stream represents an SCTP stream.
//
// A Stream must not be copied. Keep the *Stream returned by
// [Association.OpenStream] or [Association.AcceptStream].
type Stream struct {
	associationGeneration uint64

	association         *Association
	lock                sync.RWMutex
	streamIdentifier    uint16
	defaultPayloadType  PayloadProtocolIdentifier
	reassemblyQueue     *reassemblyQueue
	sequenceNumber      uint16
	nextOrderedMID      uint32
	nextUnorderedMID    uint32
	readNotifier        *sync.Cond
	readErr             error
	readTimeoutCancel   chan struct{}
	writeDeadline       *deadline.Deadline
	writeLock           sync.Mutex
	unordered           bool
	reliabilityType     byte
	reliabilityValue    uint32
	bufferedAmount      uint64
	bufferedAmountLow   uint64
	onBufferedAmountLow func()
	state               StreamState
	log                 logging.LeveledLogger
	name                string
}

// newStream constructs a stream instance with its initial inbound sequence
// cursors from the association's dormant inbound state.
func newStream(
	association *Association,
	streamIdentifier uint16,
	associationGeneration uint64,
	maxReassemblyQueueEntries uint32,
	initialNextSSN uint16,
	initialNextMID uint32,
	log logging.LeveledLogger,
	name string,
) *Stream {
	rq := newReassemblyQueue(streamIdentifier, maxReassemblyQueueEntries)
	rq.nextSSN = initialNextSSN
	rq.nextMID = initialNextMID

	stream := &Stream{
		association:           association,
		associationGeneration: associationGeneration,
		streamIdentifier:      streamIdentifier,
		reassemblyQueue:       rq,
		log:                   log,
		name:                  name,
		writeDeadline:         deadline.New(),
	}
	stream.readNotifier = sync.NewCond(&stream.lock)

	return stream
}

// StreamIdentifier returns the Stream identifier associated to the stream.
func (s *Stream) StreamIdentifier() uint16 {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.streamIdentifier
}

// SetDefaultPayloadType sets the default payload type used by Write.
func (s *Stream) SetDefaultPayloadType(defaultPayloadType PayloadProtocolIdentifier) {
	atomic.StoreUint32((*uint32)(&s.defaultPayloadType), uint32(defaultPayloadType))
}

// SetReliabilityParams sets ordering and reliability for outgoing messages on this stream.
func (s *Stream) SetReliabilityParams(unordered bool, relType byte, relVal uint32) {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.setReliabilityParams(unordered, relType, relVal)
}

// setReliabilityParams sets reliability parameters for this stream.
// The caller should hold the lock.
func (s *Stream) setReliabilityParams(unordered bool, relType byte, relVal uint32) {
	s.log.Debugf("[%s] reliability params: ordered=%v type=%d value=%d",
		s.name, !unordered, relType, relVal)
	s.unordered = unordered
	s.reliabilityType = relType
	s.reliabilityValue = relVal
}

// Read reads one message and discards its Payload Protocol Identifier.
// Check the error before slicing p. If the message is too large for p,
// Read returns its full length n and [io.ErrShortBuffer]. Because n exceeds
// len(p), this violates the [io.Reader] count contract and generic consumers
// such as [io.Copy] can panic.
//
// Resize and retry only for [io.ErrShortBuffer] with n > len(p). Check both
// results on every attempt. The short read leaves the message queued, but
// the next read may select a different message. An accepted peer restart
// can discard unread messages before the retry.
//
// Once readable messages drain, an inbound reset yields [io.EOF]. An
// association failure can return its error on subsequent reads, including
// [io.ErrShortBuffer] with n == 0. Resizing cannot recover from that error.
func (s *Stream) Read(p []byte) (int, error) {
	n, _, err := s.ReadSCTP(p)

	return n, err
}

// ReadSCTP reads one message and returns its length and Payload Protocol Identifier.
// If payload is too small, ReadSCTP returns the required length, a zero
// identifier and [io.ErrShortBuffer]. Check the error before slicing payload.
// On each attempt, grow the buffer and retry only for [io.ErrShortBuffer]
// with a length greater than len(payload).
//
// The short read leaves the message queued. A newly available unordered
// message can take priority over an ordered one, and an accepted peer
// restart can discard unread messages before the retry.
//
// Once readable messages drain, an inbound reset yields [io.EOF]. An
// association failure can return its error on subsequent reads, including
// [io.ErrShortBuffer] with a zero length. Resizing cannot recover from that error.
func (s *Stream) ReadSCTP(payload []byte) (int, PayloadProtocolIdentifier, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	defer func() {
		// close readTimeoutCancel if the current read timeout routine is no longer effective
		if s.readTimeoutCancel != nil && s.readErr != nil {
			close(s.readTimeoutCancel)
			s.readTimeoutCancel = nil
		}
	}()

	for {
		n, ppi, err := s.reassemblyQueue.read(payload)
		if err == nil || errors.Is(err, io.ErrShortBuffer) {
			return n, ppi, err
		}

		if s.readErr != nil {
			return 0, PayloadProtocolIdentifier(0), s.readErr
		}

		s.readNotifier.Wait()
	}
}

// SetReadDeadline sets the read deadline in an identical way to net.Conn.
func (s *Stream) SetReadDeadline(deadline time.Time) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.readTimeoutCancel != nil {
		close(s.readTimeoutCancel)
		s.readTimeoutCancel = nil
	}

	if s.readErr != nil {
		if !errors.Is(s.readErr, ErrReadDeadlineExceeded) {
			return nil
		}
		s.readErr = nil
	}

	if !deadline.IsZero() {
		s.readTimeoutCancel = make(chan struct{})

		go func(cancel <-chan struct{}) {
			t := time.NewTimer(time.Until(deadline))
			select {
			case <-cancel:
				t.Stop()
			case <-t.C:
				s.onReadDeadline(cancel)
			}
		}(s.readTimeoutCancel)
	}

	return nil
}

func (s *Stream) onReadDeadline(cancel <-chan struct{}) {
	s.lock.Lock()
	// SetReadDeadline may have replaced or cleared this deadline while
	// the timer was waiting for the stream lock.
	if s.readTimeoutCancel != cancel {
		s.lock.Unlock()

		return
	}
	if s.readErr == nil {
		s.readErr = ErrReadDeadlineExceeded
	}
	s.readTimeoutCancel = nil
	s.lock.Unlock()

	s.readNotifier.Signal()
}

func (s *Stream) handleData(pd *chunkPayloadData) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	var readable bool
	complete, err := s.reassemblyQueue.pushWithError(pd)
	if err != nil {
		return err
	}
	if complete {
		readable = s.reassemblyQueue.isReadable()
		s.log.Debugf("[%s] reassemblyQueue readable=%v", s.name, readable)
		if readable {
			s.log.Debugf("[%s] readNotifier.signal()", s.name)
			s.readNotifier.Signal()
			s.log.Debugf("[%s] readNotifier.signal() done", s.name)
		}
	}

	return nil
}

func (s *Stream) handleForwardTSNForOrdered(ssn uint16) {
	s.lock.Lock()
	s.reassemblyQueue.forwardTSNForOrdered(ssn)
	readable := s.reassemblyQueue.isReadable()
	s.lock.Unlock()

	if readable {
		s.readNotifier.Signal()
	}
}

func (s *Stream) handleForwardTSNForUnordered(newCumulativeTSN uint32) {
	s.lock.Lock()
	s.reassemblyQueue.forwardTSNForUnordered(newCumulativeTSN)
	readable := s.reassemblyQueue.isReadable()
	s.lock.Unlock()

	if readable {
		s.readNotifier.Signal()
	}
}

func (s *Stream) handleForwardTSNForOrderedMID(mid uint32) {
	var readable bool

	func() {
		s.lock.Lock()
		defer s.lock.Unlock()

		s.reassemblyQueue.forwardTSNForOrderedMID(mid)
		readable = s.reassemblyQueue.isReadable()
	}()

	if readable {
		s.readNotifier.Signal()
	}
}

func (s *Stream) handleForwardTSNForUnorderedMID(mid uint32) {
	var readable bool

	func() {
		s.lock.Lock()
		defer s.lock.Unlock()

		s.reassemblyQueue.forwardTSNForUnorderedMID(mid)
		readable = s.reassemblyQueue.isReadable()
	}()

	if readable {
		s.readNotifier.Signal()
	}
}

// Write queues one message with the stream's default Payload Protocol Identifier.
// As with [Stream.WriteSCTP], success means the association accepted the
// message. An eligible empty write returns (0, nil) without queuing data.
func (s *Stream) Write(payload []byte) (n int, err error) {
	ppi := PayloadProtocolIdentifier(atomic.LoadUint32((*uint32)(&s.defaultPayloadType)))

	return s.WriteSCTP(payload, ppi)
}

// WriteSCTP queues one message with the given Payload Protocol Identifier.
// When [WithBlockWrite] enables blocking, a nonempty write may wait for earlier
// queued data to drain before the association accepts the message.
// [Stream.SetWriteDeadline] limits the wait for the association's write
// reservation. On success, WriteSCTP returns len(payload) without waiting
// for transmission or peer acknowledgement of this message.
//
// Writes on a stream are serialized. When an empty write reaches its turn
// and passes eligibility checks, it returns (0, nil) without waiting for an
// association write reservation or consuming a sequence number or message ID.
func (s *Stream) WriteSCTP(payload []byte, ppi PayloadProtocolIdentifier) (int, error) {
	maxMessageSize := s.association.MaxMessageSize()
	if len(payload) > int(maxMessageSize) {
		return 0, fmt.Errorf("%w: %v", ErrOutboundPacketTooLarge, maxMessageSize)
	}

	if s.State() != StreamStateOpen {
		return 0, ErrStreamClosed
	}

	// Serialize writes on this stream instance so nonempty writes are numbered
	// and queued in call order, and empty writes follow the same serialization.
	s.writeLock.Lock()
	defer s.writeLock.Unlock()

	if len(payload) == 0 {
		a := s.association
		a.lock.RLock()
		defer a.lock.RUnlock()
		s.lock.RLock()
		defer s.lock.RUnlock()

		return 0, a.validateStreamWrite(s, s.associationGeneration)
	}

	chunks, generation, err := s.packetize(payload, ppi)
	if err != nil {
		return 0, err
	}
	if err = s.association.sendPayloadData(s.writeDeadline.Context(), s, generation, chunks); err != nil {
		s.rollbackWrite(generation, uint64(len(payload)))

		return 0, err
	}

	return len(payload), nil
}

// rollbackWrite only undoes buffered amount if the write still belongs to this association generation.
func (s *Stream) rollbackWrite(generation, size uint64) {
	s.lock.Lock()
	defer s.lock.Unlock()

	// The restart discarded this write and reset the buffered amount.
	if generation != s.associationGeneration {
		return
	}
	s.bufferedAmount -= size
}

// SetWriteDeadline sets the write deadline in an identical way to net.Conn,
// it will only work for blocking writes.
func (s *Stream) SetWriteDeadline(deadline time.Time) error {
	s.writeDeadline.Set(deadline)

	return nil
}

// SetDeadline sets the read and write deadlines in an identical way to net.Conn.
func (s *Stream) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}

	return s.SetWriteDeadline(t)
}

func (s *Stream) packetize(
	raw []byte, ppi PayloadProtocolIdentifier,
) ([]*chunkPayloadData, uint64, error) {
	s.association.lock.RLock()
	useInterleaving, maxPayloadSize := s.association.useInterleaving, s.association.maxPayloadSize
	s.lock.Lock()
	defer s.lock.Unlock()
	generation := s.associationGeneration
	err := s.association.validateStreamWrite(s, generation)
	s.association.lock.RUnlock()
	if err != nil {
		return nil, 0, err
	}

	offset := uint32(0)
	remaining := uint32(len(raw)) //nolint:gosec // len(raw) is bounded by association maxMessageSize (uint32)

	// From draft-ietf-rtcweb-data-protocol-09, section 6:
	//   All Data Channel Establishment Protocol messages MUST be sent using
	//   ordered delivery and reliable transmission.
	unordered := ppi != PayloadTypeWebRTCDCEP && s.unordered

	var chunks []*chunkPayloadData
	var head *chunkPayloadData
	fsn := uint32(0)
	for remaining != 0 {
		fragmentSize := min32(maxPayloadSize, remaining)

		// Copy the userdata since we'll have to store it until acked
		// and the caller may re-use the buffer in the mean time
		userData := make([]byte, fragmentSize)
		copy(userData, raw[offset:offset+fragmentSize])

		chunk := &chunkPayloadData{
			stream:                 s,
			streamIdentifier:       s.streamIdentifier,
			userData:               userData,
			unordered:              unordered,
			beginningFragment:      offset == 0,
			endingFragment:         remaining-fragmentSize == 0,
			immediateSack:          false,
			payloadType:            ppi,
			fragmentSequenceNumber: fsn,
			iData:                  useInterleaving,
			head:                   head,
		}

		if head == nil {
			head = chunk
		}

		chunks = append(chunks, chunk)

		fsn++
		remaining -= fragmentSize
		offset += fragmentSize
	}

	if head != nil {
		head._unsentFragments = len(chunks)
	}

	s.bufferedAmount += uint64(len(raw))
	s.log.Tracef("[%s] bufferedAmount = %d", s.name, s.bufferedAmount)

	return chunks, generation, nil
}

// numberWrite assigns the SSN or MID for a single packetized write from this
// stream instance's cursors, using the I-DATA and unordered flags recorded on
// the chunks.
func (s *Stream) numberWrite(chunks []*chunkPayloadData) {
	if len(chunks) == 0 {
		return
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	useInterleaving := chunks[0].iData
	unordered := chunks[0].unordered

	if useInterleaving {
		var mid uint32
		if unordered {
			mid = s.nextUnorderedMID
			s.nextUnorderedMID++
		} else {
			mid = s.nextOrderedMID
			s.nextOrderedMID++
		}
		for _, chunk := range chunks {
			chunk.messageIdentifier = mid
			chunk.streamSequenceNumber = uint16(mid) //nolint:gosec // internal low-16-bit mirror of 32-bit MID; I-DATA writes 0 in reserved field and full MID on wire
		}

		return
	}

	ssn := s.sequenceNumber
	for _, chunk := range chunks {
		chunk.streamSequenceNumber = ssn
	}

	// RFC 4960 Sec 6.6
	// Note: When transmitting ordered and unordered data, an endpoint does
	// not increment its Stream Sequence Number when transmitting a DATA
	// chunk with U flag set to 1.
	if !unordered {
		s.sequenceNumber++
	}
}

// Close closes the write-direction of the stream.
// Future calls to Write are not permitted after calling Close.
func (s *Stream) Close() error {
	if resetOutbound := func() bool {
		s.lock.Lock()
		defer s.lock.Unlock()

		s.log.Debugf("[%s] Close: state=%s", s.name, s.state.String())

		if s.state == StreamStateOpen {
			if s.readErr == nil {
				s.state = StreamStateClosing
			} else {
				s.state = StreamStateClosed
			}
			s.log.Debugf("[%s] state change: open => %s", s.name, s.state.String())

			return true
		}

		return false
	}(); resetOutbound {
		// Reset the outgoing stream
		// https://tools.ietf.org/html/rfc6525
		return s.association.sendResetRequest(s)
	}

	return nil
}

// BufferedAmount returns the number of bytes of data currently queued to be sent over this stream.
func (s *Stream) BufferedAmount() uint64 {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.bufferedAmount
}

// BufferedAmountLowThreshold returns the number of bytes of buffered outgoing data that is
// considered "low." Defaults to 0.
func (s *Stream) BufferedAmountLowThreshold() uint64 {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.bufferedAmountLow
}

// SetBufferedAmountLowThreshold is used to update the threshold.
// See BufferedAmountLowThreshold().
func (s *Stream) SetBufferedAmountLowThreshold(th uint64) {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.bufferedAmountLow = th
}

// OnBufferedAmountLow sets the callback invoked when an acknowledgement or
// peer restart reduces the buffered amount from above the threshold to at
// or below it. The default threshold is zero. Rolling back a failed write
// does not trigger the callback, even if the amount falls to zero.
//
// The callback runs synchronously on the association's read loop and must
// return promptly. Calling [Association.Close] or [Association.Abort] here
// deadlocks because both wait for that loop to exit. Hand off these calls
// and any potentially blocking work, including writes, to another goroutine
// without waiting for it to finish.
func (s *Stream) OnBufferedAmountLow(f func()) {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.onBufferedAmountLow = f
}

// This method is called by association's readLoop (go-)routine to notify this stream
// of the specified amount of outgoing data has been delivered to the peer.
func (s *Stream) onBufferReleased(nBytesReleased int) {
	if nBytesReleased <= 0 {
		return
	}

	s.lock.Lock()

	fromAmount := s.bufferedAmount

	if s.bufferedAmount < uint64(nBytesReleased) {
		s.bufferedAmount = 0
		s.log.Errorf("[%s] released buffer size %d should be <= %d",
			s.name, nBytesReleased, s.bufferedAmount)
	} else {
		s.bufferedAmount -= uint64(nBytesReleased)
	}

	s.log.Tracef("[%s] bufferedAmount = %d", s.name, s.bufferedAmount)

	if s.onBufferedAmountLow != nil && fromAmount > s.bufferedAmountLow && s.bufferedAmount <= s.bufferedAmountLow {
		f := s.onBufferedAmountLow
		s.lock.Unlock()
		f()

		return
	}

	s.lock.Unlock()
}

func (s *Stream) getNumBytesInReassemblyQueue() int {
	// No lock is required as it reads the size with atomic load function.
	return s.reassemblyQueue.getNumBytes()
}

func (s *Stream) onInboundStreamReset() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.log.Debugf("[%s] onInboundStreamReset: state=%s", s.name, s.state.String())

	// No more inbound data to read. Unblock the read with io.EOF.
	// This should cause DCEP layer (datachannel package) to call Close() which
	// will reset outgoing stream also.

	// See RFC 8831 section 6.7:
	//	if one side decides to close the data channel, it resets the corresponding
	//	outgoing stream.  When the peer sees that an incoming stream was
	//	reset, it also resets its corresponding outgoing stream.  Once this
	//	is completed, the data channel is closed.

	s.readErr = io.EOF
	s.readNotifier.Broadcast()

	if s.state == StreamStateClosing {
		s.log.Debugf("[%s] state change: closing => closed", s.name)
		s.state = StreamStateClosed
	}
}

func (s *Stream) resetOutgoingStreamSequenceNumbers() {
	s.lock.Lock()
	defer s.lock.Unlock()

	// RFC 8260 extends RFC 6525 stream reset, so when an outgoing stream is
	// reset, the SSN and both ordered/unordered MID counters restart at zero.
	s.sequenceNumber = 0
	s.nextOrderedMID = 0
	s.nextUnorderedMID = 0
}

// restartTo resets protocol state for an accepted peer restart under one stream
// lock transition and reports whether the association should retain or retire
// the stream instance, together with any buffered-amount-low callback to invoke
// after releasing locks.
func (s *Stream) restartTo(generation uint64) (streamRestartDisposition, func()) {
	s.lock.Lock()
	defer s.lock.Unlock()

	var maxEntries uint32
	if s.reassemblyQueue != nil {
		maxEntries = s.reassemblyQueue.maxEntries
	}

	// Reset protocol state without closing the application's open stream.
	// https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.4
	// https://www.rfc-editor.org/rfc/rfc9260.html#section-6.5
	s.reassemblyQueue = newReassemblyQueue(s.streamIdentifier, maxEntries)
	s.sequenceNumber, s.nextOrderedMID, s.nextUnorderedMID = 0, 0, 0
	s.associationGeneration = generation

	var lowWaterCallback func()
	if s.bufferedAmount > s.bufferedAmountLow && s.onBufferedAmountLow != nil {
		lowWaterCallback = s.onBufferedAmountLow
	}
	s.bufferedAmount = 0

	if s.state != StreamStateOpen {
		// A pending stream reset belongs to the previous association.
		s.state = StreamStateClosed
		s.readErr = io.EOF
		s.readNotifier.Broadcast()

		return streamRestartRetire, lowWaterCallback
	}

	return streamRestartRetain, lowWaterCallback
}

// endReads terminates future reads on this stream instance with err once any
// already-reassembled messages have been drained, and wakes blocked readers.
func (s *Stream) endReads(err error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.readErr = err
	s.readNotifier.Broadcast()
}

// retransmissionLimitReached reports whether a chunk with ppi that has been
// transmitted nSent times has exhausted this stream instance's
// retransmission-count partial-reliability policy.
func (s *Stream) retransmissionLimitReached(ppi PayloadProtocolIdentifier, nSent uint32) bool {
	// From draft-ietf-rtcweb-data-protocol-09, section 6:
	//   All Data Channel Establishment Protocol messages MUST be sent using
	//   ordered delivery and reliable transmission.
	if ppi == PayloadTypeWebRTCDCEP {
		return false
	}

	s.lock.RLock()
	reliabilityType := s.reliabilityType
	reliabilityValue := s.reliabilityValue
	s.lock.RUnlock()

	if reliabilityType != ReliabilityTypeRexmit {
		return false
	}

	// nSent counts transmissions, the first one included. Once it exceeds
	// the limit, every allowed retransmission has been used, and the next
	// one "would exceed the provided limit" (RFC 7496 Sec 3.1).
	return nSent > reliabilityValue
}

// messageExpired reports whether a message with ppi whose message lifetime
// started at lifetimeReference has reached this stream instance's timed
// partial-reliability limit at now.
func (s *Stream) messageExpired(
	ppi PayloadProtocolIdentifier,
	lifetimeReference time.Time,
	now time.Time,
) bool {
	// From draft-ietf-rtcweb-data-protocol-09, section 6:
	//   All Data Channel Establishment Protocol messages MUST be sent using
	//   ordered delivery and reliable transmission.
	if ppi == PayloadTypeWebRTCDCEP || lifetimeReference.IsZero() {
		return false
	}

	s.lock.RLock()
	reliabilityType := s.reliabilityType
	reliabilityValue := s.reliabilityValue
	s.lock.RUnlock()

	if reliabilityType != ReliabilityTypeTimed {
		return false
	}

	return now.Sub(lifetimeReference).Milliseconds() >= int64(reliabilityValue)
}

// State return the stream state.
func (s *Stream) State() StreamState {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.state
}
