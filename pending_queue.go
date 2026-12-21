// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"errors"
	"math"
	"slices"
)

// pendingBaseQueue

type pendingBaseQueue struct {
	queue []*chunkPayloadData
}

func newPendingBaseQueue() *pendingBaseQueue {
	return &pendingBaseQueue{queue: []*chunkPayloadData{}}
}

func (q *pendingBaseQueue) push(c *chunkPayloadData) {
	q.queue = append(q.queue, c)
}

func (q *pendingBaseQueue) pop() *chunkPayloadData {
	if len(q.queue) == 0 {
		return nil
	}

	c := q.queue[0]
	q.queue[0] = nil

	if len(q.queue) == 0 {
		q.queue = nil
	} else {
		q.queue = q.queue[1:]
	}

	return c
}

func (q *pendingBaseQueue) get(i int) *chunkPayloadData {
	if len(q.queue) == 0 || i < 0 || i >= len(q.queue) {
		return nil
	}

	return q.queue[i]
}

func (q *pendingBaseQueue) size() int {
	return len(q.queue)
}

// pendingQueue

type pendingQueuePolicy interface {
	pushMessage([]*chunkPayloadData)
	pushResetMarker(*chunkPayloadData)
	peek() *chunkPayloadData
	pop(*chunkPayloadData) error
	onAssigned(*chunkPayloadData)
	setCapacity(uint64)
	reset()
}

type messagePendingQueuePolicy struct {
	unorderedQueue      *pendingBaseQueue
	orderedQueue        *pendingBaseQueue
	selected            bool
	unorderedIsSelected bool
}

func newMessagePendingQueuePolicy() *messagePendingQueuePolicy {
	return &messagePendingQueuePolicy{
		unorderedQueue: newPendingBaseQueue(),
		orderedQueue:   newPendingBaseQueue(),
	}
}

func (q *messagePendingQueuePolicy) pushMessage(chunks []*chunkPayloadData) {
	for _, chunk := range chunks {
		q.push(chunk)
	}
}

func (q *messagePendingQueuePolicy) pushResetMarker(marker *chunkPayloadData) {
	q.push(marker)
}

func (q *messagePendingQueuePolicy) onAssigned(*chunkPayloadData) {}

func (q *messagePendingQueuePolicy) setCapacity(uint64) {}

func (q *messagePendingQueuePolicy) reset() {}

func (q *messagePendingQueuePolicy) push(chunk *chunkPayloadData) {
	if chunk.unordered {
		q.unorderedQueue.push(chunk)

		return
	}

	q.orderedQueue.push(chunk)
}

func (q *messagePendingQueuePolicy) peek() *chunkPayloadData {
	if q.selected {
		if q.unorderedIsSelected {
			return q.unorderedQueue.get(0)
		}

		return q.orderedQueue.get(0)
	}

	if c := q.unorderedQueue.get(0); c != nil {
		return c
	}

	return q.orderedQueue.get(0)
}

func (q *messagePendingQueuePolicy) pop(chunkPayload *chunkPayloadData) error {
	if q.selected {
		return q.popSelected(chunkPayload)
	}
	if !chunkPayload.beginningFragment {
		return ErrUnexpectedQState
	}

	return q.popNewSelection(chunkPayload)
}

func (q *messagePendingQueuePolicy) popSelected(chunkPayload *chunkPayloadData) error {
	var (
		popped *chunkPayloadData
		err    error
	)

	if q.unorderedIsSelected {
		popped = q.unorderedQueue.pop()
		err = ErrUnexpectedChunkPoppedUnordered
	} else {
		popped = q.orderedQueue.pop()
		err = ErrUnexpectedChunkPoppedOrdered
	}
	if popped != chunkPayload {
		return err
	}
	if popped.endingFragment {
		q.selected = false
	}

	return nil
}

func (q *messagePendingQueuePolicy) popNewSelection(chunkPayload *chunkPayloadData) error {
	var (
		popped     *chunkPayloadData
		err        error
		isSelected bool
	)

	if chunkPayload.unordered {
		popped = q.unorderedQueue.pop()
		err = ErrUnexpectedChunkPoppedUnordered
		isSelected = true
	} else {
		popped = q.orderedQueue.pop()
		err = ErrUnexpectedChunkPoppedOrdered
	}
	if popped != chunkPayload {
		return err
	}
	if !popped.endingFragment {
		q.selected = true
		q.unorderedIsSelected = isSelected
	}

	return nil
}

// interleavingAdmission owns message-overlap accounting for one interleaving
// association generation. At most one message per stream identifier may be
// active at a time, charged by its immutable original payload length from first
// original assignment until chunk.allInflight() becomes true.
type interleavingAdmission struct {
	capacity        uint64
	activeOverlap   uint64
	activeByStream  map[uint16]uint64
	lastPoppedChunk *chunkPayloadData
	lastPoppedLen   uint64
}

func newInterleavingAdmission(capacity uint64) *interleavingAdmission {
	return &interleavingAdmission{
		capacity:       capacity,
		activeByStream: map[uint16]uint64{},
	}
}

func (a *interleavingAdmission) reset() {
	a.capacity = 0
	a.activeOverlap = 0
	a.activeByStream = map[uint16]uint64{}
	a.lastPoppedChunk = nil
	a.lastPoppedLen = 0
}

func (a *interleavingAdmission) setCapacity(capacity uint64) {
	a.capacity = capacity
}

func (a *interleavingAdmission) isStreamActive(streamID uint16) bool {
	_, ok := a.activeByStream[streamID]

	return ok
}

// canStart reports whether a waiting message of originalLen bytes on streamID
// may begin original assignment under the generation's bound capacity and
// current active overlap. A larger-than-capacity message (including any
// positive length at capacity zero) is eligible only when no other message is
// active.
func (a *interleavingAdmission) canStart(streamID uint16, originalLen uint64) bool {
	if a.isStreamActive(streamID) {
		return false
	}
	if originalLen > a.capacity {
		return a.activeOverlap == 0
	}

	return a.activeOverlap <= a.capacity-originalLen
}

func (a *interleavingAdmission) notePopped(chunk *chunkPayloadData, originalLen uint64) {
	a.lastPoppedChunk = chunk
	a.lastPoppedLen = originalLen
}

// onAssigned consumes chunk.allInflight() after outboundTSNLedger.assign. The
// first fragment of a message commits its original length charge; once
// chunk.allInflight() is true (including immediately for a single-fragment
// message), the charge is released.
func (a *interleavingAdmission) onAssigned(chunk *chunkPayloadData) {
	if chunk == nil || chunk.isResetMarker() {
		return
	}

	sid := chunk.streamIdentifier
	if _, active := a.activeByStream[sid]; !active && a.lastPoppedChunk == chunk {
		a.activeByStream[sid] = a.lastPoppedLen
		a.activeOverlap += a.lastPoppedLen
	}
	if a.lastPoppedChunk == chunk {
		a.lastPoppedChunk = nil
		a.lastPoppedLen = 0
	}

	if chunk.allInflight() {
		if activeLen, active := a.activeByStream[sid]; active {
			delete(a.activeByStream, sid)
			if a.activeOverlap >= activeLen {
				a.activeOverlap -= activeLen
			} else {
				a.activeOverlap = 0
			}
		}
	}
}

type interleavingStreamSchedulerPolicy struct {
	scheduler InterleavingStreamScheduler
	rr        *roundRobinPendingQueuePolicy
	admission *interleavingAdmission
}

func newInterleavingStreamSchedulerPolicy(
	scheduler InterleavingStreamScheduler,
	capacity uint64,
) *interleavingStreamSchedulerPolicy {
	policy := &interleavingStreamSchedulerPolicy{scheduler: scheduler}
	if rr, ok := scheduler.(*roundRobinPendingQueuePolicy); ok {
		policy.rr = rr
		policy.admission = newInterleavingAdmission(capacity)
	}

	return policy
}

func (q *interleavingStreamSchedulerPolicy) pushMessage(chunks []*chunkPayloadData) {
	if q.rr != nil {
		q.rr.pushMessage(chunks)

		return
	}
	for _, chunk := range chunks {
		q.scheduler.Push(chunk)
	}
}

func (q *interleavingStreamSchedulerPolicy) pushResetMarker(marker *chunkPayloadData) {
	if q.rr != nil {
		q.rr.pushResetMarker(marker)

		return
	}
	q.scheduler.Push(marker)
}

func (q *interleavingStreamSchedulerPolicy) peek() *chunkPayloadData {
	if q.rr != nil {
		return q.rr.peekWithAdmission(q.admission)
	}
	chunk := q.scheduler.Peek()
	if chunk == nil {
		return nil
	}

	return chunk.chunkPayloadData()
}

func (q *interleavingStreamSchedulerPolicy) pop(chunk *chunkPayloadData) error {
	if q.rr != nil {
		return q.rr.popWithAdmission(chunk, q.admission)
	}

	return q.scheduler.Pop(chunk)
}

func (q *interleavingStreamSchedulerPolicy) onAssigned(chunk *chunkPayloadData) {
	if q.admission != nil {
		q.admission.onAssigned(chunk)
	}
}

func (q *interleavingStreamSchedulerPolicy) setCapacity(capacity uint64) {
	if q.admission != nil {
		q.admission.setCapacity(capacity)
	}
}

func (q *interleavingStreamSchedulerPolicy) reset() {
	q.scheduler.Reset()
	if q.admission != nil {
		q.admission.reset()
	}
}

type pendingStreamItem struct {
	chunks      []*chunkPayloadData
	nextIndex   int
	originalLen uint64
	isMarker    bool
}

func (i *pendingStreamItem) head() *chunkPayloadData {
	if i == nil || i.nextIndex >= len(i.chunks) {
		return nil
	}

	return i.chunks[i.nextIndex]
}

type roundRobinPendingQueuePolicy struct {
	streamQueues   map[uint16][]*pendingStreamItem
	streamOrder    []uint16
	streamSelected bool
	selectedStream uint16
}

func (q *roundRobinPendingQueuePolicy) Reset() {
	q.streamQueues = map[uint16][]*pendingStreamItem{}
	q.streamOrder = nil
	q.streamSelected = false
	q.selectedStream = 0
}

func newRoundRobinPendingQueuePolicy() *roundRobinPendingQueuePolicy {
	q := &roundRobinPendingQueuePolicy{}
	q.Reset()

	return q
}

func (q *roundRobinPendingQueuePolicy) enqueueItem(streamID uint16, item *pendingStreamItem) {
	items := q.streamQueues[streamID]
	wasEmpty := len(items) == 0
	q.streamQueues[streamID] = append(items, item)
	if wasEmpty {
		q.streamOrder = append(q.streamOrder, streamID)
	}
}

func (q *roundRobinPendingQueuePolicy) headItem(streamID uint16) *pendingStreamItem {
	items := q.streamQueues[streamID]
	if len(items) == 0 {
		return nil
	}

	return items[0]
}

func (q *roundRobinPendingQueuePolicy) headChunk(streamID uint16) *chunkPayloadData {
	return q.headItem(streamID).head()
}

func (q *roundRobinPendingQueuePolicy) Push(chunk StreamSchedulerChunk) {
	c := chunk.chunkPayloadData()
	q.enqueueItem(chunk.StreamIdentifier(), &pendingStreamItem{
		chunks:      []*chunkPayloadData{c},
		originalLen: uint64(len(c.userData)),
		isMarker:    c.isResetMarker(),
	})
}

func (q *roundRobinPendingQueuePolicy) pushMessage(chunks []*chunkPayloadData) {
	var originalLen uint64
	for _, chunk := range chunks {
		originalLen += uint64(len(chunk.userData))
	}
	q.enqueueItem(chunks[0].streamIdentifier, &pendingStreamItem{
		chunks:      slices.Clone(chunks),
		originalLen: originalLen,
	})
}

func (q *roundRobinPendingQueuePolicy) pushResetMarker(marker *chunkPayloadData) {
	q.enqueueItem(marker.streamIdentifier, &pendingStreamItem{
		chunks:   []*chunkPayloadData{marker},
		isMarker: true,
	})
}

func (q *roundRobinPendingQueuePolicy) Peek() StreamSchedulerChunk {
	chunk := q.peekWithAdmission(nil)
	if chunk == nil {
		return nil
	}

	return chunk
}

func (q *roundRobinPendingQueuePolicy) peekWithAdmission(admission *interleavingAdmission) *chunkPayloadData {
	if q.streamSelected {
		return q.headChunk(q.selectedStream)
	}
	if len(q.streamOrder) == 0 {
		return nil
	}
	if admission == nil {
		q.streamSelected = true
		q.selectedStream = q.streamOrder[0]

		return q.headChunk(q.selectedStream)
	}

	preferredSID := q.streamOrder[0]
	preferredItem := q.headItem(preferredSID)
	if preferredItem != nil && (preferredItem.isMarker ||
		preferredItem.nextIndex > 0 ||
		admission.canStart(preferredSID, preferredItem.originalLen)) {
		q.streamSelected = true
		q.selectedStream = preferredSID

		return preferredItem.head()
	}

	// The preferred waiting start cannot fit yet. Remember it at streamOrder[0]
	// and permit only active DATA continuations or zero-cost reset markers in
	// rotation order until it fits.
	for _, sid := range q.streamOrder[1:] {
		item := q.headItem(sid)
		if item != nil && (item.isMarker || item.nextIndex > 0) {
			q.streamSelected = true
			q.selectedStream = sid

			return item.head()
		}
	}

	return nil
}

func (q *roundRobinPendingQueuePolicy) Pop(chunkPayload StreamSchedulerChunk) error {
	var chunk *chunkPayloadData
	if chunkPayload != nil {
		chunk = chunkPayload.chunkPayloadData()
	}

	return q.popWithAdmission(chunk, nil)
}

func (q *roundRobinPendingQueuePolicy) popWithAdmission(
	chunkPayload *chunkPayloadData,
	admission *interleavingAdmission,
) error {
	if !q.streamSelected {
		return ErrUnexpectedQState
	}

	items := q.streamQueues[q.selectedStream]
	if len(items) == 0 {
		return ErrUnexpectedQState
	}

	item := items[0]
	if item.head() != chunkPayload {
		return ErrUnexpectedChunkPoppedStream
	}

	item.chunks[item.nextIndex] = nil
	item.nextIndex++
	if admission != nil && !item.isMarker {
		admission.notePopped(chunkPayload, item.originalLen)
	}
	if item.nextIndex >= len(item.chunks) {
		items[0] = nil
		items = items[1:]
	}

	if len(items) > 0 {
		q.streamQueues[q.selectedStream] = items
	} else {
		delete(q.streamQueues, q.selectedStream)
	}

	q.rotateServedStream(q.selectedStream, len(items) > 0)
	q.streamSelected = false
	q.selectedStream = 0

	return nil
}

func (q *roundRobinPendingQueuePolicy) rotateServedStream(streamID uint16, keep bool) {
	idx := slices.Index(q.streamOrder, streamID)
	if idx < 0 {
		return
	}
	if keep {
		copy(q.streamOrder[idx:], q.streamOrder[idx+1:])
		q.streamOrder[len(q.streamOrder)-1] = streamID

		return
	}
	copy(q.streamOrder[idx:], q.streamOrder[idx+1:])
	q.streamOrder[len(q.streamOrder)-1] = 0
	q.streamOrder = q.streamOrder[:len(q.streamOrder)-1]
}

type weightedFairQueueingPendingQueuePolicy struct {
	streamQueues   map[uint16]*pendingBaseQueue
	streamFinish   map[uint16]float64
	chunkFinish    map[*chunkPayloadData]float64
	weights        map[uint16]uint16
	virtualTime    float64
	streamSelected bool
	selectedStream uint16
}

func (q *weightedFairQueueingPendingQueuePolicy) Reset() {
	q.streamQueues = map[uint16]*pendingBaseQueue{}
	q.streamFinish = map[uint16]float64{}
	q.chunkFinish = map[*chunkPayloadData]float64{}
	q.virtualTime = 0
	q.streamSelected = false
	q.selectedStream = 0
}

func newWeightedFairQueueingPendingQueuePolicy(weights map[uint16]uint16) *weightedFairQueueingPendingQueuePolicy {
	copiedWeights := map[uint16]uint16{}
	for streamID, weight := range weights {
		if weight != 0 {
			copiedWeights[streamID] = weight
		}
	}

	q := &weightedFairQueueingPendingQueuePolicy{
		weights: copiedWeights,
	}
	q.Reset()

	return q
}

func (q *weightedFairQueueingPendingQueuePolicy) Push(chunk StreamSchedulerChunk) {
	streamID := chunk.StreamIdentifier()
	streamQueue := q.streamQueues[streamID]
	if streamQueue == nil {
		streamQueue = newPendingBaseQueue()
		q.streamQueues[streamID] = streamQueue
	}

	weight := float64(q.weights[streamID])
	if weight == 0 {
		weight = 1
	}

	start := math.Max(q.virtualTime, q.streamFinish[streamID])
	finish := start + (float64(chunk.UserDataLen()) / weight)
	q.streamFinish[streamID] = finish
	q.chunkFinish[chunk.chunkPayloadData()] = finish
	streamQueue.push(chunk.chunkPayloadData())
}

func (q *weightedFairQueueingPendingQueuePolicy) Peek() StreamSchedulerChunk {
	if q.streamSelected {
		return q.streamQueues[q.selectedStream].get(0)
	}

	var (
		selectedChunk  *chunkPayloadData
		selectedStream uint16
		selectedFinish = math.Inf(1)
	)

	for streamID, streamQueue := range q.streamQueues {
		chunk := streamQueue.get(0)
		if chunk == nil {
			continue
		}
		finish := q.chunkFinish[chunk]
		if finish < selectedFinish || (finish == selectedFinish && streamID < selectedStream) {
			selectedChunk = chunk
			selectedStream = streamID
			selectedFinish = finish
		}
	}
	if selectedChunk == nil {
		return nil
	}

	q.streamSelected = true
	q.selectedStream = selectedStream

	return selectedChunk
}

func (q *weightedFairQueueingPendingQueuePolicy) Pop(chunkPayload StreamSchedulerChunk) error {
	if !q.streamSelected {
		return ErrUnexpectedQState
	}

	streamQueue := q.streamQueues[q.selectedStream]
	if streamQueue == nil {
		return ErrUnexpectedQState
	}

	popped := streamQueue.pop()
	if popped != chunkPayload.chunkPayloadData() {
		return ErrUnexpectedChunkPoppedStream
	}

	q.virtualTime = math.Max(q.virtualTime, q.chunkFinish[chunkPayload.chunkPayloadData()])
	delete(q.chunkFinish, chunkPayload.chunkPayloadData())
	if streamQueue.size() == 0 {
		delete(q.streamQueues, q.selectedStream)
	}

	q.streamSelected = false
	q.selectedStream = 0

	return nil
}

type pendingQueue struct {
	nBytes               int
	nChunks              int
	interleaving         bool
	interleavingCapacity uint64
	newStreamScheduler   InterleavingStreamSchedulerFactory
	policy               pendingQueuePolicy
}

// Pending queue errors.
var (
	ErrUnexpectedChunkPoppedUnordered = errors.New("unexpected chunk popped (unordered)")
	ErrUnexpectedChunkPoppedOrdered   = errors.New("unexpected chunk popped (ordered)")
	ErrUnexpectedChunkPoppedStream    = errors.New("unexpected chunk popped (stream)")
	ErrUnexpectedQState               = errors.New("unexpected q state (should've been selected)")
	ErrPendingQueueModeChangeNonEmpty = errors.New(
		"cannot change pending queue interleaving mode while queue is not empty",
	)

	// Deprecated: use ErrUnexpectedChunkPoppedUnordered.
	ErrUnexpectedChuckPoppedUnordered = ErrUnexpectedChunkPoppedUnordered
	// Deprecated: use ErrUnexpectedChunkPoppedOrdered.
	ErrUnexpectedChuckPoppedOrdered = ErrUnexpectedChunkPoppedOrdered
)

func newPendingQueue(newStreamScheduler InterleavingStreamSchedulerFactory) *pendingQueue {
	return &pendingQueue{
		newStreamScheduler: newStreamScheduler,
		policy:             newMessagePendingQueuePolicy(),
	}
}

func (q *pendingQueue) setInterleaving(enabled bool) error {
	if q.interleaving == enabled {
		return nil
	}
	if q.nChunks != 0 {
		return ErrPendingQueueModeChangeNonEmpty
	}

	var nextPolicy pendingQueuePolicy
	if enabled {
		if q.newStreamScheduler == nil {
			return errNilStreamScheduler
		}
		streamScheduler := q.newStreamScheduler()
		if streamScheduler == nil {
			return errNilStreamScheduler
		}
		streamScheduler.Reset()
		nextPolicy = newInterleavingStreamSchedulerPolicy(streamScheduler, q.interleavingCapacity)
	} else {
		q.policy.reset()
		nextPolicy = newMessagePendingQueuePolicy()
	}

	q.policy = nextPolicy
	q.interleaving = enabled

	return nil
}

func (q *pendingQueue) setInterleavingCapacity(capacity uint32) {
	q.interleavingCapacity = uint64(capacity)
	q.policy.setCapacity(q.interleavingCapacity)
}

func (q *pendingQueue) pushMessage(chunks []*chunkPayloadData) {
	if len(chunks) == 0 {
		return
	}
	var totalBytes int
	for _, chunk := range chunks {
		if chunk == nil || len(chunk.userData) == 0 {
			return
		}
		totalBytes += len(chunk.userData)
	}

	q.policy.pushMessage(chunks)
	q.nBytes += totalBytes
	q.nChunks += len(chunks)
}

func (q *pendingQueue) pushResetMarker(marker *chunkPayloadData) {
	if marker == nil || !marker.isResetMarker() {
		return
	}

	q.policy.pushResetMarker(marker)
	q.nChunks++
}

func (q *pendingQueue) peek() *chunkPayloadData {
	return q.policy.peek()
}

func (q *pendingQueue) pop(chunkPayload *chunkPayloadData) error {
	if err := q.policy.pop(chunkPayload); err != nil {
		return err
	}

	// guard against negative values (should never happen, but just in case).
	q.nBytes -= len(chunkPayload.userData)
	if q.nBytes < 0 {
		q.nBytes = 0
	}
	q.nChunks--

	return nil
}

func (q *pendingQueue) onAssigned(chunkPayload *chunkPayloadData) {
	q.policy.onAssigned(chunkPayload)
}

func (q *pendingQueue) getNumBytes() int {
	return q.nBytes
}

func (q *pendingQueue) size() int {
	return q.nChunks
}

func (q *pendingQueue) reset() {
	q.policy.reset()
	q.policy = newMessagePendingQueuePolicy()
	q.interleaving = false
	q.interleavingCapacity = 0
	q.nBytes = 0
	q.nChunks = 0
}
