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

type builtInInterleavingScheduler interface {
	pushMessage([]*chunkPayloadData)
	pushResetMarker(*chunkPayloadData)
	peekWithAdmission(*interleavingAdmission) *chunkPayloadData
	popWithAdmission(*chunkPayloadData, *interleavingAdmission) error
}

type interleavingStreamSchedulerPolicy struct {
	scheduler InterleavingStreamScheduler
	builtIn   builtInInterleavingScheduler
	admission *interleavingAdmission
}

func newInterleavingStreamSchedulerPolicy(
	scheduler InterleavingStreamScheduler,
) *interleavingStreamSchedulerPolicy {
	policy := &interleavingStreamSchedulerPolicy{scheduler: scheduler}
	if builtIn, ok := scheduler.(builtInInterleavingScheduler); ok {
		policy.builtIn = builtIn
		policy.admission = newInterleavingAdmission(0)
	}

	return policy
}

func (q *interleavingStreamSchedulerPolicy) pushMessage(chunks []*chunkPayloadData) {
	if q.builtIn != nil {
		q.builtIn.pushMessage(chunks)

		return
	}
	for _, chunk := range chunks {
		q.scheduler.Push(chunk)
	}
}

func (q *interleavingStreamSchedulerPolicy) pushResetMarker(marker *chunkPayloadData) {
	if q.builtIn != nil {
		q.builtIn.pushResetMarker(marker)

		return
	}
	q.scheduler.Push(marker)
}

func (q *interleavingStreamSchedulerPolicy) peek() *chunkPayloadData {
	if q.builtIn != nil {
		return q.builtIn.peekWithAdmission(q.admission)
	}
	chunk := q.scheduler.Peek()
	if chunk == nil {
		return nil
	}

	return chunk.chunkPayloadData()
}

func (q *interleavingStreamSchedulerPolicy) pop(chunk *chunkPayloadData) error {
	if q.builtIn != nil {
		return q.builtIn.popWithAdmission(chunk, q.admission)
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

type rrStreamNode struct {
	streamID uint16
	items    []*pendingStreamItem

	// Intrusive doubly-linked list for overall rotation order across all
	// non-empty streams.
	orderPrev *rrStreamNode
	orderNext *rrStreamNode

	// Intrusive doubly-linked list for immediately runnable streams (active
	// DATA continuations or zero-cost reset markers at the stream head),
	// maintained in exact rotation order.
	runPrev *rrStreamNode
	runNext *rrStreamNode
	inRun   bool
}

func (n *rrStreamNode) headItem() *pendingStreamItem {
	if n == nil || len(n.items) == 0 {
		return nil
	}

	return n.items[0]
}

func (n *rrStreamNode) headChunk() *chunkPayloadData {
	return n.headItem().head()
}

func (n *rrStreamNode) isImmediatelyRunnable() bool {
	item := n.headItem()

	return item != nil && (item.isMarker || item.nextIndex > 0)
}

type roundRobinPendingQueuePolicy struct {
	streamNodes    map[uint16]*rrStreamNode
	orderHead      *rrStreamNode
	orderTail      *rrStreamNode
	runHead        *rrStreamNode
	runTail        *rrStreamNode
	selectedNode   *rrStreamNode
	selectedStream uint16
}

func (q *roundRobinPendingQueuePolicy) Reset() {
	q.streamNodes = map[uint16]*rrStreamNode{}
	q.orderHead = nil
	q.orderTail = nil
	q.runHead = nil
	q.runTail = nil
	q.selectedNode = nil
	q.selectedStream = 0
}

func newRoundRobinPendingQueuePolicy() *roundRobinPendingQueuePolicy {
	q := &roundRobinPendingQueuePolicy{}
	q.Reset()

	return q
}

func (q *roundRobinPendingQueuePolicy) appendOrder(node *rrStreamNode) {
	node.orderPrev = q.orderTail
	node.orderNext = nil
	if q.orderTail != nil {
		q.orderTail.orderNext = node
	} else {
		q.orderHead = node
	}
	q.orderTail = node
}

func (q *roundRobinPendingQueuePolicy) unlinkOrder(node *rrStreamNode) {
	if node.orderPrev != nil {
		node.orderPrev.orderNext = node.orderNext
	} else {
		q.orderHead = node.orderNext
	}
	if node.orderNext != nil {
		node.orderNext.orderPrev = node.orderPrev
	} else {
		q.orderTail = node.orderPrev
	}
	node.orderPrev = nil
	node.orderNext = nil
}

func (q *roundRobinPendingQueuePolicy) appendRun(node *rrStreamNode) {
	node.runPrev = q.runTail
	node.runNext = nil
	if q.runTail != nil {
		q.runTail.runNext = node
	} else {
		q.runHead = node
	}
	q.runTail = node
	node.inRun = true
}

func (q *roundRobinPendingQueuePolicy) unlinkRun(node *rrStreamNode) {
	if !node.inRun {
		return
	}
	if node.runPrev != nil {
		node.runPrev.runNext = node.runNext
	} else {
		q.runHead = node.runNext
	}
	if node.runNext != nil {
		node.runNext.runPrev = node.runPrev
	} else {
		q.runTail = node.runPrev
	}
	node.runPrev = nil
	node.runNext = nil
	node.inRun = false
}

func (q *roundRobinPendingQueuePolicy) selectNode(node *rrStreamNode) *chunkPayloadData {
	if node == nil {
		return nil
	}
	q.selectedNode = node
	q.selectedStream = node.streamID

	return node.headChunk()
}

func (q *roundRobinPendingQueuePolicy) enqueueItem(streamID uint16, item *pendingStreamItem) {
	node := q.streamNodes[streamID]
	if node != nil {
		node.items = append(node.items, item)

		return
	}

	node = &rrStreamNode{
		streamID: streamID,
		items:    []*pendingStreamItem{item},
	}
	q.streamNodes[streamID] = node
	q.appendOrder(node)
	if node.isImmediatelyRunnable() {
		q.appendRun(node)
	}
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
	if q.selectedNode != nil {
		return q.selectedNode.headChunk()
	}
	if q.orderHead == nil {
		return nil
	}
	if admission == nil {
		return q.selectNode(q.orderHead)
	}

	preferred := q.orderHead
	preferredItem := preferred.headItem()
	if preferredItem != nil && (preferredItem.isMarker ||
		preferredItem.nextIndex > 0 ||
		admission.canStart(preferred.streamID, preferredItem.originalLen)) {
		return q.selectNode(preferred)
	}

	// The preferred waiting start cannot fit yet. It stays at orderHead while
	// runHead supplies the next active DATA continuation or zero-cost reset
	// marker in rotation order in O(1) without scanning waiting streams.
	return q.selectNode(q.runHead)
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
	node := q.selectedNode
	if node == nil || len(node.items) == 0 {
		return ErrUnexpectedQState
	}

	item := node.items[0]
	if item.head() != chunkPayload {
		return ErrUnexpectedChunkPoppedStream
	}

	item.chunks[item.nextIndex] = nil
	item.nextIndex++
	if admission != nil && !item.isMarker {
		admission.notePopped(chunkPayload, item.originalLen)
	}
	if item.nextIndex >= len(item.chunks) {
		node.items[0] = nil
		node.items = node.items[1:]
	}

	q.unlinkOrder(node)
	q.unlinkRun(node)
	if len(node.items) > 0 {
		q.appendOrder(node)
		if node.isImmediatelyRunnable() {
			q.appendRun(node)
		}
	} else {
		delete(q.streamNodes, node.streamID)
	}

	q.selectedNode = nil
	q.selectedStream = 0

	return nil
}

type wfqPendingChunk struct {
	chunk  *chunkPayloadData
	finish float64
}

type wfqPendingItem struct {
	chunks      []wfqPendingChunk
	inline      [4]wfqPendingChunk
	nextIndex   int
	originalLen uint64
	isMarker    bool
}

func (i *wfqPendingItem) head() *chunkPayloadData {
	if i == nil || i.nextIndex >= len(i.chunks) {
		return nil
	}

	return i.chunks[i.nextIndex].chunk
}

func (i *wfqPendingItem) headFinish() float64 {
	return i.chunks[i.nextIndex].finish
}

type wfqStreamNode struct {
	streamID uint16

	// Ring buffer of pending items on this stream so sustained replenishment
	// avoids backing-slice reallocations.
	items []*wfqPendingItem
	head  int
	count int

	// Intrusive indices inside allHeap and runHeap (-1 when absent).
	allIdx int
	runIdx int
}

func (n *wfqStreamNode) pushItem(item *wfqPendingItem) {
	if n.count == len(n.items) {
		newCap := max(len(n.items)*2, 4)
		next := make([]*wfqPendingItem, newCap)
		if n.count > 0 {
			tail := n.head + n.count
			if tail <= len(n.items) {
				copy(next, n.items[n.head:tail])
			} else {
				first := copy(next, n.items[n.head:])
				copy(next[first:], n.items[:tail-len(n.items)])
			}
		}
		n.items = next
		n.head = 0
	}

	idx := (n.head + n.count) % len(n.items)
	n.items[idx] = item
	n.count++
}

func (n *wfqStreamNode) headItem() *wfqPendingItem {
	if n == nil || n.count == 0 {
		return nil
	}

	return n.items[n.head]
}

func (n *wfqStreamNode) popHeadItem() {
	n.items[n.head] = nil
	n.head++
	if n.head == len(n.items) {
		n.head = 0
	}
	n.count--
}

func (n *wfqStreamNode) headChunk() *chunkPayloadData {
	return n.headItem().head()
}

func (n *wfqStreamNode) headFinish() float64 {
	return n.headItem().headFinish()
}

func (n *wfqStreamNode) isImmediatelyRunnable() bool {
	item := n.headItem()

	return item != nil && (item.isMarker || item.nextIndex > 0)
}

func wfqNodeLess(a, b *wfqStreamNode) bool {
	fa, fb := a.headFinish(), b.headFinish()

	return fa < fb || (fa == fb && a.streamID < b.streamID)
}

type wfqStreamHeap struct {
	nodes []*wfqStreamNode
	isRun bool
}

func (h *wfqStreamHeap) setIdx(n *wfqStreamNode, idx int) {
	if h.isRun {
		n.runIdx = idx
	} else {
		n.allIdx = idx
	}
}

func (h *wfqStreamHeap) peek() *wfqStreamNode {
	if len(h.nodes) == 0 {
		return nil
	}

	return h.nodes[0]
}

func (h *wfqStreamHeap) push(n *wfqStreamNode) {
	idx := len(h.nodes)
	h.nodes = append(h.nodes, n)
	h.setIdx(n, idx)
	h.up(idx)
}

func (h *wfqStreamHeap) remove(idx int) {
	last := len(h.nodes) - 1
	removed := h.nodes[idx]
	if idx != last {
		moved := h.nodes[last]
		h.nodes[idx] = moved
		h.setIdx(moved, idx)
		h.nodes[last] = nil
		h.nodes = h.nodes[:last]
		if !h.down(idx) {
			h.up(idx)
		}
	} else {
		h.nodes[last] = nil
		h.nodes = h.nodes[:last]
	}
	h.setIdx(removed, -1)
}

func (h *wfqStreamHeap) fix(idx int) {
	if !h.down(idx) {
		h.up(idx)
	}
}

func (h *wfqStreamHeap) up(j int) {
	for {
		i := (j - 1) / 2
		if i == j || !wfqNodeLess(h.nodes[j], h.nodes[i]) {
			break
		}
		h.swap(i, j)
		j = i
	}
}

func (h *wfqStreamHeap) down(i0 int) bool {
	n := len(h.nodes)
	i := i0
	for {
		j1 := 2*i + 1
		if j1 >= n || j1 < 0 {
			break
		}
		j := j1
		if j2 := j1 + 1; j2 < n && wfqNodeLess(h.nodes[j2], h.nodes[j1]) {
			j = j2
		}
		if !wfqNodeLess(h.nodes[j], h.nodes[i]) {
			break
		}
		h.swap(i, j)
		i = j
	}

	return i > i0
}

func (h *wfqStreamHeap) swap(i, j int) {
	h.nodes[i], h.nodes[j] = h.nodes[j], h.nodes[i]
	h.setIdx(h.nodes[i], i)
	h.setIdx(h.nodes[j], j)
}

type weightedFairQueueingPendingQueuePolicy struct {
	streamNodes    map[uint16]*wfqStreamNode
	streamFinish   map[uint16]float64
	weights        map[uint16]uint16
	allHeap        wfqStreamHeap
	runHeap        wfqStreamHeap
	virtualTime    float64
	blockedNode    *wfqStreamNode
	selectedNode   *wfqStreamNode
	selectedForced bool
}

func (q *weightedFairQueueingPendingQueuePolicy) Reset() {
	q.streamNodes = map[uint16]*wfqStreamNode{}
	q.streamFinish = map[uint16]float64{}
	q.allHeap = wfqStreamHeap{}
	q.runHeap = wfqStreamHeap{isRun: true}
	q.virtualTime = 0
	q.blockedNode = nil
	q.selectedNode = nil
	q.selectedForced = false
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

func (q *weightedFairQueueingPendingQueuePolicy) streamWeight(streamID uint16) float64 {
	if w := q.weights[streamID]; w != 0 {
		return float64(w)
	}

	return 1
}

func (q *weightedFairQueueingPendingQueuePolicy) tagChunk(
	streamID uint16,
	userDataLen int,
	weight float64,
) float64 {
	start := math.Max(q.virtualTime, q.streamFinish[streamID])
	finish := start + (float64(userDataLen) / weight)
	q.streamFinish[streamID] = finish

	return finish
}

func (q *weightedFairQueueingPendingQueuePolicy) enqueueItem(streamID uint16, item *wfqPendingItem) {
	node := q.streamNodes[streamID]
	if node != nil {
		node.pushItem(item)

		return
	}

	node = &wfqStreamNode{
		streamID: streamID,
		allIdx:   -1,
		runIdx:   -1,
	}
	node.pushItem(item)
	q.streamNodes[streamID] = node
	q.allHeap.push(node)
	if node.isImmediatelyRunnable() {
		q.runHeap.push(node)
	}
}

func (q *weightedFairQueueingPendingQueuePolicy) Push(chunk StreamSchedulerChunk) {
	c := chunk.chunkPayloadData()
	streamID := chunk.StreamIdentifier()
	finish := q.tagChunk(streamID, chunk.UserDataLen(), q.streamWeight(streamID))

	item := &wfqPendingItem{
		originalLen: uint64(len(c.userData)),
		isMarker:    c.isResetMarker(),
	}
	item.chunks = item.inline[:1]
	item.chunks[0] = wfqPendingChunk{chunk: c, finish: finish}
	q.enqueueItem(streamID, item)
}

func (q *weightedFairQueueingPendingQueuePolicy) pushMessage(chunks []*chunkPayloadData) {
	if len(chunks) == 0 {
		return
	}

	streamID := chunks[0].streamIdentifier
	weight := q.streamWeight(streamID)
	item := &wfqPendingItem{}
	if len(chunks) <= len(item.inline) {
		item.chunks = item.inline[:len(chunks)]
	} else {
		item.chunks = make([]wfqPendingChunk, len(chunks))
	}

	var originalLen uint64
	for i, chunk := range chunks {
		n := len(chunk.userData)
		originalLen += uint64(n)
		item.chunks[i] = wfqPendingChunk{
			chunk:  chunk,
			finish: q.tagChunk(streamID, n, weight),
		}
	}
	item.originalLen = originalLen
	q.enqueueItem(streamID, item)
}

func (q *weightedFairQueueingPendingQueuePolicy) pushResetMarker(marker *chunkPayloadData) {
	streamID := marker.streamIdentifier
	finish := q.tagChunk(streamID, 0, q.streamWeight(streamID))

	item := &wfqPendingItem{
		isMarker: true,
	}
	item.chunks = item.inline[:1]
	item.chunks[0] = wfqPendingChunk{chunk: marker, finish: finish}
	q.enqueueItem(streamID, item)
}

func (q *weightedFairQueueingPendingQueuePolicy) selectNode(
	node *wfqStreamNode,
	forced bool,
) *chunkPayloadData {
	if node == nil {
		return nil
	}
	q.selectedNode = node
	q.selectedForced = forced

	return node.headChunk()
}

func (q *weightedFairQueueingPendingQueuePolicy) Peek() StreamSchedulerChunk {
	chunk := q.peekWithAdmission(nil)
	if chunk == nil {
		return nil
	}

	return chunk
}

func (q *weightedFairQueueingPendingQueuePolicy) peekWithAdmission(
	admission *interleavingAdmission,
) *chunkPayloadData {
	if q.selectedNode != nil {
		return q.selectedNode.headChunk()
	}
	if admission == nil {
		return q.selectNode(q.allHeap.peek(), false)
	}

	if q.blockedNode != nil {
		blockedItem := q.blockedNode.headItem()
		if blockedItem != nil && (q.blockedNode.isImmediatelyRunnable() ||
			admission.canStart(q.blockedNode.streamID, blockedItem.originalLen)) {
			return q.selectNode(q.blockedNode, false)
		}

		// Keep the remembered blocked start reserved until it fits: permit only
		// runnable active continuations or zero-cost reset markers while holding
		// virtualTime.
		return q.selectNode(q.runHeap.peek(), true)
	}

	preferred := q.allHeap.peek()
	if preferred == nil {
		return nil
	}
	preferredItem := preferred.headItem()
	if preferredItem != nil && (preferred.isImmediatelyRunnable() ||
		admission.canStart(preferred.streamID, preferredItem.originalLen)) {
		return q.selectNode(preferred, false)
	}

	// The preferred waiting start cannot fit yet. Remember it as the next
	// reserved start and serve the lowest-finish runnable continuation or
	// zero-cost reset marker while holding virtualTime.
	q.blockedNode = preferred

	return q.selectNode(q.runHeap.peek(), true)
}

func (q *weightedFairQueueingPendingQueuePolicy) Pop(chunkPayload StreamSchedulerChunk) error {
	var chunk *chunkPayloadData
	if chunkPayload != nil {
		chunk = chunkPayload.chunkPayloadData()
	}

	return q.popWithAdmission(chunk, nil)
}

func (q *weightedFairQueueingPendingQueuePolicy) popWithAdmission(
	chunkPayload *chunkPayloadData,
	admission *interleavingAdmission,
) error {
	node := q.selectedNode
	if node == nil || node.count == 0 {
		return ErrUnexpectedQState
	}

	item := node.headItem()
	if item.head() != chunkPayload {
		return ErrUnexpectedChunkPoppedStream
	}

	finish := item.headFinish()
	item.chunks[item.nextIndex].chunk = nil
	item.nextIndex++
	if admission != nil && !item.isMarker {
		admission.notePopped(chunkPayload, item.originalLen)
	}
	if !q.selectedForced {
		q.virtualTime = math.Max(q.virtualTime, finish)
	}

	if item.nextIndex >= len(item.chunks) {
		node.popHeadItem()
	}

	if node.count == 0 {
		q.allHeap.remove(node.allIdx)
		if node.runIdx >= 0 {
			q.runHeap.remove(node.runIdx)
		}
		delete(q.streamNodes, node.streamID)
	} else {
		q.allHeap.fix(node.allIdx)
		runnable := node.isImmediatelyRunnable()
		switch {
		case runnable && node.runIdx >= 0:
			q.runHeap.fix(node.runIdx)
		case runnable:
			q.runHeap.push(node)
		case node.runIdx >= 0:
			q.runHeap.remove(node.runIdx)
		}
	}

	if node == q.blockedNode {
		q.blockedNode = nil
	}

	q.selectedNode = nil
	q.selectedForced = false

	return nil
}

type pendingQueue struct {
	nBytes             int
	nChunks            int
	interleaving       bool
	newStreamScheduler InterleavingStreamSchedulerFactory
	policy             pendingQueuePolicy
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
		nextPolicy = newInterleavingStreamSchedulerPolicy(streamScheduler)
	} else {
		q.policy.reset()
		nextPolicy = newMessagePendingQueuePolicy()
	}

	q.policy = nextPolicy
	q.interleaving = enabled

	return nil
}

func (q *pendingQueue) setInterleavingCapacity(capacity uint32) {
	q.policy.setCapacity(uint64(capacity))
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
	q.nBytes = 0
	q.nChunks = 0
}
