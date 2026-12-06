// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "slices"

type controlQueue struct {
	queue           []*packet
	shutdownPackets int
}

func newControlQueue() *controlQueue {
	return &controlQueue{queue: []*packet{}}
}

func (q *controlQueue) push(c *packet) {
	q.queue = append(q.queue, c)
}

func (q *controlQueue) pushAll(packets []*packet) {
	q.queue = append(q.queue, packets...)
}

func (q *controlQueue) pushShutdown(p *packet) {
	q.queue = slices.Insert(q.queue, q.shutdownPackets, p)
	q.shutdownPackets++
}

func (q *controlQueue) popAll() []*packet {
	packets := q.queue
	q.queue = nil
	q.shutdownPackets = 0

	return packets
}
