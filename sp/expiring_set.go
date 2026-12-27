// Copyright 2016 Russell Haering et al.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sp

import (
	"container/heap"
	"time"
)

// expiringSet is a set of IDs that expire. Entries are kept in a heap ordered
// by expiry, so that adding, removing and expiring one costs O(log n) and never
// requires scanning the others. The zero value is ready to use. It is not safe
// for concurrent use.
type expiringSet struct {
	entries map[string]*expiringEntry
	queue   expiringQueue
}

type expiringEntry struct {
	id        string
	expiresAt time.Time
	index     int
}

func (s *expiringSet) len() int { return len(s.entries) }

func (s *expiringSet) contains(id string) bool {
	_, ok := s.entries[id]
	return ok
}

// add adds id, or changes when it expires if it is already present.
func (s *expiringSet) add(id string, expiresAt time.Time) {
	if e, ok := s.entries[id]; ok {
		e.expiresAt = expiresAt
		heap.Fix(&s.queue, e.index)
		return
	}
	if s.entries == nil {
		s.entries = make(map[string]*expiringEntry)
	}
	e := &expiringEntry{id: id, expiresAt: expiresAt}
	s.entries[id] = e
	heap.Push(&s.queue, e)
}

// remove removes id and reports whether it was present.
func (s *expiringSet) remove(id string) bool {
	e, ok := s.entries[id]
	if !ok {
		return false
	}
	heap.Remove(&s.queue, e.index)
	s.forget(e)
	return true
}

// removeOldest removes the entry that expires first.
func (s *expiringSet) removeOldest() {
	if len(s.queue) > 0 {
		s.forget(heap.Pop(&s.queue).(*expiringEntry))
	}
}

// expire removes the entries that expired before now.
func (s *expiringSet) expire(now time.Time) {
	for len(s.queue) > 0 && s.queue[0].expiresAt.Before(now) {
		s.removeOldest()
	}
}

func (s *expiringSet) forget(e *expiringEntry) {
	delete(s.entries, e.id)
	if len(s.entries) == 0 {
		// Go maps never shrink, so release the memory left by a burst.
		s.entries, s.queue = nil, nil
	}
}

// expiringQueue implements heap.Interface.
type expiringQueue []*expiringEntry

func (q expiringQueue) Len() int           { return len(q) }
func (q expiringQueue) Less(i, j int) bool { return q[i].expiresAt.Before(q[j].expiresAt) }
func (q expiringQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}
func (q *expiringQueue) Push(x any) {
	e := x.(*expiringEntry)
	e.index = len(*q)
	*q = append(*q, e)
}
func (q *expiringQueue) Pop() any {
	old := *q
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*q = old[:len(old)-1]
	return e
}
