package callapi

import (
	"encoding/json"
	"sync"
	"time"
)

// Bus delivers events in the order they were emitted, from one goroutine,
// so a slow listener never blocks the code that emits (the queue grows
// instead) and never sees events out of order.
type Bus struct {
	deliver func(string)

	mu     sync.Mutex
	cond   *sync.Cond
	queue  []string
	seq    uint64
	closed bool
	done   chan struct{}
}

// NewBus starts a bus delivering to deliver (nil: events are dropped).
func NewBus(deliver func(string)) *Bus {
	b := &Bus{deliver: deliver, done: make(chan struct{})}
	b.cond = sync.NewCond(&b.mu)
	go b.loop()
	return b
}

type event struct {
	Seq  uint64    `json:"seq"`
	Type string    `json:"type"`
	Time time.Time `json:"time"`
	Data any       `json:"data"`
}

// Emit queues an event. Events emitted after Close are dropped.
func (b *Bus) Emit(typ string, data any) {
	if data == nil {
		data = struct{}{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.seq++
	raw, err := json.Marshal(event{Seq: b.seq, Type: typ, Time: time.Now().UTC(), Data: data})
	if err != nil {
		raw, _ = json.Marshal(event{Seq: b.seq, Type: "error", Time: time.Now().UTC(),
			Data: map[string]string{"message": "encode event " + typ + ": " + err.Error()}})
	}
	if b.deliver == nil {
		return
	}
	b.queue = append(b.queue, string(raw))
	b.cond.Signal()
}

func (b *Bus) loop() {
	defer close(b.done)
	for {
		b.mu.Lock()
		for len(b.queue) == 0 && !b.closed {
			b.cond.Wait()
		}
		if len(b.queue) == 0 {
			b.mu.Unlock()
			return
		}
		batch := b.queue
		b.queue = nil
		b.mu.Unlock()
		for _, ev := range batch {
			b.deliver(ev)
		}
	}
}

// Close delivers the queued events and stops the bus. It must not be
// called from the listener.
func (b *Bus) Close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Signal()
	b.mu.Unlock()
	<-b.done
}
