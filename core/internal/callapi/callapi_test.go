package callapi

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// Events from many goroutines are delivered one at a time, in seq order,
// with no gaps; Close delivers what is queued.
func TestBusOrder(t *testing.T) {
	var mu sync.Mutex
	var got []uint64
	inside := 0
	b := NewBus(func(s string) {
		mu.Lock()
		inside++
		if inside > 1 {
			t.Error("concurrent delivery")
		}
		var e struct{ Seq uint64 }
		json.Unmarshal([]byte(s), &e)
		got = append(got, e.Seq)
		inside--
		mu.Unlock()
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				b.Emit("x", map[string]int{"n": 1})
			}
		}()
	}
	wg.Wait()
	b.Close()
	b.Emit("late", nil)
	if len(got) != 4000 {
		t.Fatalf("delivered %d", len(got))
	}
	for i, s := range got {
		if s != uint64(i+1) {
			t.Fatalf("event %d has seq %d", i, s)
		}
	}
}

func TestDispatcher(t *testing.T) {
	var mu sync.Mutex
	var events []string
	d := NewDispatcher(func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }, nil)
	block := make(chan struct{})
	d.Register("boom", SimpleMethod(func() (any, error) { panic("kaboom") }))
	d.Register("wait", Method{Long: true, Prepare: func([]byte) (*Prepared, error) {
		return &Prepared{Key: "k", Run: func(ctx context.Context, r *Reporter) (any, error) {
			r.Log("waiting")
			close(block)
			<-ctx.Done()
			return nil, ctx.Err()
		}}, nil
	}})
	if resp := d.Call("boom", ""); !strings.Contains(resp, `"code":"internal"`) || !strings.Contains(resp, "kaboom") {
		t.Fatalf("panic: %s", resp)
	}
	resp := d.Call("wait", "")
	if !strings.Contains(resp, `"operation_id":"op-`) {
		t.Fatalf("start: %s", resp)
	}
	<-block
	if resp := d.Call("wait", ""); !strings.Contains(resp, `"code":"busy"`) {
		t.Fatalf("second start: %s", resp)
	}
	// Close cancels the running operation and delivers its end.
	d.Close(5 * time.Second)
	if resp := d.Call("boom", ""); !strings.Contains(resp, `"code":"closed"`) {
		t.Fatalf("after close: %s", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	last := events[len(events)-1]
	if !strings.Contains(last, `"type":"operation.failed"`) || !strings.Contains(last, `"code":"cancelled"`) {
		t.Fatalf("last event: %s", last)
	}
	if !strings.Contains(strings.Join(events, "\n"), `"log":"waiting"`) {
		t.Fatalf("events: %v", events)
	}
}
