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

// Tags go into the envelope of a synchronous call and into every event
// and the object of an operation; Done runs once, before the end event,
// and also when the operation does not start.
func TestTagsAndDone(t *testing.T) {
	var mu sync.Mutex
	var events []string
	d := NewDispatcher(func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }, nil)
	tags := map[string]string{"network": "n-1", "cluster_id": "c1", "empty": ""}
	var dones, endsBeforeDone int
	done := func() {
		mu.Lock()
		dones++
		if dones == 2 { // the operation's: before its end event
			for _, e := range events {
				if strings.Contains(e, `"operation.done"`) {
					endsBeforeDone++
				}
			}
		}
		mu.Unlock()
	}
	d.Register("sync", Method{Prepare: func([]byte) (*Prepared, error) {
		return &Prepared{Tags: tags, Done: done, Run: func(ctx context.Context, r *Reporter) (any, error) {
			r.Log("hello")
			return map[string]int{"n": 1}, nil
		}}, nil
	}})
	d.Register("op", Method{Long: true, Prepare: func(raw []byte) (*Prepared, error) {
		return &Prepared{Key: "k", OperationID: "op-1", Tags: tags, Done: done, Run: func(ctx context.Context, r *Reporter) (any, error) {
			r.Log("step")
			r.Progress("step", map[string]string{"step": "x"})
			return map[string]int{"n": 2}, nil
		}}, nil
	}})
	resp := d.Call("sync", "")
	var env map[string]any
	json.Unmarshal([]byte(resp), &env)
	if env["network"] != "n-1" || env["cluster_id"] != "c1" || env["result"] == nil || env["empty"] != nil {
		t.Fatalf("sync envelope: %s", resp)
	}
	if dones != 1 {
		t.Fatalf("done after a sync call: %d", dones)
	}
	if resp := d.Call("op", ""); !strings.Contains(resp, `"network":"n-1"`) {
		t.Fatalf("op start: %s", resp)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(events)
		last := ""
		if n > 0 {
			last = events[n-1]
		}
		mu.Unlock()
		if strings.Contains(last, "operation.done") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no operation.done")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A second operation with the same ID does not start: Done runs.
	if resp := d.Call("op", ""); !strings.Contains(resp, `"code":"bad_request"`) {
		t.Fatalf("duplicate op: %s", resp)
	}
	mu.Lock()
	for _, e := range events {
		var ev struct {
			Data map[string]any `json:"data"`
		}
		json.Unmarshal([]byte(e), &ev)
		if ev.Data["network"] != "n-1" || ev.Data["cluster_id"] != "c1" {
			t.Errorf("event without the tags: %s", e)
		}
	}
	if dones != 3 || endsBeforeDone != 0 {
		t.Errorf("done ran %d times (want 3), %d end events before it", dones, endsBeforeDone)
	}
	mu.Unlock()
	if resp := d.Call("operation.get", `{"operation_id":"op-1"}`); !strings.Contains(resp, `"network":"n-1"`) || !strings.Contains(resp, `"state":"done"`) {
		t.Fatalf("operation.get: %s", resp)
	}
	d.Close(time.Second)
}
