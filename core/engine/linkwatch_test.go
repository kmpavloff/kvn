package engine

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"kvn/core/internal/xraytest"
)

func TestLinkWatchTransitions(t *testing.T) {
	var got []bool
	w := newLinkWatch(func(ok bool) { got = append(got, ok) })
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.lastAnswer = now

	// Answers while the link is fine say nothing.
	w.observe(true)
	// Two failures among recent answers are not enough...
	w.observe(false)
	w.observe(false)
	if len(got) != 0 {
		t.Fatalf("early report: %v", got)
	}
	// ...the third is.
	w.observe(false)
	w.observe(false)
	if fmt.Sprint(got) != "[false]" {
		t.Fatalf("after 3 failures: %v", got)
	}
	// One answer is enough to report the link back.
	w.observe(true)
	w.observe(true)
	if fmt.Sprint(got) != "[false true]" {
		t.Fatalf("after an answer: %v", got)
	}
	// After a quiet spell a single failure is enough.
	now = now.Add(linkQuiet)
	w.observe(false)
	if fmt.Sprint(got) != "[false true false]" {
		t.Fatalf("after a quiet spell: %v", got)
	}
	if !w.last().Equal(time.Unix(1000, 0)) {
		t.Fatalf("last answer %v", w.last())
	}
}

type linkRecorder struct {
	recorder
	mu   sync.Mutex
	link []bool
	ch   chan bool
}

func (r *linkRecorder) OnLink(ok bool) {
	r.mu.Lock()
	r.link = append(r.link, ok)
	r.mu.Unlock()
	select {
	case r.ch <- ok:
	default:
	}
}

// TestLinkWatchServerGone: the engine notices a server that went away
// from the connections apps make, and traffic through the watched
// outbound is unaffected while it is there.
func TestLinkWatchServerGone(t *testing.T) {
	rec := &linkRecorder{ch: make(chan bool, 4)}
	e := New(rec)
	opts := NewOptions()
	opts.SocksListen = freePort(t)
	defer e.Stop()
	var start int64
	t.Run("server up", func(t *testing.T) {
		srv := xraytest.Start(t) // stopped when this subtest ends
		prof, err := ProfileFromLink(srv.Link)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Start(prof, opts); err != nil {
			t.Fatal(err)
		}
		start = e.LastAnswer()
		const size = 1 << 20
		for i := 0; i < 3; i++ {
			if n, err := socksGet(opts.SocksListen, fmt.Sprintf("http://target.test/bytes?n=%d", size)); err != nil || n != size {
				t.Fatalf("download: %d bytes, %v", n, err)
			}
		}
		if e.LastAnswer() <= start {
			t.Fatalf("no answer recorded: %d <= %d", e.LastAnswer(), start)
		}
		if len(rec.link) != 0 {
			t.Fatalf("link reports while the server works: %v", rec.link)
		}
	})
	// The server is gone: the next connections fail and the link is
	// reported failing.
	for i := 0; i < linkFailures; i++ {
		if _, err := socksGet(opts.SocksListen, "http://target.test/bytes?n=10"); err == nil {
			t.Fatal("download through a stopped server")
		}
	}
	select {
	case ok := <-rec.ch:
		if ok {
			t.Fatal("reported ok")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no link report after the server stopped")
	}
	if e.Stop() != nil || e.LastAnswer() != 0 {
		t.Fatal("stop")
	}
}
