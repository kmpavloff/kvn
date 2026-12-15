package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"

	"kvn/core/internal/xrayconf"
)

// LinkListener is an optional extension of Listener: if the engine's
// listener implements it, the engine reports when connections through
// the tunnel stop getting answers (ok false) and when an answer comes
// again (ok true). Only transitions are reported. The engine adds no
// traffic of its own for this: it watches the connections apps make
// anyway. A failing link is a suspicion, not a verdict (a single dead
// destination looks the same for a while); the caller confirms it, e.g.
// with a request to the server. Called from engine goroutines; must not
// block.
type LinkListener interface {
	OnLink(ok bool)
}

// Thresholds of the link watch.
const (
	// linkFailures consecutive TCP connections through the tunnel that
	// got nothing back make the link failing.
	linkFailures = 3
	// linkQuiet: after this long without any answer one failure is
	// enough (a quiet phone opens few connections).
	linkQuiet = 10 * time.Second
	// linkFirstByte: a connection still without an answer after this long
	// counts as failed (a node that drops packets makes dials hang for
	// the dialer's whole timeout).
	linkFirstByte = 5 * time.Second
)

// linkWatch counts outcomes of TCP connections through the proxy outbound:
// "answered" is the first byte from the server side; "failed" is a
// connection that ended, or waited linkFirstByte, without one. It looks at
// sizes only, never at destinations or contents.
type linkWatch struct {
	notify func(ok bool) // nil: nobody listens

	mu         sync.Mutex
	fails      int
	failing    bool
	lastAnswer time.Time
	// deliver keeps notifications in the order of the transitions.
	deliver sync.Mutex
	now     func() time.Time
}

func newLinkWatch(notify func(ok bool)) *linkWatch {
	return &linkWatch{notify: notify, now: time.Now, lastAnswer: time.Now()}
}

func (w *linkWatch) observe(ok bool) {
	w.mu.Lock()
	now := w.now()
	changed := false
	if ok {
		w.fails, w.lastAnswer = 0, now
		if w.failing {
			w.failing, changed = false, true
		}
	} else {
		w.fails++
		if !w.failing && (w.fails >= linkFailures || now.Sub(w.lastAnswer) >= linkQuiet) {
			w.failing, changed = true, true
		}
	}
	if !changed || w.notify == nil {
		w.mu.Unlock()
		return
	}
	w.deliver.Lock()
	w.mu.Unlock()
	w.notify(ok)
	w.deliver.Unlock()
}

// LastAnswer is when a connection through the tunnel last got an answer
// (the engine's start if none did yet).
func (w *linkWatch) last() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastAnswer
}

// watchProxy replaces the proxy outbound of a started instance with a
// wrapper that reports to w. The wrapped handler keeps running; the
// manager closes the wrapper (and with it the handler) on Close.
func watchProxy(inst *core.Instance, w *linkWatch) error {
	om, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok {
		return nil
	}
	h := om.GetHandler(xrayconf.TagProxy)
	if h == nil {
		return nil
	}
	if err := om.RemoveHandler(context.Background(), xrayconf.TagProxy); err != nil {
		return err
	}
	return om.AddHandler(context.Background(), &watchedHandler{Handler: h, w: w})
}

type watchedHandler struct {
	outbound.Handler
	w *linkWatch
}

// Start: the wrapped handler is running already (AddHandler starts a
// handler added to a running manager).
func (h *watchedHandler) Start() error { return nil }

func (h *watchedHandler) Dispatch(ctx context.Context, link *transport.Link) {
	obs := session.OutboundsFromContext(ctx)
	if len(obs) == 0 || obs[len(obs)-1].Target.Network != net.Network_TCP {
		// UDP flows often get no answer by design (and VLESS with Vision
		// refuses UDP/443 on purpose): no signal.
		h.Handler.Dispatch(ctx, link)
		return
	}
	c := &connWatch{w: h.w}
	slow := time.AfterFunc(linkFirstByte, c.slow)
	l := *link
	l.Writer = &answerWriter{Writer: link.Writer, c: c}
	h.Handler.Dispatch(ctx, &l)
	slow.Stop()
	c.end()
}

// connWatch is the state of one connection: 0 waiting, 1 answered,
// 2 counted as failed.
type connWatch struct {
	w     *linkWatch
	state atomic.Int32
}

func (c *connWatch) answered() {
	if c.state.Load() == 1 {
		return
	}
	if c.state.Swap(1) != 1 {
		c.w.observe(true)
	}
}

func (c *connWatch) slow() {
	if c.state.CompareAndSwap(0, 2) {
		c.w.observe(false)
	}
}

func (c *connWatch) end() { c.slow() }

// answerWriter sees the data the server side sends back to the app.
type answerWriter struct {
	buf.Writer
	c *connWatch
}

func (w *answerWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !mb.IsEmpty() {
		w.c.answered()
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *answerWriter) Close() error { return common.Close(w.Writer) }

func (w *answerWriter) Interrupt() { common.Interrupt(w.Writer) }
