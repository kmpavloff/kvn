// Package callapi is the call and event machinery behind the app-facing
// core surfaces (packages kvncore and kvntunnel): one entry point
// Call(method, requestJSON) returning a JSON envelope, long operations
// with IDs and cancellation, and an ordered stream of JSON events.
//
// It imports nothing of the admin side, so the engine-only surface for
// the Apple Network Extension does not link it.
//
// Response envelope (always valid JSON, Call never fails otherwise):
//
//	{"result": <method result>, "log": ["..."]}
//	{"error": {"code": "not_found", "message": "..."}, "log": ["..."]}
//
// "log" (optional) carries the human-readable progress and warning lines
// of a synchronous call. Event:
//
//	{"seq": 7, "type": "operation.progress", "time": "2026-12-14T10:00:00.123Z", "data": {...}}
package callapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Generic error codes; the surfaces add their domain codes.
const (
	CodeBadRequest    = "bad_request"
	CodeUnknownMethod = "unknown_method"
	CodeNotFound      = "not_found"
	CodeBusy          = "busy"
	CodeCancelled     = "cancelled"
	CodeTimeout       = "timeout"
	CodeClosed        = "closed"
	// CodeFailed is any failure without a more specific code; the message
	// explains it.
	CodeFailed = "failed"
	// CodeInternal is a bug (a panic in a handler).
	CodeInternal = "internal"
)

// Error is the error object of the envelope and of operation.failed.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Limit names the limit an error exceeded (limit_exceeded), so that a
	// screen need not parse the message.
	Limit *Limit `json:"limit,omitempty"`
}

// Limit is a size limit an error exceeded: which one (a stable key such as
// "domains"), the value that exceeded it and the limit.
type Limit struct {
	What  string `json:"what"`
	Value int    `json:"value"`
	Max   int    `json:"max"`
}

// LimitInfo is implemented by errors that exceed a size limit; Error
// objects made from them carry it.
type LimitInfo interface {
	LimitInfo() (what string, value, max int)
}

func (e *Error) Error() string { return e.Message }

// Errorf returns an *Error.
func Errorf(code, format string, a ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Reporter collects what a call says while it runs: for a synchronous call
// the log lines go into the envelope, for an operation every line and
// progress item becomes an operation.progress event.
type Reporter struct {
	d    *Dispatcher
	opID string
	tags map[string]string
	mu   sync.Mutex
	log  []string
}

// Tags returns the call's tags (Prepared.Tags); the map must not be
// changed.
func (r *Reporter) Tags() map[string]string { return r.tags }

// Log adds a human-readable progress or warning line.
func (r *Reporter) Log(msg string) {
	if r.opID != "" {
		r.d.bus.Emit("operation.progress", withTags(map[string]any{"operation_id": r.opID, "log": msg}, r.tags))
		return
	}
	r.mu.Lock()
	r.log = append(r.log, msg)
	r.mu.Unlock()
}

// Progress reports a structured progress item (kind is its key in the
// event data, e.g. "step" or "download"). Synchronous calls drop it.
func (r *Reporter) Progress(kind string, v any) {
	if r.opID != "" {
		r.d.bus.Emit("operation.progress", withTags(map[string]any{"operation_id": r.opID, kind: v}, r.tags))
	}
}

// withTags adds tags to an event's data (the data's own keys win).
func withTags(data map[string]any, tags map[string]string) map[string]any {
	for k, v := range tags {
		if _, taken := data[k]; !taken && v != "" {
			data[k] = v
		}
	}
	return data
}

// Prepared is a validated call, ready to run.
type Prepared struct {
	Run func(ctx context.Context, r *Reporter) (any, error)
	// Key, for an operation, makes it exclusive: while an operation with
	// the same key runs, another is refused with "busy".
	Key string
	// OperationID is the ID the caller chose for the operation ("":
	// generated).
	OperationID string
	// Tags are added to the response envelope of a synchronous call and to
	// the data of every event of an operation (and its object in
	// operation.get): what the call is about, e.g. the managed network
	// ({"network": "n-...", "cluster_id": "..."}). Empty values are left
	// out.
	Tags map[string]string
	// Done, if set, runs once when the call is over: after Run returns
	// (before the operation's end event), or when the operation could not
	// start (busy, closed, a bad operation ID).
	Done func()
}

func (p *Prepared) done() {
	if p.Done != nil {
		p.Done()
	}
}

// Method is one entry of the call table.
type Method struct {
	// Long methods run as operations: Call validates the request, starts
	// the operation and returns {"operation_id": ...} at once; the result
	// comes as an operation.done or operation.failed event.
	Long bool
	// Prepare decodes and validates the request.
	Prepare func(req []byte) (*Prepared, error)
}

// OpField is embedded in requests of long methods: the caller may choose
// the operation ID, so that it knows it before the call returns (events
// of the operation may arrive before the response).
type OpField struct {
	OperationID string `json:"operation_id,omitempty"`
}

var opIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Dispatcher routes calls, runs operations and owns the event bus.
type Dispatcher struct {
	bus      *Bus
	methods  map[string]Method
	classify func(error) string
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	mu     sync.Mutex
	closed bool
	ops    map[string]*operation
	recent []*operation // finished, newest last, at most keepFinished
	keys   map[string]string
}

const keepFinished = 32

// OpState values.
const (
	OpRunning = "running"
	OpDone    = "done"
	OpFailed  = "failed"
)

type operation struct {
	ID         string     `json:"operation_id"`
	Method     string     `json:"method"`
	State      string     `json:"state"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Result     any        `json:"result,omitempty"`
	Error      *Error     `json:"error,omitempty"`
	cancel     context.CancelFunc
	key        string
	tags       map[string]string
}

// MarshalJSON adds the operation's tags (Prepared.Tags) to its object.
func (op operation) MarshalJSON() ([]byte, error) {
	type plain operation
	b, err := json.Marshal(plain(op))
	if err != nil || len(op.tags) == 0 {
		return b, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	b2, err := json.Marshal(withTags(m, op.tags))
	return b2, err
}

// NewDispatcher returns a dispatcher delivering events to deliver (may be
// nil: events are dropped). classify maps an error to a code ("" for
// none: CodeFailed); it may be nil.
func NewDispatcher(deliver func(eventJSON string), classify func(error) string) *Dispatcher {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{bus: NewBus(deliver), methods: map[string]Method{}, classify: classify, ctx: ctx, cancel: cancel,
		ops: map[string]*operation{}, keys: map[string]string{}}
	d.Register("operation.get", Method{Prepare: d.prepareOpGet})
	d.Register("operation.list", Method{Prepare: d.prepareOpList})
	d.Register("operation.cancel", Method{Prepare: d.prepareOpCancel})
	return d
}

// Register adds a method; it panics on a duplicate name.
func (d *Dispatcher) Register(name string, m Method) {
	if _, dup := d.methods[name]; dup {
		panic("callapi: duplicate method " + name)
	}
	d.methods[name] = m
}

// Methods returns the registered method names, sorted.
func (d *Dispatcher) Methods() []string {
	out := make([]string, 0, len(d.methods))
	for n := range d.methods {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Emit sends an event.
func (d *Dispatcher) Emit(typ string, data any) { d.bus.Emit(typ, data) }

// Context is the dispatcher's lifetime context (cancelled by Close).
func (d *Dispatcher) Context() context.Context { return d.ctx }

// Call runs a method and returns the response envelope.
func (d *Dispatcher) Call(method, request string) (response string) {
	m, ok := d.methods[method]
	if !ok {
		return envelope(nil, nil, &Error{Code: CodeUnknownMethod, Message: fmt.Sprintf("unknown method %q", method)}, nil)
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return envelope(nil, nil, &Error{Code: CodeClosed, Message: "the core is closed"}, nil)
	}
	var rep *Reporter
	defer func() {
		if p := recover(); p != nil {
			var log []string
			if rep != nil {
				log = rep.log
			}
			response = envelope(nil, log, &Error{Code: CodeInternal, Message: fmt.Sprintf("internal error in %s: %v", method, p)}, nil)
		}
	}()
	prep, err := m.Prepare([]byte(request))
	if err != nil {
		return envelope(nil, nil, d.toError(err), nil)
	}
	if m.Long {
		id, err := d.start(method, prep)
		if err != nil {
			prep.done()
			return envelope(nil, nil, d.toError(err), prep.Tags)
		}
		return envelope(map[string]string{"operation_id": id}, nil, nil, prep.Tags)
	}
	defer prep.done()
	rep = &Reporter{d: d, tags: prep.Tags}
	res, err := prep.Run(d.ctx, rep)
	if err != nil {
		return envelope(nil, rep.log, d.toError(err), prep.Tags)
	}
	return envelope(res, rep.log, nil, prep.Tags)
}

func (d *Dispatcher) start(method string, prep *Prepared) (string, error) {
	id := prep.OperationID
	if id != "" && !opIDPattern.MatchString(id) {
		return "", Errorf(CodeBadRequest, "operation_id must be 1-64 letters, digits, '.', '_' or '-'")
	}
	if id == "" {
		b := make([]byte, 6)
		rand.Read(b)
		id = "op-" + hex.EncodeToString(b)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return "", &Error{Code: CodeClosed, Message: "the core is closed"}
	}
	if _, dup := d.ops[id]; dup || d.findRecent(id) != nil {
		return "", Errorf(CodeBadRequest, "operation %s exists", id)
	}
	if prep.Key != "" {
		if other, busy := d.keys[prep.Key]; busy {
			return "", Errorf(CodeBusy, "operation %s on the same target is running", other)
		}
	}
	ctx, cancel := context.WithCancel(d.ctx)
	op := &operation{ID: id, Method: method, State: OpRunning, StartedAt: time.Now().UTC(), cancel: cancel, key: prep.Key, tags: prep.Tags}
	d.ops[id] = op
	if prep.Key != "" {
		d.keys[prep.Key] = id
	}
	d.bus.Emit("operation.started", withTags(map[string]any{"operation_id": id, "method": method}, prep.Tags))
	d.wg.Add(1)
	go d.run(ctx, op, prep)
	return id, nil
}

func (d *Dispatcher) run(ctx context.Context, op *operation, prep *Prepared) {
	defer d.wg.Done()
	rep := &Reporter{d: d, opID: op.ID, tags: prep.Tags}
	var res any
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				err = &Error{Code: CodeInternal, Message: fmt.Sprintf("internal error in %s: %v", op.Method, p)}
			}
		}()
		res, err = prep.Run(ctx, rep)
	}()
	op.cancel()
	prep.done()
	now := time.Now().UTC()
	d.mu.Lock()
	delete(d.ops, op.ID)
	if op.key != "" && d.keys[op.key] == op.ID {
		delete(d.keys, op.key)
	}
	op.FinishedAt = &now
	if err != nil {
		op.State, op.Error = OpFailed, d.toError(err)
	} else {
		op.State, op.Result = OpDone, res
	}
	d.recent = append(d.recent, op)
	if len(d.recent) > keepFinished {
		d.recent = d.recent[len(d.recent)-keepFinished:]
	}
	// Emitted under the lock so that operation.get after the event never
	// sees the operation running.
	if err != nil {
		d.bus.Emit("operation.failed", withTags(map[string]any{"operation_id": op.ID, "method": op.Method, "error": op.Error}, op.tags))
	} else {
		d.bus.Emit("operation.done", withTags(map[string]any{"operation_id": op.ID, "method": op.Method, "result": res}, op.tags))
	}
	d.mu.Unlock()
}

func (d *Dispatcher) findRecent(id string) *operation {
	for _, op := range d.recent {
		if op.ID == id {
			return op
		}
	}
	return nil
}

type opRef struct {
	OperationID string `json:"operation_id"`
}

func (d *Dispatcher) lookup(raw []byte) (*operation, error) {
	var req opRef
	if err := Decode(raw, &req); err != nil {
		return nil, err
	}
	if req.OperationID == "" {
		return nil, Errorf(CodeBadRequest, "operation_id is required")
	}
	if op, ok := d.ops[req.OperationID]; ok {
		return op, nil
	}
	if op := d.findRecent(req.OperationID); op != nil {
		return op, nil
	}
	return nil, Errorf(CodeNotFound, "no operation %s", req.OperationID)
}

func (d *Dispatcher) prepareOpGet(raw []byte) (*Prepared, error) {
	return &Prepared{Run: func(context.Context, *Reporter) (any, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		op, err := d.lookup(raw)
		if err != nil {
			return nil, err
		}
		c := *op
		return &c, nil
	}}, nil
}

func (d *Dispatcher) prepareOpList(raw []byte) (*Prepared, error) {
	if err := Decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	return &Prepared{Run: func(context.Context, *Reporter) (any, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		out := []operation{}
		for _, op := range d.ops {
			out = append(out, *op)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
		for _, op := range d.recent {
			out = append(out, *op)
		}
		return map[string]any{"operations": out}, nil
	}}, nil
}

func (d *Dispatcher) prepareOpCancel(raw []byte) (*Prepared, error) {
	return &Prepared{Run: func(context.Context, *Reporter) (any, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		op, err := d.lookup(raw)
		if err != nil {
			return nil, err
		}
		if op.State != OpRunning {
			return nil, Errorf(CodeNotFound, "operation %s is not running (%s)", op.ID, op.State)
		}
		op.cancel()
		return map[string]any{"operation_id": op.ID, "cancelling": true}, nil
	}}, nil
}

// Close cancels running operations, waits up to timeout for them to end,
// delivers the remaining events and stops the bus. Later calls fail with
// "closed".
func (d *Dispatcher) Close(timeout time.Duration) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	d.mu.Unlock()
	d.cancel()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
	d.bus.Close()
}

// toError turns any error into the envelope's error object.
func (d *Dispatcher) toError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	code := ""
	if d.classify != nil {
		code = d.classify(err)
	}
	if code == "" {
		switch {
		case errors.Is(err, context.Canceled):
			code = CodeCancelled
		case errors.Is(err, context.DeadlineExceeded):
			code = CodeTimeout
		default:
			code = CodeFailed
		}
	}
	out := &Error{Code: code, Message: err.Error()}
	var li LimitInfo
	if errors.As(err, &li) {
		w, v, m := li.LimitInfo()
		out.Limit = &Limit{What: w, Value: v, Max: m}
	}
	return out
}

func envelope(result any, log []string, e *Error, tags map[string]string) string {
	v := map[string]any{}
	if len(log) > 0 {
		v["log"] = log
	}
	if e != nil {
		v["error"] = e
	} else {
		if result == nil {
			result = struct{}{}
		}
		v["result"] = result
	}
	withTags(v, tags)
	b, err := json.Marshal(v)
	if err != nil {
		b, _ = json.Marshal(map[string]any{"error": &Error{Code: CodeInternal, Message: "encode response: " + err.Error()}})
	}
	return string(b)
}

// Decode parses a request strictly: one JSON object, no unknown fields.
// An empty request is {}. Errors name the problem but never echo values
// (requests may hold passwords).
func Decode(raw []byte, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &Error{Code: CodeBadRequest, Message: "bad request: " + describeJSONError(err)}
	}
	if _, err := dec.Token(); err != io.EOF {
		return &Error{Code: CodeBadRequest, Message: "bad request: data after the JSON object"}
	}
	return nil
}

func describeJSONError(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("malformed JSON at offset %d", se.Offset)
	case errors.As(err, &te):
		if te.Field != "" {
			return fmt.Sprintf("field %q must be %s", te.Field, te.Type)
		}
		return fmt.Sprintf("expected %s", te.Type)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated JSON"
	}
	// "json: unknown field "x"" and the like name only the field.
	return err.Error()
}

// APIVersion is the version of the call interface (methods, envelope and
// events); it grows on incompatible changes.
const APIVersion = 1

// SimpleMethod is a synchronous method without request fields.
func SimpleMethod(fn func() (any, error)) Method {
	return Method{Prepare: func(raw []byte) (*Prepared, error) {
		if err := Decode(raw, &struct{}{}); err != nil {
			return nil, err
		}
		return &Prepared{Run: func(context.Context, *Reporter) (any, error) { return fn() }}, nil
	}}
}
