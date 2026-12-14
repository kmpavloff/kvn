package engine

import (
	"os"
	"regexp"
	"strings"
	"sync"

	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/log"
)

// Logger receives engine log lines (already filtered by Options.LogLevel
// and, unless Options.LogDestinations, with addresses redacted).
type Logger interface {
	Log(level int32, message string)
}

var logSink struct {
	sync.RWMutex
	logger       Logger
	destinations bool
}

// SetLogger sets the process-wide log receiver (nil: standard error).
func SetLogger(l Logger) {
	logSink.Lock()
	logSink.logger = l
	logSink.Unlock()
}

func setLogSink(destinations bool) {
	logSink.Lock()
	logSink.destinations = destinations
	logSink.Unlock()
}

func init() {
	// xray's console log goes to our sink instead of stdout.
	common.Must(applog.RegisterHandlerCreator(applog.LogType_Console,
		func(applog.LogType, applog.HandlerCreatorOptions) (log.Handler, error) { return sinkHandler{}, nil }))
}

type sinkHandler struct{}

func (sinkHandler) Handle(msg log.Message) {
	level := int32(LogInfo)
	if g, ok := msg.(*log.GeneralMessage); ok {
		level = int32(g.Severity)
	}
	s := msg.String()
	logSink.RLock()
	l, dest := logSink.logger, logSink.destinations
	logSink.RUnlock()
	if !dest {
		s = Redact(s)
	}
	if l != nil {
		l.Log(level, s)
		return
	}
	os.Stderr.WriteString(s + "\n")
}

var (
	// xray formats destinations as "tcp:host:port" / "udp:host:port".
	reDest = regexp.MustCompile(`\b(tcp|udp):(\[[0-9a-fA-F:.%]+\]|[^\s:\]\[,]+)(:\d+)?`)
	reIPv4 = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
	reIPv6 = regexp.MustCompile(`\[?\b[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}\b\]?(:\d+)?`)
	// host names with a dot and a letter TLD, e.g. in "dial example.com".
	reHost = regexp.MustCompile(`\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\b(:\d+)?`)
)

// Redact hides destination addresses and host names in a log line. It is
// best effort: it targets the formats xray uses.
func Redact(s string) string {
	s = reDest.ReplaceAllString(s, "$1:<addr>")
	s = reIPv4.ReplaceAllString(s, "<ip>")
	s = reIPv6.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") < 2 || !strings.ContainsAny(m, "0123456789abcdefABCDEF") {
			return m
		}
		return "<ip>"
	})
	return reHost.ReplaceAllStringFunc(s, func(m string) string {
		// Keep xray package paths such as "app/dispatcher" untouched; they
		// have no dots. Keep Go file names ("handler.go:12").
		if strings.HasSuffix(strings.SplitN(m, ":", 2)[0], ".go") {
			return m
		}
		return "<host>"
	})
}
