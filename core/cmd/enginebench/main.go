// Command enginebench measures the engine's memory under load in proxy
// mode, as a first data point for the iOS Network Extension memory limit.
//
//	enginebench server                 # hermetic VLESS+Reality server; prints the link
//	enginebench client -link L [-conns 8] [-mb 200] [-limit 0]
//
// Run the two in separate processes so the server does not count. The
// client prints Go runtime memory and, on macOS, the process footprint
// (what jetsam judges on iOS) sampled while the load runs. The load
// generator (HTTP clients reading into io.Discard) shares the client
// process; its cost is small but included.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kvn/core/engine"
	"kvn/core/internal/xraytest"
	"kvn/core/profile"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: enginebench server | client -link L")
	}
	switch os.Args[1] {
	case "server":
		server()
	case "client":
		client(os.Args[2:])
	default:
		log.Fatal("unknown command")
	}
}

type tb struct{ cleanups []func() }

func (*tb) Helper()                   {}
func (*tb) Fatal(a ...any)            { log.Fatal(a...) }
func (*tb) Fatalf(f string, a ...any) { log.Fatalf(f, a...) }
func (t *tb) Cleanup(f func())        { t.cleanups = append(t.cleanups, f) }
func (t *tb) close() {
	for i := len(t.cleanups) - 1; i >= 0; i-- {
		t.cleanups[i]()
	}
}

func server() {
	t := &tb{}
	defer t.close()
	s := xraytest.Start(t)
	fmt.Println(s.Link)
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	<-c
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	link := fs.String("link", "", "vless:// link")
	conns := fs.Int("conns", 8, "parallel downloads")
	mb := fs.Int("mb", 200, "total MB to download")
	limit := fs.Int("limit", 0, "engine MemoryLimitMB (0: none)")
	dump := fs.Bool("dump", false, "print goroutines at the end")
	heapOut := fs.String("heap", "", "write a heap profile at the end to this file")
	cycles := fs.Int("cycles", 0, "start and stop the engine this many times first (retention check)")
	domains := fs.Int("domains", 0, "add a direct rule with this many domains")
	cidrs := fs.Int("cidrs", 0, "add this many CIDRs to the rule")
	fs.Parse(args)
	if *link == "" {
		*link = readLine()
	}
	prof, err := engine.ProfileFromLink(*link)
	if err != nil {
		log.Fatal(err)
	}
	if *domains > 0 || *cidrs > 0 {
		prof = withRouteList(prof, *domains, *cidrs)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	socks := l.Addr().String()
	l.Close()

	report("before start")
	for i := range *cycles {
		e := engine.New(nil)
		if err := e.Start(prof, &engine.Options{Mode: engine.ModeProxy, SocksListen: socks}); err != nil {
			log.Fatal(err)
		}
		e.Stop()
		runtime.GC()
		report(fmt.Sprintf("after cycle %d", i+1))
	}
	e := engine.New(nil)
	if err := e.Start(prof, &engine.Options{Mode: engine.ModeProxy, SocksListen: socks, MemoryLimitMB: int32(*limit)}); err != nil {
		log.Fatal(err)
	}
	defer e.Stop()
	if _, err := e.CheckHealth("http://warmup.test/bytes?n=0", 20000); err != nil {
		log.Fatal(err)
	}
	runtime.GC()
	report("idle, running")

	var done atomic.Int64
	var peak atomic.Int64
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				if f := footprint(); f > peak.Load() {
					peak.Store(f)
				}
			}
		}
	}()
	per := int64(*mb) << 20 / int64(*conns)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < *conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: socks}), DisableKeepAlives: true}}
			resp, err := c.Get(fmt.Sprintf("http://load.test/bytes?n=%d", per))
			if err != nil {
				log.Print(err)
				return
			}
			n, _ := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			done.Add(n)
		}()
	}
	time.Sleep(time.Second)
	report(fmt.Sprintf("under load (%d conns)", *conns))
	wg.Wait()
	close(stop)
	el := time.Since(start)
	fmt.Printf("downloaded %d MB in %s (%.0f MB/s); peak footprint during load %s\n",
		done.Load()>>20, el.Round(time.Millisecond), float64(done.Load())/(1<<20)/el.Seconds(), mbs(peak.Load()))
	runtime.GC()
	report("after load")
	e.Stop()
	report("after stop")
	time.Sleep(5 * time.Second)
	runtime.GC()
	report("5 s after stop")
	if *dump {
		pprof.Lookup("goroutine").WriteTo(os.Stdout, 1)
	}
	if *heapOut != "" {
		f, err := os.Create(*heapOut)
		if err == nil {
			pprof.WriteHeapProfile(f)
			f.Close()
		}
	}
}

// withRouteList adds a synthetic "everything except the list" rule (a
// direct rule, proxy by default), like the Russian presets of docs/M5.md 7.
// The domains are also in the DNS servers (split routing, docs/M5.md 8.2).
func withRouteList(prof string, domains, cidrs int) string {
	p, err := profile.Parse([]byte(prof))
	if err != nil {
		log.Fatal(err)
	}
	l := profile.Rule{Action: profile.ActionDirect}
	for i := range domains {
		l.Domains = append(l.Domains, fmt.Sprintf("site%d.example%d.ru", i, i%97))
	}
	for i := range cidrs {
		l.CIDRs = append(l.CIDRs, fmt.Sprintf("%d.%d.%d.0/24", 11+i>>16%200, i>>8%256, i%256))
	}
	p.Routing = profile.Routing{Rules: []profile.Rule{l}}
	b, _ := p.JSON()
	return string(b)
}

func readLine() string {
	s, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(s)
}

func report(what string) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("%-24s footprint %8s  go sys %8s  heap inuse %8s  stacks %7s  goroutines %d\n",
		what, mbs(footprint()), mbs(int64(m.Sys)), mbs(int64(m.HeapInuse)), mbs(int64(m.StackInuse)), runtime.NumGoroutine())
}

func mbs(b int64) string {
	if b <= 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.1fMB", float64(b)/(1<<20))
}

var reFootprint = regexp.MustCompile(`Footprint:\s*([\d.]+)\s*([KMG]B)`)

// footprint returns the process phys_footprint on macOS (via footprint(1)),
// else 0.
func footprint() int64 {
	if runtime.GOOS != "darwin" {
		return 0
	}
	out, err := exec.Command("footprint", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0
	}
	m := reFootprint.FindSubmatch(out)
	if m == nil {
		return 0
	}
	v, _ := strconv.ParseFloat(string(m[1]), 64)
	switch string(m[2]) {
	case "KB":
		v *= 1 << 10
	case "MB":
		v *= 1 << 20
	case "GB":
		v *= 1 << 30
	}
	return int64(v)
}
