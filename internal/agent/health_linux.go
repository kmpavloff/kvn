//go:build linux

package agent

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kvn/internal/agentapi"
)

func readHealth() agentapi.Health {
	h := agentapi.Health{Time: time.Now().UTC()}
	if t1, i1, ok := cpuTimes(); ok {
		time.Sleep(200 * time.Millisecond)
		if t2, i2, ok := cpuTimes(); ok && t2 > t1 {
			h.CPUPercent = 100 * (1 - float64(i2-i1)/float64(t2-t1))
		}
	}
	if m := meminfo(); m != nil {
		h.MemTotal = m["MemTotal"] * 1024
		h.MemUsed = (m["MemTotal"] - m["MemAvailable"]) * 1024
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/", &fs) == nil {
		bs := uint64(fs.Bsize)
		h.DiskTotal = fs.Blocks * bs
		h.DiskUsed = (fs.Blocks - fs.Bfree) * bs
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			v, _ := strconv.ParseFloat(f[0], 64)
			h.UptimeSec = uint64(v)
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			h.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	return h
}

// cpuTimes returns total and idle (idle+iowait) jiffies from /proc/stat.
func cpuTimes() (total, idle uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i, s := range fields[1:] {
		v, _ := strconv.ParseUint(s, 10, 64)
		total += v
		if i == 3 || i == 4 {
			idle += v
		}
	}
	return total, idle, true
}

func meminfo() map[string]uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	m := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) > 0 {
			m[k], _ = strconv.ParseUint(f[0], 10, 64)
		}
	}
	return m
}
