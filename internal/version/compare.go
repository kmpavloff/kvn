package version

import (
	"strconv"
	"strings"
)

// Compare compares two kvn versions "MAJOR.MINOR.PATCH[-PRE]" (an optional
// leading "v" and build metadata "+..." are ignored): -1, 0 or 1, and
// whether both parsed. A pre-release is older than its release; two
// pre-releases compare by their dot-separated parts (numeric parts as
// numbers, numbers before words), as in Semantic Versioning.
func Compare(a, b string) (int, bool) {
	x, ok1 := parse(a)
	y, ok2 := parse(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	for i := range 3 {
		if x.num[i] != y.num[i] {
			return cmpInt(x.num[i], y.num[i]), true
		}
	}
	switch {
	case x.pre == "" && y.pre == "":
		return 0, true
	case x.pre == "":
		return 1, true
	case y.pre == "":
		return -1, true
	}
	p, q := strings.Split(x.pre, "."), strings.Split(y.pre, ".")
	for i := 0; i < len(p) && i < len(q); i++ {
		if p[i] == q[i] {
			continue
		}
		m, errM := strconv.Atoi(p[i])
		n, errN := strconv.Atoi(q[i])
		switch {
		case errM == nil && errN == nil:
			return cmpInt(m, n), true
		case errM == nil:
			return -1, true
		case errN == nil:
			return 1, true
		}
		return strings.Compare(p[i], q[i]), true
	}
	return cmpInt(len(p), len(q)), true
}

type parsed struct {
	num [3]int
	pre string
}

func parse(s string) (parsed, bool) {
	var p parsed
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s, p.pre = s[:i], s[i+1:]
		if p.pre == "" {
			return p, false
		}
	}
	f := strings.Split(s, ".")
	if len(f) != 3 {
		return p, false
	}
	for i, x := range f {
		n, err := strconv.Atoi(x)
		if err != nil || n < 0 {
			return p, false
		}
		p.num[i] = n
	}
	return p, true
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
