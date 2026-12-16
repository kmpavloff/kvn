package version

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"0.1.0", "0.1.0", 0, true},
		{"0.1.0-dev", "0.1.0", -1, true},
		{"0.2.0", "0.1.9", 1, true},
		{"v1.0.0", "1.0.0", 0, true},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1, true},
		{"1.0.0-rc.1", "1.0.0-rc", 1, true},
		{"1.0.0-1", "1.0.0-alpha", -1, true},
		{"1.0.0+abc", "1.0.0", 0, true},
		{"1.10.0", "1.9.0", 1, true},
		{"dev", "0.1.0", 0, false},
		{"1.0", "1.0.0", 0, false},
	} {
		got, ok := Compare(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}
