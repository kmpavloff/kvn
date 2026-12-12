package provision

import (
	"strings"
	"testing"
)

func TestSupportedOS(t *testing.T) {
	for _, c := range []struct {
		id, ver string
		ok      bool
	}{
		{"debian", "12", true}, {"debian", "13", true}, {"debian", "11", false},
		{"ubuntu", "22.04", true}, {"ubuntu", "24.04", true}, {"ubuntu", "20.04", false},
		{"ubuntu", "22.10", true}, {"centos", "9", false},
	} {
		if err := supportedOS(c.id, c.ver); (err == nil) != c.ok {
			t.Errorf("%s %s: %v", c.id, c.ver, err)
		}
	}
	if goarch("x86_64") != "amd64" || goarch("aarch64") != "arm64" || goarch("armv7l") != "" {
		t.Error("goarch")
	}
}

func TestRenderedFiles(t *testing.T) {
	fw := firewallText([]string{"22", "2222"}, 443)
	for _, want := range []string{"policy drop", "tcp dport { 22, 2222, 443 } accept", "ct state established,related accept", "delete table inet kvn"} {
		if !strings.Contains(fw, want) {
			t.Errorf("firewall lacks %q", want)
		}
	}
	if !strings.Contains(fail2banText([]string{"22"}), "port = 22") {
		t.Error("fail2ban port")
	}
	if !strings.Contains(sshdHardening, "PasswordAuthentication no") {
		t.Error("sshd hardening")
	}
}
