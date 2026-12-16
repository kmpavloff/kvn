package provision

import (
	"fmt"
	"strings"
)

// Paths on the node.
const (
	libDir        = "/usr/local/lib/kvn"
	etcDir        = "/etc/kvn"
	dataDir       = "/var/lib/kvn"
	agentBin      = libDir + "/kvn-agent"
	xrayBin       = libDir + "/xray"
	xrayUser      = "kvn-xray"
	agentUnit     = "kvn-agent.service"
	xrayUnit      = "kvn-xray.service"
	firewallUnit  = "kvn-firewall.service"
	firewallFile  = etcDir + "/firewall.nft"
	sshdDropIn    = "/etc/ssh/sshd_config.d/00-kvn.conf"
	sysctlFile    = "/etc/sysctl.d/90-kvn.conf"
	autoUpgrades  = "/etc/apt/apt.conf.d/20auto-upgrades"
	fail2banLocal = "/etc/fail2ban/jail.d/kvn.local"
)

const xrayUnitText = `[Unit]
Description=kvn xray-core
After=network-online.target
Wants=network-online.target

[Service]
User=kvn-xray
Group=kvn-xray
ExecStart=/usr/local/lib/kvn/xray run -c /etc/kvn/xray.json
Restart=on-failure
RestartSec=3
Environment=XRAY_LOCATION_ASSET=/usr/local/lib/kvn
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`

const agentUnitText = `[Unit]
Description=kvn agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/lib/kvn/kvn-agent run --peer-api 127.0.0.1:7073 --peer-proxy 127.0.0.1:7074 --admin-vless-api 127.0.0.1:7075
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/kvn /etc/kvn
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`

const firewallUnitText = `[Unit]
Description=kvn firewall (nftables table inet kvn)
Wants=network-pre.target
Before=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/kvn/firewall.nft
ExecStop=-/usr/sbin/nft delete table inet kvn

[Install]
WantedBy=multi-user.target
`

// sshdHardening is installed as a drop-in named so it sorts before
// cloud-init's 50-cloud-init.conf: sshd uses the first value it reads.
const sshdHardening = `# Managed by kvn. Key-only root login.
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
`

const sysctlText = `# Managed by kvn.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
`

const autoUpgradesText = `// Managed by kvn.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
`

func fail2banText(sshPorts []string) string {
	return fmt.Sprintf(`# Managed by kvn.
[DEFAULT]
banaction = nftables-multiport
banaction_allports = nftables-allports

[sshd]
enabled = true
backend = systemd
port = %s
maxretry = 5
findtime = 10m
bantime = 1h
`, strings.Join(sshPorts, ","))
}

// firewallText is an nftables ruleset in its own table, so it neither
// depends on nor clobbers other tables. A packet must be accepted by every
// base chain, so this chain's drop policy applies regardless of others.
func firewallText(sshPorts []string, vlessPort int) string {
	ports := append(append([]string{}, sshPorts...), fmt.Sprint(vlessPort))
	return fmt.Sprintf(`# Managed by kvn.
table inet kvn
delete table inet kvn
table inet kvn {
	chain input {
		type filter hook input priority filter - 10; policy drop;
		ct state established,related accept
		ct state invalid drop
		iif "lo" accept
		meta l4proto { icmp, ipv6-icmp } accept
		udp sport 67 udp dport 68 accept
		udp dport 546 accept
		tcp dport { %s } accept
	}
}
`, strings.Join(ports, ", "))
}
