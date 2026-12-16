// Command kvn is the admin CLI (package kvn/internal/cli) with the admin
// channel inside VLESS (docs/M3.md, 7.7): everyday commands reach the
// nodes through a short VLESS + Reality tunnel of the embedded xray engine
// and fall back to SSH; installing, upgrading and uninstalling stay on
// SSH. "make build" builds it as bin/kvn.
package main

import (
	"kvn/core/internal/admintunnel"
	"kvn/internal/cli"
)

func main() { cli.Main(cli.Options{Tunnel: admintunnel.Open}) }
