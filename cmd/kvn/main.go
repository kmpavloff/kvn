// Command kvn is the admin CLI (package kvn/internal/cli) built over SSH
// only: no xray is linked into the root module, so this build has no admin
// channel inside VLESS (docs/M3.md, 7.7). "make build" builds the full CLI
// from core/cmd/kvn; the root module's in-process tests use this one.
package main

import (
	"context"
	"io"

	"kvn/internal/adminops"
	"kvn/internal/cli"
)

// usageRow is one line of "kvn usage --json" (for the tests).
type usageRow = adminops.UsageRow

func main() { cli.Main(cli.Options{}) }

// run is the testable entry point (SSH only).
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return cli.Run(ctx, args, stdin, stdout, stderr, cli.Options{})
}
