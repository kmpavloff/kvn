package provision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"kvn/internal/agentapi"
	"kvn/internal/sshx"
)

// Root recovery (docs/ARCHITECTURE.md, 5.5), remote side. The caller is
// logged in as root (Login).

// ErrAgentTooOld means the node's agent has no "reroot" command.
var ErrAgentTooOld = errors.New("the kvn agent on this server is too old for root recovery (no \"reroot\" command)")

// Reroot runs "kvn-agent reroot" on the node: the node replaces its root
// key and records with req, keeping its own keys, devices and counters.
func Reroot(ctx context.Context, c runner, req agentapi.RerootRequest) (*agentapi.Rerooted, error) {
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	out, err := c.Run(ctx, agentBin+" reroot --data "+dataDir+" --unit "+agentUnit, bytes.NewReader(in))
	var ee *sshx.ExitError
	if errors.As(err, &ee) {
		msg := lastLine(ee.Stderr)
		switch ee.Status {
		case 2:
			return nil, ErrAgentTooOld
		case 3:
			return nil, fmt.Errorf("the kvn agent on this server is not initialized: %s", msg)
		case 126, 127:
			return nil, errors.New("no kvn agent installed on this server")
		}
		return nil, fmt.Errorf("kvn-agent reroot: %s", msg)
	}
	if err != nil {
		return nil, err
	}
	var res agentapi.Rerooted
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, fmt.Errorf("parse kvn-agent reroot output: %w", err)
	}
	return &res, nil
}

// RemoveOtherClusterKeys deletes every kvn cluster SSH key (comment
// "kvn-cluster-...") from root's authorized_keys except keep, the current
// authorized_keys line. A node belongs to one kvn cluster, so these are
// keys of earlier admin homes, e.g. the lost one. It returns how many
// lines were removed. Other keys are left alone.
func RemoveOtherClusterKeys(ctx context.Context, c runner, keep []byte) (int, error) {
	return removeOtherClusterKeys(ctx, c, "/root/.ssh/authorized_keys", keep)
}

func removeOtherClusterKeys(ctx context.Context, c runner, path string, keep []byte) (int, error) {
	line := strings.TrimSpace(string(keep))
	if _, err := authorizeKeyCmd(keep); err != nil {
		return 0, err
	}
	if !strings.Contains(line, " kvn-cluster-") {
		return 0, errors.New("the current cluster key line has no kvn-cluster comment")
	}
	cmd := `set -e; f=` + sshx.Quote(path) + `; test -f "$f" || { echo 0; exit 0; }
grep -qxF ` + sshx.Quote(line) + ` "$f" || { echo "current cluster key is not authorized" >&2; exit 1; }
tmp=$(mktemp "$f.XXXXXX")
trap 'rm -f "$tmp"' EXIT
keep=` + sshx.Quote(line) + `
n=$(awk -v keep="$keep" '$0 != keep && $NF ~ /^kvn-cluster-/' "$f" | wc -l)
awk -v keep="$keep" '$0 == keep || $NF !~ /^kvn-cluster-/' "$f" > "$tmp"
chmod 600 "$tmp"; mv -f "$tmp" "$f"
echo $n`
	out, err := c.Run(ctx, cmd, nil)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

// UnauthorizeKey removes one line (the cluster key Login installed) from
// root's authorized_keys, e.g. after a refused recovery.
func UnauthorizeKey(ctx context.Context, c runner, line []byte) error {
	return unauthorizeKey(ctx, c, "/root/.ssh/authorized_keys", line)
}

func unauthorizeKey(ctx context.Context, c runner, path string, line []byte) error {
	l := strings.TrimSpace(string(line))
	if _, err := authorizeKeyCmd(line); err != nil {
		return err
	}
	_, err := c.Run(ctx, `set -e; f=`+sshx.Quote(path)+`; test -f "$f" || exit 0
tmp=$(mktemp "$f.XXXXXX"); trap 'rm -f "$tmp"' EXIT
grep -vxF `+sshx.Quote(l)+` "$f" > "$tmp" || true
chmod 600 "$tmp"; mv -f "$tmp" "$f"`, nil)
	return err
}
