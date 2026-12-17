package provision

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"kvn/internal/sshx"
)

// The lines of root's authorized_keys that kvn owns (docs/ADMINS.md, 4.3):
// the cluster SSH key of an admin home ("kvn-cluster-<cluster ID>") and the
// own SSH key of a second admin device ("kvn-admin-<admin key ID>"). Every
// other line is the hoster's or the owner's and is never touched.

const rootAuthorizedKeys = "/root/.ssh/authorized_keys"

var adminLineComment = regexp.MustCompile(`^kvn-(admin|cluster)-[0-9a-f]{16}$`)

// AdminKeyLine returns the authorized_keys line kvn writes for an Ed25519
// SSH key with a kvn comment ("ssh-ed25519 AAAA... kvn-admin-<id>"); line
// is parsed and rebuilt, so that options, other key types, other comments
// or anything after the key are refused.
func AdminKeyLine(line, comment string) (string, error) {
	if !adminLineComment.MatchString(comment) {
		return "", fmt.Errorf("not a kvn key comment: %q", comment)
	}
	pub, c, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	switch {
	case err != nil:
		return "", fmt.Errorf("not an authorized_keys line: %w", err)
	case len(opts) > 0 || len(rest) > 0:
		return "", errors.New("an SSH key line of an admin has no options and is one line")
	case pub.Type() != ssh.KeyAlgoED25519:
		return "", fmt.Errorf("an SSH key of an admin is ssh-ed25519, not %s", pub.Type())
	case c != comment:
		return "", fmt.Errorf("SSH key comment %q, expected %q", c, comment)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment, nil
}

// checkAdminLine accepts only a line AdminKeyLine would write.
func checkAdminLine(line string) error {
	f := strings.Fields(line)
	if len(f) != 3 {
		return fmt.Errorf("bad admin key line")
	}
	want, err := AdminKeyLine(line, f[2])
	if err != nil {
		return err
	}
	if want != line {
		return errors.New("admin key line is not in kvn's form")
	}
	return nil
}

// SyncAdminKeys makes root's authorized_keys hold exactly the admin SSH
// keys of admins (lines from AdminKeyLine) among kvn's "kvn-admin-*" lines:
// the missing ones are appended, the other "kvn-admin-*" lines removed.
// current is the line of the key this connection logged in with: the
// command refuses to run if it is not in the file and never removes it.
// "kvn-cluster-*" lines and lines that are not kvn's stay as they are,
// unless they are among admins (then added if missing). The file is
// replaced atomically, only if something changed. It returns how many
// lines were added and removed.
func SyncAdminKeys(ctx context.Context, c runner, current []byte, admins []string) (added, removed int, err error) {
	return reconcileKeys(ctx, c, rootAuthorizedKeys, current, admins, false)
}

// RemoveOtherClusterKeys deletes from root's authorized_keys every kvn
// cluster SSH key ("kvn-cluster-...") except keep, the current
// authorized_keys line, and every admin device key ("kvn-admin-...") not
// among admins (lines from AdminKeyLine; none in a new cluster). A node
// belongs to one kvn cluster, so these are keys of earlier admin homes,
// e.g. the lost one, and of admin devices of the old cluster (root
// recovery, docs/ADMINS.md 5.2). It returns how many lines were removed.
// Other keys are left alone.
func RemoveOtherClusterKeys(ctx context.Context, c runner, keep []byte, admins []string) (int, error) {
	return removeOtherClusterKeys(ctx, c, rootAuthorizedKeys, keep, admins)
}

func removeOtherClusterKeys(ctx context.Context, c runner, path string, keep []byte, admins []string) (int, error) {
	if !strings.Contains(strings.TrimSpace(string(keep)), " kvn-cluster-") {
		return 0, errors.New("the current cluster key line has no kvn-cluster comment")
	}
	_, removed, err := reconcileKeys(ctx, c, path, keep, admins, true)
	return removed, err
}

// reconcileKeys is SyncAdminKeys on the file at path; otherClusters also
// removes the "kvn-cluster-*" lines other than current and admins.
func reconcileKeys(ctx context.Context, c runner, path string, current []byte, admins []string, otherClusters bool) (added, removed int, err error) {
	cur := strings.TrimSpace(string(current))
	if _, err := authorizeKeyCmd(current); err != nil {
		return 0, 0, err
	}
	if strings.Contains(cur, `\`) {
		return 0, 0, errors.New("bad authorized key line")
	}
	for _, l := range admins {
		if err := checkAdminLine(l); err != nil {
			return 0, 0, err
		}
	}
	others := "0"
	if otherClusters {
		others = "1"
	}
	// awk -v turns "\n" into a newline; the lines hold no backslash (base64
	// and the kvn comment), so nothing else is changed.
	want := strings.Join(admins, `\n`)
	cmd := `set -e; umask 077; f=` + sshx.Quote(path) + `; d=$(dirname "$f")
mkdir -p "$d"; chmod 700 "$d"; touch "$f"; chmod 600 "$f"
cur=` + sshx.Quote(cur) + `
grep -qxF -e "$cur" "$f" || { echo "the key of this login is not in authorized_keys; nothing changed" >&2; exit 1; }
tmp=$(mktemp "$f.XXXXXX")
trap 'rm -f "$tmp"' EXIT
res=$(awk -v cur="$cur" -v want=` + sshx.Quote(want) + ` -v others=` + others + ` -v out="$tmp" '
BEGIN { n = split(want, w, "\n"); for (i = 1; i <= n; i++) if (w[i] != "") ok[w[i]] = 1; added = 0; removed = 0 }
{
	if ($0 != cur && !($0 in ok) && ($NF ~ /^kvn-admin-/ || others == 1 && $NF ~ /^kvn-cluster-/)) { removed++; next }
	if ($0 in ok) seen[$0] = 1
	print > out
}
END {
	for (i = 1; i <= n; i++) if (w[i] != "" && !(w[i] in seen)) { print w[i] > out; seen[w[i]] = 1; added++ }
	close(out)
	printf "%d %d\n", added, removed
}' "$f")
grep -qxF -e "$cur" "$tmp" || { echo "refusing to remove the key of this login; nothing changed" >&2; exit 1; }
case "$res" in "0 0") ;; *) chmod 600 "$tmp"; mv -f "$tmp" "$f" ;; esac
echo "$res"`
	out, err := c.Run(ctx, cmd, nil)
	var ee *sshx.ExitError
	if errors.As(err, &ee) {
		// The command is long and says nothing; its last line says why.
		return 0, 0, fmt.Errorf("authorized_keys: %s", lastLine(ee.Stderr))
	}
	if err != nil {
		return 0, 0, err
	}
	f := strings.Fields(out)
	if len(f) != 2 {
		return 0, 0, fmt.Errorf("authorized_keys: unexpected output %q", strings.TrimSpace(out))
	}
	if added, err = strconv.Atoi(f[0]); err == nil {
		removed, err = strconv.Atoi(f[1])
	}
	return added, removed, err
}
