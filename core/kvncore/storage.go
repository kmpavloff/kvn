package kvncore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"kvn/core/client"
	"kvn/internal/admin"
	"kvn/internal/secret"
)

// The app's storage (docs/M2.md, section 5). Everything in base_dir that
// holds credentials or the cluster's data is sealed with the platform's
// storage key (package kvn/internal/secret): the private keys since M2.3,
// the data files (admin records, servers, configuration, recovery state;
// the client's state with its records and VLESS credentials) since
// storage format 2.
//
// storage.check, sealed, holds the format: it proves the key at Open and
// tells which layout the files are in. Each step from one format to the
// next is finished, its directories flushed, and only then the next
// format is written to storage.check; an interrupted step is done again
// at the next Open (each step is safe to repeat).
//
//   - Format 1 has plain data files; migrateData seals them in place
//     (format 2). In format 2 and later a plain data file is damage
//     (storage_corrupt), never accepted: a file planted in the clear (say,
//     a state file with another root key) must not be trusted.
//   - Format 2 has one client access (client/state.json, client/device.key)
//     and one admin home (admin/). Format 3 keeps several of each (issue
//     #17): client/accesses.json with client/<id>/ per access
//     (client.MigrateSingle), admins/networks.json with admins/<id>/ per
//     managed network (migrateAdminHome). The step moves the existing
//     ones by renaming, without rewriting a byte, after writing the index
//     that names them.

const checkFile = "storage.check"

// checkPrefix starts every format's check value; the format number
// follows.
const checkPrefix = "kvn storage key check v"

const (
	formatKeysSealed = 1 // private keys sealed, data files plain
	formatDataSealed = 2 // data files sealed too
	formatLists      = 3 // several client accesses and managed networks
)

// storageFormat is the format this core writes.
const storageFormat = formatLists

func checkValue(format int) []byte { return fmt.Appendf(nil, "%s%d", checkPrefix, format) }

// legacyDataFiles are the data files of format 1 to seal (in the format 2
// layout), relative to base_dir. Their base names are unique among the
// sealed files (the name is authenticated).
func legacyDataFiles() []string {
	out := []string{filepath.Join("client", client.StateFile)}
	for _, n := range admin.DataFiles {
		out = append(out, filepath.Join("admin", n))
	}
	return out
}

// migrateHook, if set (tests), runs before each step of a migration (a
// data file sealed, an index written, a file or directory moved) with its
// name; an error stops the migration there, as a crash would.
var migrateHook func(rel string) error

// openStorage checks the storage key against storage.check (creating it
// in an empty directory) and brings the storage to the current format.
func openStorage(baseDir string, sealed *secret.Sealed) error {
	check := filepath.Join(baseDir, checkFile)
	v, err := sealed.Read(check)
	format := 0
	switch {
	case errors.Is(err, os.ErrNotExist):
		// A new directory, or one of a version before storage.check
		// (none was released): whatever data files are there are plain.
		format = formatKeysSealed
	case errors.Is(err, secret.ErrDecrypt), errors.Is(err, secret.ErrNotSealed):
		return openErr(CodeWrongStorageKey, "the storage key does not open this app's data")
	case err != nil:
		return openErr(CodeStorage, err.Error())
	default:
		// The value opened with this key, so the key is right; only the
		// format can be unknown.
		format, err = strconv.Atoi(strings.TrimPrefix(string(v), checkPrefix))
		if err != nil || !strings.HasPrefix(string(v), checkPrefix) {
			return openErr(CodeStorage, "unknown storage format")
		}
	}
	switch {
	case format == storageFormat:
		return nil
	case format > storageFormat:
		return openErr(CodeStorage, fmt.Sprintf("the app's data is in storage format %d, written by a newer version of the app (this one knows %d)", format, storageFormat))
	case format < formatKeysSealed:
		return openErr(CodeStorage, fmt.Sprintf("unknown storage format %d", format))
	}
	if format == formatKeysSealed {
		if err := migrateData(baseDir, sealed); err != nil {
			return err
		}
		if err := writeFormat(baseDir, sealed, formatDataSealed); err != nil {
			return err
		}
		format = formatDataSealed
	}
	if format == formatDataSealed {
		if err := migrateLists(baseDir, sealed); err != nil {
			return err
		}
		if err := writeFormat(baseDir, sealed, formatLists); err != nil {
			return err
		}
	}
	return nil
}

func writeFormat(baseDir string, sealed *secret.Sealed, format int) error {
	if err := sealed.Write(filepath.Join(baseDir, checkFile), checkValue(format)); err != nil {
		return openErr(CodeStorage, err.Error())
	}
	return secretSyncDir(baseDir)
}

// migrateData seals the plain data files (format 1 to 2). Each file is
// replaced atomically and read back; the directories are flushed before
// the caller records the new format, so the format never says "sealed"
// while a plain file could come back after a crash. A plain file that is
// not JSON (damaged before) is left as it is and reads as damaged later.
func migrateData(baseDir string, sealed *secret.Sealed) error {
	dirs := map[string]bool{}
	for _, rel := range legacyDataFiles() {
		if err := hook(rel); err != nil {
			return openErr(CodeStorage, err.Error())
		}
		did, err := secret.SealFile(sealed, filepath.Join(baseDir, rel), json.Valid)
		if err != nil {
			return openErr(CodeStorage, "sealing "+filepath.Base(rel)+": "+err.Error())
		}
		if did {
			dirs[filepath.Dir(rel)] = true
		}
	}
	for d := range dirs {
		if err := secret.SyncDir(filepath.Join(baseDir, d)); err != nil {
			return openErr(CodeStorage, err.Error())
		}
	}
	return nil
}

// migrateLists moves the one client access and the one admin home of
// format 2 into the lists of format 3.
func migrateLists(baseDir string, sealed *secret.Sealed) error {
	err := client.MigrateSingle(filepath.Join(baseDir, "client"), sealed, func(name string) error {
		return hook(filepath.Join("client", name))
	})
	if err == nil {
		err = migrateAdminHome(baseDir, sealed)
	}
	if err != nil {
		return openErr(CodeStorage, "moving the app's data to storage format 3: "+err.Error())
	}
	return nil
}

func secretSyncDir(dir string) error {
	if err := secret.SyncDir(dir); err != nil {
		return openErr(CodeStorage, err.Error())
	}
	return nil
}
