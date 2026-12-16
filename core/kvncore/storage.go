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
// tells whether the data files are sealed yet. Format 1 has plain data
// files; Open seals them (migrateData) and only then writes format 2. A
// crash in between leaves format 1, some files sealed and some plain;
// the next Open finishes the work. In format 2 a plain data file is
// damage (storage_corrupt), never accepted: a file planted in the clear
// (say, a state file with another root key) must not be trusted.

const checkFile = "storage.check"

// checkPrefix starts every format's check value; the format number
// follows.
const checkPrefix = "kvn storage key check v"

const (
	formatKeysSealed = 1 // private keys sealed, data files plain
	formatDataSealed = 2 // data files sealed too
)

// storageFormat is the format this core writes.
const storageFormat = formatDataSealed

func checkValue(format int) []byte { return fmt.Appendf(nil, "%s%d", checkPrefix, format) }

// dataFiles are the data files to seal, relative to base_dir. Their base
// names are unique among the sealed files (the name is authenticated).
func dataFiles() []string {
	out := []string{filepath.Join("client", client.StateFile)}
	for _, n := range admin.DataFiles {
		out = append(out, filepath.Join("admin", n))
	}
	return out
}

// migrateHook, if set (tests), runs before each data file is sealed; an
// error stops the migration there, as a crash would.
var migrateHook func(rel string) error

// openStorage checks the storage key against storage.check (creating it
// in an empty directory) and brings the storage to the current format.
func openStorage(baseDir string, sealed *secret.Sealed) error {
	check := filepath.Join(baseDir, checkFile)
	v, err := sealed.Read(check)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// A new directory, or one of a version before storage.check
		// (none was released): seal whatever data files are there.
		if err := migrateData(baseDir, sealed); err != nil {
			return err
		}
		if err := sealed.Write(check, checkValue(storageFormat)); err != nil {
			return openErr(CodeStorage, err.Error())
		}
		return nil
	case errors.Is(err, secret.ErrDecrypt), errors.Is(err, secret.ErrNotSealed):
		return openErr(CodeWrongStorageKey, "the storage key does not open this app's data")
	case err != nil:
		return openErr(CodeStorage, err.Error())
	}
	// The value opened with this key, so the key is right; only the
	// format can be unknown.
	format, err := strconv.Atoi(strings.TrimPrefix(string(v), checkPrefix))
	if err != nil || !strings.HasPrefix(string(v), checkPrefix) {
		return openErr(CodeStorage, "unknown storage format")
	}
	switch {
	case format == storageFormat:
		return nil
	case format > storageFormat:
		return openErr(CodeStorage, fmt.Sprintf("the app's data is in storage format %d, written by a newer version of the app (this one knows %d)", format, storageFormat))
	case format < formatKeysSealed:
		return openErr(CodeStorage, fmt.Sprintf("unknown storage format %d", format))
	}
	if err := migrateData(baseDir, sealed); err != nil {
		return err
	}
	if err := sealed.Write(check, checkValue(storageFormat)); err != nil {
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
	for _, rel := range dataFiles() {
		if migrateHook != nil {
			if err := migrateHook(rel); err != nil {
				return openErr(CodeStorage, err.Error())
			}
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

func secretSyncDir(dir string) error {
	if err := secret.SyncDir(dir); err != nil {
		return openErr(CodeStorage, err.Error())
	}
	return nil
}
