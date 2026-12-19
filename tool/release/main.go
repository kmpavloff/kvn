// Command release is the Go half of tool/release.sh: deterministic CLI
// archives, the release manifest and checksums (package kvn/internal/release).
//
//	go run ./tool/release versioncode VERSION
//	go run ./tool/release pack -o OUT.tar.gz|OUT.zip -dir NAME -mtime UNIX [-x] FILE[=NAME]...
//	go run ./tool/release manifest -dir DIR -version V -date YYYY-MM-DD -commit HASH [-draft] [-signer NAME=SHA256]...
//	go run ./tool/release verify DIR
//
// pack: FILE=NAME stores FILE under NAME; files given after -x are
// executable (mode 0755), the others 0644.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kvn/internal/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: release versioncode|pack|manifest|verify ...")
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "versioncode":
		if len(args) != 1 {
			return fmt.Errorf("usage: release versioncode VERSION")
		}
		n, err := release.VersionCode(args[0])
		if err != nil {
			return err
		}
		fmt.Println(n)
		return nil
	case "pack":
		return pack(args)
	case "manifest":
		return manifest(args)
	case "verify":
		if len(args) != 1 {
			return fmt.Errorf("usage: release verify DIR")
		}
		m, err := release.Load(args[0], true)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %d files, sizes and SHA-256 match\n", m.Version, len(m.Files))
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func pack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	out := fs.String("o", "", "archive to write (.tar.gz or .zip)")
	dir := fs.String("dir", "", "top directory inside the archive")
	mtime := fs.Int64("mtime", 0, "time of every entry (Unix seconds)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *dir == "" || *mtime <= 0 {
		return fmt.Errorf("pack: -o, -dir and -mtime are required")
	}
	var files []release.PackFile
	exec := false
	for _, a := range fs.Args() {
		if a == "-x" {
			exec = true
			continue
		}
		src, name, ok := strings.Cut(a, "=")
		if !ok {
			name = filepath.Base(src)
		}
		files = append(files, release.PackFile{Src: src, Name: name, Exec: exec})
	}
	if len(files) == 0 {
		return fmt.Errorf("pack: no files")
	}
	return release.Pack(*out, *dir, files, time.Unix(*mtime, 0))
}

func manifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	dir := fs.String("dir", "", "release directory")
	ver := fs.String("version", "", "release version")
	date := fs.String("date", "", "release date, YYYY-MM-DD")
	commit := fs.String("commit", "", "git commit")
	draft := fs.Bool("draft", false, "mark the release as a draft (not for publishing)")
	var signers multi
	fs.Var(&signers, "signer", "NAME=SHA256 of a file's signing certificate (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("manifest: unexpected arguments %v", fs.Args())
	}
	sig := map[string]string{}
	for _, s := range signers {
		name, sum, ok := strings.Cut(s, "=")
		if !ok {
			return fmt.Errorf("manifest: -signer %q is not NAME=SHA256", s)
		}
		sig[name] = sum
	}
	m, err := release.Build(*dir, *ver, *date, *commit, *draft, sig)
	if err != nil {
		return err
	}
	if err := m.Write(*dir); err != nil {
		return err
	}
	for _, f := range m.Files {
		fmt.Printf("%s  %10d  %s\n", f.SHA256, f.Size, f.Name)
	}
	return nil
}
