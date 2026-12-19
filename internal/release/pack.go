package release

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"
)

// PackFile is one file put into an archive.
type PackFile struct {
	// Src is the file on disk.
	Src string
	// Name is its name inside the archive's top directory.
	Name string
	// Exec marks an executable (mode 0755, else 0644).
	Exec bool
}

// Pack writes a .tar.gz or .zip archive (by the extension of out) with
// the files under the directory prefix. The archive depends only on the
// files' contents, names and modes and on mtime: entries are in the given
// order, owned by 0:0 without user names, all with the same time, and the
// gzip header carries no name or time.
func Pack(out, prefix string, files []PackFile, mtime time.Time) error {
	if prefix == "" || strings.ContainsAny(prefix, `/\`) {
		return fmt.Errorf("release: bad archive directory %q", prefix)
	}
	mtime = mtime.UTC().Truncate(time.Second)
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	switch {
	case strings.HasSuffix(out, ".tar.gz"):
		err = packTarGz(f, prefix, files, mtime)
	case strings.HasSuffix(out, ".zip"):
		err = packZip(f, prefix, files, mtime)
	default:
		err = fmt.Errorf("release: %s: archive must be .tar.gz or .zip", out)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(out)
	}
	return err
}

func mode(pf PackFile) int64 {
	if pf.Exec {
		return 0o755
	}
	return 0o644
}

func checkName(pf PackFile) error {
	if pf.Name == "" || pf.Name != path.Base(pf.Name) || strings.ContainsAny(pf.Name, `\`) || pf.Name == "." || pf.Name == ".." {
		return fmt.Errorf("release: bad archive entry name %q", pf.Name)
	}
	return nil
}

func packTarGz(w io.Writer, prefix string, files []PackFile, mtime time.Time) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	// gzip.Header zero values: no name, no comment, ModTime zero (written
	// as 0); OS is set to "unknown" so the header does not depend on the
	// building machine.
	gz.OS = 255
	tw := tar.NewWriter(gz)
	hdr := func(name string, typ byte, mode, size int64) *tar.Header {
		// Uid, Gid 0 and no user or group names.
		return &tar.Header{Name: name, Typeflag: typ, Mode: mode, Size: size, ModTime: mtime, Format: tar.FormatPAX}
	}
	if err := tw.WriteHeader(hdr(prefix+"/", tar.TypeDir, 0o755, 0)); err != nil {
		return err
	}
	for _, pf := range files {
		if err := checkName(pf); err != nil {
			return err
		}
		if err := func() error {
			src, err := os.Open(pf.Src)
			if err != nil {
				return err
			}
			defer src.Close()
			st, err := src.Stat()
			if err != nil {
				return err
			}
			if err := tw.WriteHeader(hdr(prefix+"/"+pf.Name, tar.TypeReg, mode(pf), st.Size())); err != nil {
				return err
			}
			_, err = io.Copy(tw, src)
			return err
		}(); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func packZip(w io.Writer, prefix string, files []PackFile, mtime time.Time) error {
	zw := zip.NewWriter(w)
	dir := &zip.FileHeader{Name: prefix + "/", Method: zip.Store, Modified: mtime}
	dir.SetMode(os.ModeDir | 0o755)
	if _, err := zw.CreateHeader(dir); err != nil {
		return err
	}
	for _, pf := range files {
		if err := checkName(pf); err != nil {
			return err
		}
		if err := func() error {
			src, err := os.Open(pf.Src)
			if err != nil {
				return err
			}
			defer src.Close()
			h := &zip.FileHeader{Name: prefix + "/" + pf.Name, Method: zip.Deflate, Modified: mtime}
			h.SetMode(os.FileMode(mode(pf)))
			dst, err := zw.CreateHeader(h)
			if err != nil {
				return err
			}
			_, err = io.Copy(dst, src)
			return err
		}(); err != nil {
			return err
		}
	}
	return zw.Close()
}
