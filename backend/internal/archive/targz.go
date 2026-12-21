package archive

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"io"
)

// tarGz extracts in one streaming pass, checking each entry before it is
// written. A rejection part-way through removes what was written (Extract).
func (x *extractor) tarGz(r io.Reader) error {
	gz, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return reject(ReasonUnsupported, "open gzip: %v", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		// ErrInsecurePath comes with a valid header: names are checked here.
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return reject(ReasonUnsupported, "read tar header: %v", err)
		}
		if err := x.entry(); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue // PAX defaults for the following entries, not a file
		}
		name, isDir, err := cleanName(hdr.Name, x.lim)
		if err != nil {
			return err
		}
		isDir = isDir || hdr.Typeflag == tar.TypeDir
		if err := x.names.add(name, isDir); err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = x.mkdir(name)
		case tar.TypeReg, tar.TypeRegA, tar.TypeCont, tar.TypeGNUSparse: //nolint:staticcheck // TypeRegA still appears in old archives
			if isDir || name == "" {
				return reject(ReasonUnsafePaths, "file entry with a directory name: %q", hdr.Name)
			}
			err = x.writeFile(name, tr)
		case tar.TypeSymlink:
			x.res.Skipped.Symlinks++
		case tar.TypeLink:
			x.res.Skipped.Hardlinks++
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			x.res.Skipped.Special++
		default:
			return reject(ReasonUnsupported, "entry type %q in %q", hdr.Typeflag, hdr.Name)
		}
		if err != nil {
			return err
		}
	}
	return x.trailer(gz)
}

// trailer checks what follows the end-of-archive marker: tar writers pad
// with zero blocks, anything else means a corrupt or doctored archive.
// Reading to the end also makes gzip verify its checksum.
func (x *extractor) trailer(gz io.Reader) error {
	budget := x.lim.MaxBytes - x.res.Bytes
	buf := make([]byte, 32*1024)
	var read int64
	for {
		if err := x.ctx.Err(); err != nil {
			return err
		}
		n, err := gz.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return reject(ReasonUnsupported, "data after the end of the tar archive")
			}
		}
		read += int64(n)
		if read > budget {
			return reject(ReasonTooLarge, "extracted content exceeds %d bytes", x.lim.MaxBytes)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return reject(ReasonUnsupported, "read gzip: %v", err)
		}
	}
}
