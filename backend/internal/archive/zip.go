package archive

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
)

// zip validates the whole central directory before writing anything, then
// extracts. Sizes declared in the directory are only used to fail early:
// the copy counts real bytes, and archive/zip checks sizes and CRCs.
func (x *extractor) zip(r io.ReaderAt, size int64) error {
	// archive/zip loads the whole central directory into memory: count its
	// entries first, so millions of tiny entries are a rejection rather
	// than an out-of-memory kill.
	if n := countZipEntries(r, size, x.lim.MaxEntries); n > x.lim.MaxEntries {
		return reject(ReasonTooManyFiles, "more than %d entries in the central directory", x.lim.MaxEntries)
	}
	zr, err := zip.NewReader(r, size)
	// ErrInsecurePath still returns a usable reader: names are checked here.
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return reject(ReasonUnsupported, "open zip: %v", err)
	}
	if len(zr.File) > x.lim.MaxEntries {
		return reject(ReasonTooManyFiles, "%d entries, more than %d", len(zr.File), x.lim.MaxEntries)
	}

	type planned struct {
		f     *zip.File
		name  string
		isDir bool
	}
	plan := make([]planned, 0, len(zr.File))
	var declared uint64
	for _, f := range zr.File {
		if err := x.entry(); err != nil {
			return err
		}
		name, isDir, err := cleanName(f.Name, x.lim)
		if err != nil {
			return err
		}
		mode := f.Mode()
		isDir = isDir || mode.IsDir()
		if err := x.names.add(name, isDir); err != nil {
			return err
		}
		if f.Flags&0x1 != 0 {
			return reject(ReasonUnsupported, "encrypted entry %q", f.Name)
		}
		switch {
		case isDir:
		case mode&fs.ModeSymlink != 0:
			x.res.Skipped.Symlinks++
			continue
		case !mode.IsRegular():
			x.res.Skipped.Special++
			continue
		case name == "":
			return reject(ReasonUnsafePaths, "file entry without a name: %q", f.Name)
		case f.Method != zip.Store && f.Method != zip.Deflate:
			return reject(ReasonUnsupported, "compression method %d in %q", f.Method, f.Name)
		default:
			declared += f.UncompressedSize64
			if declared > uint64(x.lim.MaxBytes) { //nolint:gosec // MaxBytes is positive (validated)
				return reject(ReasonTooLarge, "declared content exceeds %d bytes", x.lim.MaxBytes)
			}
		}
		plan = append(plan, planned{f: f, name: name, isDir: isDir})
	}

	for _, p := range plan {
		if err := x.ctx.Err(); err != nil {
			return err
		}
		if p.isDir {
			if err := x.mkdir(p.name); err != nil {
				return err
			}
			continue
		}
		rc, err := p.f.Open()
		if err != nil {
			return reject(ReasonUnsupported, "open entry %q: %v", p.f.Name, err)
		}
		err = x.writeFile(p.name, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Zip record signatures and sizes (APPNOTE.TXT).
const (
	sigDirectoryHeader  = 0x02014b50
	sigDirectoryEnd     = 0x06054b50
	sigZip64End         = 0x06064b50
	sigZip64Locator     = 0x07064b50
	directoryHeaderLen  = 46
	directoryEndLen     = 22
	zip64EndLen         = 56
	zip64LocatorLen     = 20
	maxZipCommentLength = 0xffff
)

// countZipEntries counts the central directory headers of a zip without
// keeping them, stopping once it passes limit. It reads the headers from
// every place a reader may start the directory (the recorded offset, and
// the end of the directory minus its size, which is where archive/zip
// starts when data was prepended), and returns the largest count. Archives
// it cannot make sense of count as zero: archive/zip then rejects them.
func countZipEntries(r io.ReaderAt, size int64, limit int) int {
	tailLen := min(size, maxZipCommentLength+directoryEndLen)
	tail := make([]byte, tailLen)
	if _, err := r.ReadAt(tail, size-tailLen); err != nil && !errors.Is(err, io.EOF) {
		return 0
	}
	end := -1
	for i := len(tail) - directoryEndLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) == sigDirectoryEnd &&
			i+directoryEndLen+int(binary.LittleEndian.Uint16(tail[i+20:])) <= len(tail) {
			end = i
			break
		}
	}
	if end < 0 {
		return 0
	}
	endOffset := size - tailLen + int64(end)
	records := binary.LittleEndian.Uint16(tail[end+10:])
	dirSize := uint64(binary.LittleEndian.Uint32(tail[end+12:]))
	dirOffset := uint64(binary.LittleEndian.Uint32(tail[end+16:]))
	dirEnd := endOffset
	if records == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		if z64, ok := readZip64End(r, endOffset); ok {
			dirSize = binary.LittleEndian.Uint64(z64[40:])
			dirOffset = binary.LittleEndian.Uint64(z64[48:])
			dirEnd = int64(binary.LittleEndian.Uint64(z64[0:8])) //nolint:gosec // offset, checked by readZip64End
		}
	}

	count := 0
	starts := []uint64{dirOffset}
	if dirSize <= uint64(dirEnd) { //nolint:gosec // dirEnd is a non-negative offset
		starts = append(starts, uint64(dirEnd)-dirSize) //nolint:gosec // same
	}
	for _, start := range starts {
		if start < uint64(size) { //nolint:gosec // size is positive
			count = max(count, countHeaders(r, size, int64(start), limit)) //nolint:gosec // below size
		}
	}
	return count
}

// readZip64End returns the zip64 end-of-directory record, with its offset
// in place of its signature and size fields (bytes 0-7).
func readZip64End(r io.ReaderAt, endOffset int64) ([]byte, bool) {
	if endOffset < zip64LocatorLen {
		return nil, false
	}
	loc := make([]byte, zip64LocatorLen)
	if _, err := r.ReadAt(loc, endOffset-zip64LocatorLen); err != nil {
		return nil, false
	}
	if binary.LittleEndian.Uint32(loc) != sigZip64Locator {
		return nil, false
	}
	off := binary.LittleEndian.Uint64(loc[8:])
	if off > uint64(endOffset) { //nolint:gosec // endOffset is non-negative
		return nil, false
	}
	rec := make([]byte, zip64EndLen)
	if _, err := r.ReadAt(rec, int64(off)); err != nil { //nolint:gosec // below endOffset
		return nil, false
	}
	if binary.LittleEndian.Uint32(rec) != sigZip64End {
		return nil, false
	}
	binary.LittleEndian.PutUint64(rec[0:8], off)
	return rec, true
}

// countHeaders walks consecutive central directory headers from start.
func countHeaders(r io.ReaderAt, size, start int64, limit int) int {
	hdr := make([]byte, directoryHeaderLen)
	count := 0
	for pos := start; pos+directoryHeaderLen <= size && count <= limit; count++ {
		if _, err := r.ReadAt(hdr, pos); err != nil || binary.LittleEndian.Uint32(hdr) != sigDirectoryHeader {
			break
		}
		pos += directoryHeaderLen + int64(binary.LittleEndian.Uint16(hdr[28:])) +
			int64(binary.LittleEndian.Uint16(hdr[30:])) + int64(binary.LittleEndian.Uint16(hdr[32:]))
	}
	return count
}
