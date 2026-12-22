package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var testLimits = Limits{MaxBytes: 1 << 20, MaxEntries: 100, MaxPathBytes: 1024, MaxDepth: 64}

// Archive builders. Every test archive is built here, so no binary
// fixtures are committed.

type zipEntry struct {
	name    string
	body    []byte
	mode    fs.FileMode // zero: regular 0644
	flags   uint16
	method  uint16 // only with raw
	raw     bool   // write body as already-compressed data
	rawSize uint64 // declared uncompressed size for raw entries
}

func buildZip(t testing.TB, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Flags: e.flags}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		if e.raw {
			h.Method = e.method
			h.CompressedSize64 = uint64(len(e.body))
			h.UncompressedSize64 = e.rawSize
			h.CRC32 = crc32.ChecksumIEEE(e.body)
			w, err := zw.CreateRaw(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(e.body); err != nil {
				t.Fatal(err)
			}
			continue
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTarGz(t testing.TB, trailer []byte, headers ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		body := []byte(h.Linkname) // regular files: body travels in Linkname
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
			h.Linkname = ""
		}
		if h.Mode == 0 && h.Typeflag != tar.TypeXGlobalHeader {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := gz.Write(trailer); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func file(name, body string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeReg, Linkname: body}
}

func dir(name string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755}
}

func gzipBytes(t testing.TB, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// run extracts data into an empty dest inside its own parent directory and
// checks the invariants that hold whatever the outcome.
func run(t testing.TB, data []byte, format Format, lim Limits) (Result, string, error) {
	t.Helper()
	return runCtx(context.Background(), t, data, format, lim)
}

func runCtx(ctx context.Context, t testing.TB, data []byte, format Format, lim Limits) (Result, string, error) {
	t.Helper()
	parent := t.TempDir()
	destDir := filepath.Join(parent, "dest")
	if err := os.Mkdir(destDir, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	res, err := Extract(ctx, bytes.NewReader(data), int64(len(data)), format, root, lim)
	checkInvariants(t, parent, destDir, lim, err != nil)
	return res, destDir, err
}

func checkInvariants(t testing.TB, parent, destDir string, lim Limits, failed bool) {
	t.Helper()
	top, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 || top[0].Name() != "dest" {
		t.Fatalf("something was written outside the destination: %v", top)
	}
	var total int64
	var entries int
	err = filepath.WalkDir(destDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == destDir {
			return nil
		}
		entries++
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			t.Errorf("symlink created: %s", p)
		case info.Mode().IsRegular():
			if info.Mode().Perm() != fileMode {
				t.Errorf("file %s has mode %v, want %v", p, info.Mode().Perm(), fileMode)
			}
			total += info.Size()
		case info.IsDir():
		default:
			t.Errorf("special file created: %s (%v)", p, info.Mode())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if total > lim.MaxBytes {
		t.Errorf("wrote %d bytes, limit %d", total, lim.MaxBytes)
	}
	if entries > lim.MaxEntries {
		t.Errorf("wrote %d entries, limit %d", entries, lim.MaxEntries)
	}
	if failed && entries != 0 {
		t.Errorf("rejected archive left %d entries behind", entries)
	}
}

func wantReason(t *testing.T, err error, want Reason) {
	t.Helper()
	var rej *RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("want rejection %q, got %v", want, err)
	}
	if rej.Reason != want {
		t.Fatalf("want rejection %q, got %q (%s)", want, rej.Reason, rej.Detail)
	}
}

func readFile(t *testing.T, destDir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(destDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDetect(t *testing.T) {
	cases := []struct {
		header []byte
		want   Format
		ok     bool
	}{
		{[]byte("PK\x03\x04"), FormatZip, true},
		{[]byte("PK\x05\x06"), FormatZip, true},
		{[]byte("PK\x07\x08"), "", false}, // spanned zip
		{[]byte{0x1f, 0x8b, 8, 0}, FormatTarGz, true},
		{[]byte("ustar"), "", false},
		{[]byte("BZh9"), "", false},
		{[]byte("P"), "", false},
		{nil, "", false},
	}
	for _, c := range cases {
		got, ok := Detect(c.header)
		if got != c.want || ok != c.ok {
			t.Errorf("Detect(%q) = %q, %v; want %q, %v", c.header, got, ok, c.want, c.ok)
		}
	}
}

func TestExtractZip(t *testing.T) {
	data := buildZip(t,
		zipEntry{name: "src/"},
		zipEntry{name: "src/main.go", body: []byte("package main\n")},
		zipEntry{name: "./README.md", body: []byte("hello")},
		zipEntry{name: "bin/run.sh", body: []byte("#!/bin/sh\n"), mode: 0o4755},
		zipEntry{name: "vendor/inner.zip", body: buildZip(t, zipEntry{name: "x", body: []byte("x")})},
		zipEntry{name: "link", body: []byte("/etc/passwd"), mode: fs.ModeSymlink | 0o777},
		zipEntry{name: "pipe", mode: fs.ModeNamedPipe | 0o644},
	)
	res, destDir, err := run(t, data, FormatZip, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, destDir, "src/main.go"); got != "package main\n" {
		t.Errorf("src/main.go = %q", got)
	}
	if got := readFile(t, destDir, "README.md"); got != "hello" {
		t.Errorf("README.md = %q", got)
	}
	// setuid and executable bits are dropped (checkInvariants checks 0444).
	if _, err := os.Stat(filepath.Join(destDir, "bin/run.sh")); err != nil {
		t.Error(err)
	}
	// Nested archives are kept as files, not extracted.
	if _, err := zip.NewReader(bytes.NewReader([]byte(readFile(t, destDir, "vendor/inner.zip"))), int64(len(readFile(t, destDir, "vendor/inner.zip")))); err != nil {
		t.Errorf("nested zip not kept as is: %v", err)
	}
	for _, name := range []string{"link", "pipe", "x"} {
		if _, err := os.Lstat(filepath.Join(destDir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s should not exist: %v", name, err)
		}
	}
	want := Result{Files: 4, Dirs: 1, Bytes: res.Bytes, Skipped: Skipped{Symlinks: 1, Special: 1}}
	if res != want {
		t.Errorf("result = %+v, want %+v", res, want)
	}
}

func TestExtractTarGz(t *testing.T) {
	data := buildTarGz(t, nil,
		&tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}},
		dir("./"),
		dir("src/"),
		file("src/main.go", "package main\n"),
		&tar.Header{Name: "src/run.sh", Typeflag: tar.TypeReg, Linkname: "#!/bin/sh\n", Mode: 0o6755, Uid: 0, Gid: 0},
		&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		&tar.Header{Name: "hard", Typeflag: tar.TypeLink, Linkname: "src/main.go"},
		&tar.Header{Name: "null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3},
		&tar.Header{Name: "disk", Typeflag: tar.TypeBlock, Devmajor: 8},
		&tar.Header{Name: "fifo", Typeflag: tar.TypeFifo},
	)
	// Tar writers pad to the record size with zeros: that is accepted.
	data = buildTarGzPadded(t, data)
	res, destDir, err := run(t, data, FormatTarGz, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, destDir, "src/main.go"); got != "package main\n" {
		t.Errorf("src/main.go = %q", got)
	}
	for _, name := range []string{"link", "hard", "null", "disk", "fifo", "pax_global_header"} {
		if _, err := os.Lstat(filepath.Join(destDir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s should not exist: %v", name, err)
		}
	}
	want := Result{Files: 2, Dirs: 1, Bytes: int64(len("package main\n") + len("#!/bin/sh\n")), Skipped: Skipped{Symlinks: 1, Hardlinks: 1, Special: 3}, Root: "src"}
	if res != want {
		t.Errorf("result = %+v, want %+v", res, want)
	}
}

// buildTarGzPadded re-compresses a tar.gz with 10 KiB of zero padding after
// the end-of-archive marker, as tar(1) writes it.
func buildTarGzPadded(t *testing.T, data []byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if _, err := plain.ReadFrom(gz); err != nil {
		t.Fatal(err)
	}
	plain.Write(make([]byte, 10240))
	return gzipBytes(t, plain.Bytes())
}

func TestEmptyArchives(t *testing.T) {
	if res, _, err := run(t, buildZip(t), FormatZip, testLimits); err != nil || res != (Result{}) {
		t.Errorf("empty zip: %+v, %v", res, err)
	}
	if res, _, err := run(t, buildTarGz(t, nil), FormatTarGz, testLimits); err != nil || res != (Result{}) {
		t.Errorf("empty tar.gz: %+v, %v", res, err)
	}
}

func TestUnsafeNames(t *testing.T) {
	long := strings.Repeat("a", 1025)
	deep := strings.Repeat("d/", 64) + "f"
	cases := map[string][]string{
		"parent":            {"../evil"},
		"nested parent":     {"a/../../evil"},
		"inner parent":      {"a/../b"},
		"absolute":          {"/etc/cron.d/evil"},
		"NUL":               {"a\x00b"},
		"newline":           {"a\nb"},
		"escape":            {"a\x1b[31mb"},
		"DEL":               {"a\x7fb"},
		"C1 control":        {"a\u009b31mb"},
		"bidi override":     {"evil\u202egpj.js"},
		"too long":          {long},
		"too deep":          {deep},
		"long component":    {strings.Repeat("c", 256)},
		"duplicate":         {"a.txt", "a.txt"},
		"duplicate cleaned": {"a/b", "a//b"},
		"duplicate dot":     {"a", "./a"},
		"file then child":   {"a", "a/b"},
		"child then file":   {"a/b", "a"},
		"root as file":      {"./"},
	}
	for name, names := range cases {
		t.Run(name, func(t *testing.T) {
			var zes []zipEntry
			var ths []*tar.Header
			for _, n := range names {
				if n == "./" {
					// A file entry whose name is the destination itself.
					zes = append(zes, zipEntry{name: ".", body: []byte("x")})
					ths = append(ths, file(".", "x"))
					continue
				}
				zes = append(zes, zipEntry{name: n, body: []byte("x")})
				ths = append(ths, file(n, "x"))
			}
			_, _, err := run(t, buildZip(t, zes...), FormatZip, testLimits)
			wantReason(t, err, ReasonUnsafePaths)
			if name == "NUL" {
				return // tar cannot carry a NUL in a name: it ends the field
			}
			_, _, err = run(t, buildTarGz(t, nil, ths...), FormatTarGz, testLimits)
			wantReason(t, err, ReasonUnsafePaths)
		})
	}
}

func TestLegacyEncodedNamesAreKept(t *testing.T) {
	// CP437 "año.txt" from an old zip tool: not UTF-8, byte 0xa4 is "ñ".
	// Bytes 0x80-0x9f are letters there, not C1 controls.
	data := buildZip(t, zipEntry{name: "a\xa4o.txt", body: []byte("x")}, zipEntry{name: "\x81ber.txt", body: []byte("y")})
	if res, _, err := run(t, data, FormatZip, testLimits); err != nil || res.Files != 2 {
		t.Errorf("legacy names: %+v, %v", res, err)
	}
}

func TestNameLimitsAreInclusive(t *testing.T) {
	// 1,024 bytes, no component over the 255-byte filesystem limit.
	okLong := strings.Repeat("a", 255) + "/" + strings.Repeat("b", 255) + "/" + strings.Repeat("c", 255) + "/" + strings.Repeat("d", 254) + "/e"
	okDeep := strings.Repeat("d/", 63) + "f"
	data := buildTarGz(t, nil, file(okLong, "x"), file(okDeep, "y"))
	if _, _, err := run(t, data, FormatTarGz, testLimits); err != nil {
		t.Fatalf("names at the limits: %v", err)
	}
}

func TestDuplicateDirectories(t *testing.T) {
	// A directory implied by a file and then listed is fine (zip order).
	ok := buildZip(t, zipEntry{name: "a/b", body: []byte("x")}, zipEntry{name: "a/"})
	if _, _, err := run(t, ok, FormatZip, testLimits); err != nil {
		t.Errorf("implied then explicit directory: %v", err)
	}
	dup := buildTarGz(t, nil, dir("a/"), dir("a/"))
	_, _, err := run(t, dup, FormatTarGz, testLimits)
	wantReason(t, err, ReasonUnsafePaths)
	// A symlink sharing a file's name is still a duplicate.
	link := buildTarGz(t, nil, file("a", "x"), &tar.Header{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "/"})
	_, _, err = run(t, link, FormatTarGz, testLimits)
	wantReason(t, err, ReasonUnsafePaths)
}

func TestSymlinkCannotRedirectWrites(t *testing.T) {
	// Classic two-step escape: a link to "/" followed by a file under it.
	// The link is never created and the file name is flagged as inside it.
	data := buildTarGz(t, nil,
		&tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "/tmp"},
		file("escape/evil", "x"),
	)
	_, _, err := run(t, data, FormatTarGz, testLimits)
	wantReason(t, err, ReasonUnsafePaths)
}

func TestTooManyEntries(t *testing.T) {
	lim := testLimits
	lim.MaxEntries = 3
	var zes []zipEntry
	var ths []*tar.Header
	for _, n := range []string{"a", "b", "c", "d"} {
		zes = append(zes, zipEntry{name: n, body: []byte("x")})
		ths = append(ths, file(n, "x"))
	}
	_, _, err := run(t, buildZip(t, zes...), FormatZip, lim)
	wantReason(t, err, ReasonTooManyFiles)
	_, _, err = run(t, buildTarGz(t, nil, ths...), FormatTarGz, lim)
	wantReason(t, err, ReasonTooManyFiles)
	// Skipped entries count too: they cost work.
	links := []*tar.Header{file("a", "x")}
	for _, n := range []string{"l1", "l2", "l3"} {
		links = append(links, &tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: "a"})
	}
	_, _, err = run(t, buildTarGz(t, nil, links...), FormatTarGz, lim)
	wantReason(t, err, ReasonTooManyFiles)
	// Exactly at the limit is fine.
	if _, _, err := run(t, buildZip(t, zes[:3]...), FormatZip, lim); err != nil {
		t.Errorf("at the limit: %v", err)
	}
}

func TestBombs(t *testing.T) {
	lim := testLimits
	big := make([]byte, 8<<20) // compresses to a few KiB

	t.Run("zip declared", func(t *testing.T) {
		_, _, err := run(t, buildZip(t, zipEntry{name: "zeros", body: big}), FormatZip, lim)
		wantReason(t, err, ReasonTooLarge)
	})
	t.Run("zip many small", func(t *testing.T) {
		var zes []zipEntry
		for i := range 5 {
			zes = append(zes, zipEntry{name: string(rune('a' + i)), body: big[:300<<10]})
		}
		_, _, err := run(t, buildZip(t, zes...), FormatZip, lim)
		wantReason(t, err, ReasonTooLarge)
	})
	t.Run("zip lying size", func(t *testing.T) {
		var deflated bytes.Buffer
		zw := zip.NewWriter(&deflated)
		w, _ := zw.Create("zeros")
		_, _ = w.Write(big)
		_ = zw.Close()
		// Re-wrap the compressed stream with a declared size of 10 bytes.
		zr, err := zip.NewReader(bytes.NewReader(deflated.Bytes()), int64(deflated.Len()))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := zr.File[0].OpenRaw()
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(raw)
		data := buildZip(t, zipEntry{name: "zeros", body: body.Bytes(), raw: true, method: zip.Deflate, rawSize: 10})
		_, _, err = run(t, data, FormatZip, lim)
		var rej *RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("want a rejection, got %v", err)
		}
	})
	t.Run("tar.gz", func(t *testing.T) {
		_, _, err := run(t, buildTarGz(t, nil, file("zeros", string(big))), FormatTarGz, lim)
		wantReason(t, err, ReasonTooLarge)
	})
	t.Run("tar.gz zero trailer", func(t *testing.T) {
		_, _, err := run(t, buildTarGz(t, big), FormatTarGz, lim)
		wantReason(t, err, ReasonTooLarge)
	})
	t.Run("at the limit", func(t *testing.T) {
		data := buildTarGz(t, nil, file("a", string(big[:lim.MaxBytes/2])), file("b", string(big[:lim.MaxBytes/2])))
		if _, _, err := run(t, data, FormatTarGz, lim); err != nil {
			t.Errorf("exactly MaxBytes: %v", err)
		}
	})
}

func TestUnsupported(t *testing.T) {
	good := buildZip(t, zipEntry{name: "a", body: bytes.Repeat([]byte("abc"), 1000)})
	goodTar := buildTarGz(t, nil, file("a", strings.Repeat("abc", 1000)))
	cases := map[string]struct {
		data   []byte
		format Format
	}{
		"encrypted zip":      {buildZip(t, zipEntry{name: "a", body: []byte("x"), flags: 0x1}), FormatZip},
		"bzip2 zip":          {buildZip(t, zipEntry{name: "a", body: []byte("BZh9"), raw: true, method: 12, rawSize: 4}), FormatZip},
		"truncated zip":      {good[:len(good)/2], FormatZip},
		"not a zip":          {[]byte("PK\x03\x04 nothing else"), FormatZip},
		"corrupt deflate":    {corruptZipData(t, good), FormatZip},
		"truncated tar.gz":   {goodTar[:len(goodTar)/2], FormatTarGz},
		"gzip of text":       {gzipBytes(t, []byte("hello, world")), FormatTarGz},
		"gzip of junk block": {gzipBytes(t, bytes.Repeat([]byte("junk"), 256)), FormatTarGz},
		"trailing garbage":   {buildTarGz(t, []byte("garbage")), FormatTarGz},
		"data after gzip":    {append(append([]byte{}, goodTar...), "garbage!"...), FormatTarGz},
		"unknown entry type": {buildTarGz(t, nil, &tar.Header{Name: "x", Typeflag: 'Z'}), FormatTarGz},
		"unknown format":     {good, Format("rar")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := run(t, c.data, c.format, testLimits)
			wantReason(t, err, ReasonUnsupported)
		})
	}
}

// corruptZipData flips bytes inside the first entry's compressed data.
func corruptZipData(t *testing.T, data []byte) []byte {
	t.Helper()
	out := append([]byte{}, data...)
	// Local header is 30 bytes plus the name ("a"); data starts after it.
	for i := 31; i < 41 && i < len(out); i++ {
		out[i] ^= 0xff
	}
	return out
}

func TestRejectionWipesDestination(t *testing.T) {
	// Files written before the bad entry are removed (checkInvariants
	// verifies the destination is empty after any error).
	data := buildTarGz(t, nil, dir("src/"), file("src/a.go", "package a"), file("../evil", "x"))
	_, _, err := run(t, data, FormatTarGz, testLimits)
	wantReason(t, err, ReasonUnsafePaths)
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data := buildTarGz(t, nil, file("a", "x"))
	_, _, err := runCtx(ctx, t, data, FormatTarGz, testLimits)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	var rej *RejectError
	if errors.As(err, &rej) {
		t.Fatal("cancellation must not look like a rejection")
	}
}

func TestInvalidLimits(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if _, err := Extract(context.Background(), bytes.NewReader(nil), 0, FormatZip, root, Limits{}); err == nil {
		t.Fatal("zero limits accepted")
	}
}

func TestCountZipEntries(t *testing.T) {
	many := func(n int, prefix []byte) []byte {
		var buf bytes.Buffer
		buf.Write(prefix)
		zw := zip.NewWriter(&buf)
		zw.SetOffset(int64(len(prefix)))
		for i := range n {
			if _, err := zw.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i), Method: zip.Store}); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	count := func(data []byte, limit int) int {
		return countZipEntries(bytes.NewReader(data), int64(len(data)), limit)
	}
	small := many(200, nil)
	if n := count(small, 1000); n != 200 {
		t.Errorf("200 entries counted as %d", n)
	}
	if n := count(small, 10); n != 11 {
		t.Errorf("stops past the limit: %d, want 11", n)
	}
	// Data prepended to the archive (self-extracting stubs).
	if n := count(many(50, []byte("#!/bin/sh\nexit 0\n")), 1000); n != 50 {
		t.Errorf("with prepended data: %d, want 50", n)
	}
	// Zip64: more entries than a 16-bit count holds.
	big := many(70_000, nil)
	if n := count(big, 100_000); n != 70_000 {
		t.Errorf("zip64: %d, want 70000", n)
	}
	lim := testLimits
	lim.MaxEntries = 65_536
	_, _, err := run(t, big, FormatZip, lim)
	wantReason(t, err, ReasonTooManyFiles)
	// Not a zip at all: zero, and archive/zip rejects it.
	if n := count([]byte("not a zip"), 10); n != 0 {
		t.Errorf("garbage counted as %d", n)
	}
}

func TestTopLevelFolder(t *testing.T) {
	x := []byte("x")
	for name, tc := range map[string]struct {
		entries []zipEntry
		want    string
	}{
		"one folder":         {[]zipEntry{{name: "shop-1.2/"}, {name: "shop-1.2/a.js", body: x}, {name: "shop-1.2/lib/b.js", body: x}}, "shop-1.2"},
		"implied folder":     {[]zipEntry{{name: "./shop/a.js", body: x}}, "shop"},
		"file beside it":     {[]zipEntry{{name: "shop/a.js", body: x}, {name: "README.md", body: x}}, ""},
		"file first":         {[]zipEntry{{name: "README.md", body: x}, {name: "shop/a.js", body: x}}, ""},
		"two folders":        {[]zipEntry{{name: "a/x.js", body: x}, {name: "b/x.js", body: x}, {name: "a/y.js", body: x}}, ""},
		"empty other folder": {[]zipEntry{{name: "a/x.js", body: x}, {name: "b/"}}, ""},
		"macOS metadata":     {[]zipEntry{{name: "shop/a.js", body: x}, {name: "__MACOSX/shop/._a.js", body: x}}, "shop"},
		"hidden control":     {[]zipEntry{{name: "a\xc2\x85/caf\x82.js", body: x}}, ""},
		"name not UTF-8":     {[]zipEntry{{name: "caf\x82/a.js", body: x}}, ""},
	} {
		res, _, err := run(t, buildZip(t, tc.entries...), FormatZip, testLimits)
		if err != nil || res.Root != tc.want {
			t.Errorf("%s: root %q, %v; want %q", name, res.Root, err, tc.want)
		}
	}
}
