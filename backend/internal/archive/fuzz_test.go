package archive

import (
	"archive/tar"
	"errors"
	"io/fs"
	"testing"
)

// Fuzz properties, on top of checkInvariants (nothing outside the
// destination, no links or special files, read-only files, limits held,
// nothing left behind on error): no panic, and every error is either a
// rejection or a write failure, never a silent partial success.
var fuzzLimits = Limits{MaxBytes: 256 << 10, MaxEntries: 64, MaxPathBytes: 256, MaxDepth: 8}

func FuzzExtractZip(f *testing.F) {
	f.Add(buildZip(f))
	f.Add(buildZip(f, zipEntry{name: "src/"}, zipEntry{name: "src/a.go", body: []byte("package a")}))
	f.Add(buildZip(f, zipEntry{name: "../evil", body: []byte("x")}))
	f.Add(buildZip(f, zipEntry{name: "/abs", body: []byte("x")}))
	f.Add(buildZip(f, zipEntry{name: "a", body: []byte("x")}, zipEntry{name: "a/b", body: []byte("y")}))
	f.Add(buildZip(f, zipEntry{name: "l", body: []byte("/"), mode: fs.ModeSymlink | 0o777}))
	f.Add(buildZip(f, zipEntry{name: "z", body: make([]byte, 1<<20)}))
	f.Add(buildZip(f, zipEntry{name: "e", body: []byte("x"), flags: 0x1}))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, err := run(t, data, FormatZip, fuzzLimits)
		checkFuzzError(t, err)
	})
}

func FuzzExtractTarGz(f *testing.F) {
	f.Add(buildTarGz(f, nil))
	f.Add(buildTarGz(f, nil, dir("src/"), file("src/a.go", "package a")))
	f.Add(buildTarGz(f, nil, file("../evil", "x")))
	f.Add(buildTarGz(f, nil, &tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/"}, file("l/x", "y")))
	f.Add(buildTarGz(f, nil, &tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}))
	f.Add(buildTarGz(f, nil, &tar.Header{Name: "c", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}))
	f.Add(buildTarGz(f, make([]byte, 4096), file("a", "x")))
	f.Add(buildTarGz(f, nil, file("z", string(make([]byte, 1<<20)))))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, err := run(t, data, FormatTarGz, fuzzLimits)
		checkFuzzError(t, err)
	})
}

func checkFuzzError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var rej *RejectError
	if errors.As(err, &rej) {
		switch rej.Reason {
		case ReasonTooLarge, ReasonTooManyFiles, ReasonUnsupported, ReasonUnsafePaths:
			return
		}
		t.Fatalf("unknown rejection reason %q", rej.Reason)
	}
	// Not a rejection: only a failure to write the destination is
	// acceptable, and the names check should have prevented every one.
	t.Fatalf("archive input caused an internal error: %v", err)
}
