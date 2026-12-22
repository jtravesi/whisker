// Package archive recognises and extracts uploaded source archives (F-003,
// SEC-13).
//
// Archives are untrusted input. Extract is meant to run inside the
// sandboxed `worker extract` container, never in the api, and is hardened
// on its own as well:
//
//   - Every write goes through an [os.Root], so no entry can land outside
//     the destination, whatever its name.
//   - The whole archive is rejected when one entry has an unsafe name
//     (absolute, "..", control characters, duplicates, too long or too
//     deep), is encrypted or corrupt, or when a limit is exceeded. Real
//     bytes are counted: sizes declared in headers are never trusted.
//   - Symbolic links, hard links and special files are skipped and counted,
//     never created. Files are written read-only, without the executable
//     bit; ownership and setuid/setgid bits are ignored.
//   - Nested archives are written as plain files. Nothing is executed.
//
// When an archive is rejected, everything already written is removed.
package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Format is a supported archive format.
type Format string

// Supported formats (F-003).
const (
	FormatZip   Format = "zip"
	FormatTarGz Format = "tar.gz"
)

// HeaderLen is how many leading bytes Detect needs.
const HeaderLen = 4

// Detect recognises the format from the file's first bytes (its magic
// number), never from its name or declared type. It does not look inside:
// a gzip file may still turn out not to hold a tar, which Extract rejects.
func Detect(header []byte) (Format, bool) {
	switch {
	// Local file header, or the end-of-directory record of an empty zip.
	case len(header) >= 4 && header[0] == 'P' && header[1] == 'K' &&
		((header[2] == 3 && header[3] == 4) || (header[2] == 5 && header[3] == 6)):
		return FormatZip, true
	case len(header) >= 2 && header[0] == 0x1f && header[1] == 0x8b:
		return FormatTarGz, true
	}
	return "", false
}

// Reason is why an archive was rejected. These are the only reasons users
// see (F-003); details go to the server log (SEC-53).
type Reason string

// Rejection reasons.
const (
	ReasonTooLarge     Reason = "too_large"
	ReasonTooManyFiles Reason = "too_many_files"
	ReasonUnsupported  Reason = "unsupported"
	ReasonUnsafePaths  Reason = "unsafe_paths"
)

// RejectError reports a rejected archive. Detail is for the server log
// only: it may contain entry names taken from the archive.
type RejectError struct {
	Reason Reason
	Detail string
}

func (e *RejectError) Error() string {
	return fmt.Sprintf("archive rejected (%s): %s", e.Reason, e.Detail)
}

func reject(reason Reason, format string, args ...any) error {
	return &RejectError{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Limits bound what one archive may expand to. All must be positive.
type Limits struct {
	// MaxBytes is the total size of the extracted files.
	MaxBytes int64
	// MaxEntries is the number of entries of any kind, skipped ones
	// included: it bounds the work as well as the output.
	MaxEntries int
	// MaxPathBytes is the length of an entry name.
	MaxPathBytes int
	// MaxDepth is the number of components of an entry name.
	MaxDepth int
}

func (l Limits) validate() error {
	if l.MaxBytes <= 0 || l.MaxEntries <= 0 || l.MaxPathBytes <= 0 || l.MaxDepth <= 0 {
		return errors.New("archive: every limit must be positive")
	}
	return nil
}

// Skipped counts entries that were not created.
type Skipped struct {
	Symlinks  int `json:"symlinks"`
	Hardlinks int `json:"hardlinks"`
	Special   int `json:"special"`
}

// Result describes a successful extraction.
type Result struct {
	Files   int     `json:"files"`
	Dirs    int     `json:"dirs"`
	Bytes   int64   `json:"bytes"`
	Skipped Skipped `json:"skipped"`
	// Root is the only top-level folder, when everything created is inside
	// it (F-011). Empty otherwise, or when its name is not clean UTF-8.
	Root string `json:"root,omitempty"`
}

// Modes of what Extract creates.
const (
	fileMode fs.FileMode = 0o444
	dirMode  fs.FileMode = 0o755
)

// Extract writes the archive's contents into dest, which should be empty.
// A *RejectError means the archive was refused; any other error is an
// internal failure (for example, the destination is not writable). On any
// error, everything Extract wrote is removed.
func Extract(ctx context.Context, r io.ReaderAt, size int64, format Format, dest *os.Root, lim Limits) (Result, error) {
	if err := lim.validate(); err != nil {
		return Result{}, err
	}
	x := &extractor{ctx: ctx, dest: dest, lim: lim, names: newNameSet()}
	var err error
	switch format {
	case FormatZip:
		err = x.zip(r, size)
	case FormatTarGz:
		err = x.tarGz(io.NewSectionReader(r, 0, size))
	default:
		err = reject(ReasonUnsupported, "unknown format %q", format)
	}
	if err != nil {
		if wipeErr := wipe(dest); wipeErr != nil {
			return Result{}, errors.Join(err, fmt.Errorf("remove extracted files: %w", wipeErr))
		}
		return Result{}, err
	}
	if !x.manyRoots && utf8.ValidString(x.root) && !UnsafeText(x.root) {
		x.res.Root = x.root
	}
	return x.res, nil
}

// wipe removes everything inside dest.
func wipe(dest *os.Root) error {
	d, err := dest.Open(".")
	if err != nil {
		return err
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		errs = append(errs, dest.RemoveAll(n))
	}
	return errors.Join(errs...)
}

type extractor struct {
	ctx     context.Context
	dest    *os.Root
	lim     Limits
	names   *nameSet
	entries int
	res     Result
	// root is the top-level folder of what was created so far; manyRoots
	// is set once something is outside it.
	root      string
	manyRoots bool
}

// created records the top-level folder of a new file or directory. macOS
// adds __MACOSX, with metadata only, beside the folder it compresses.
func (x *extractor) created(name string, isDir bool) {
	top, _, nested := strings.Cut(name, "/")
	switch {
	case top == "__MACOSX":
	case !nested && !isDir, x.root != "" && x.root != top:
		x.manyRoots = true
	default:
		x.root = top
	}
}

// entry counts one more entry and checks the context: it runs once per
// entry of any kind.
func (x *extractor) entry() error {
	if err := x.ctx.Err(); err != nil {
		return err
	}
	x.entries++
	if x.entries > x.lim.MaxEntries {
		return reject(ReasonTooManyFiles, "more than %d entries", x.lim.MaxEntries)
	}
	return nil
}

func (x *extractor) mkdir(name string) error {
	if name == "" {
		return nil
	}
	if err := x.dest.MkdirAll(name, dirMode); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	x.res.Dirs++
	x.created(name, true)
	return nil
}

// writeFile copies src into a new file, counting real bytes against the
// size limit.
func (x *extractor) writeFile(name string, src io.Reader) error {
	if dir := path.Dir(name); dir != "." {
		if err := x.dest.MkdirAll(dir, dirMode); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
	}
	// O_EXCL: never write through or over anything that already exists.
	f, err := x.dest.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	budget := x.lim.MaxBytes - x.res.Bytes
	n, copyErr := io.Copy(f, &ctxReader{ctx: x.ctx, r: io.LimitReader(src, budget+1)})
	closeErr := f.Close()
	x.res.Bytes += n
	switch {
	case x.res.Bytes > x.lim.MaxBytes:
		return reject(ReasonTooLarge, "extracted content exceeds %d bytes", x.lim.MaxBytes)
	case copyErr != nil:
		var pathErr *fs.PathError
		if errors.As(copyErr, &pathErr) || errors.Is(copyErr, context.Canceled) || errors.Is(copyErr, context.DeadlineExceeded) {
			return fmt.Errorf("write file: %w", copyErr)
		}
		// Anything else comes from decoding the archive.
		return reject(ReasonUnsupported, "read entry: %v", copyErr)
	case closeErr != nil:
		return fmt.Errorf("close file: %w", closeErr)
	}
	x.res.Files++
	x.created(name, false)
	return nil
}

// ctxReader stops a long copy when the context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// UnsafeText reports whether s holds a control character: an ASCII control
// byte anywhere, or, when s is valid UTF-8, any Unicode control character
// (C1 included) or a bidirectional formatting character, which can make a
// name display as something else. Names that are not valid UTF-8 come from
// legacy encodings (old zip tools write CP437), where bytes 0x80-0x9f are
// letters, so only ASCII controls are checked in them.
func UnsafeText(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || isBidiFormat(r) {
			return true
		}
	}
	return false
}

func isBidiFormat(r rune) bool {
	switch {
	case r == 0x061c, r == 0x200e, r == 0x200f: // ALM, LRM, RLM
		return true
	case r >= 0x202a && r <= 0x202e: // LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	}
	return false
}

// maxComponentBytes is the longest file name Linux file systems accept
// (NAME_MAX). Longer names are a rejection, not a write failure.
const maxComponentBytes = 255

// cleanName validates an entry name and returns it in canonical form
// ("a/b", no leading "./", no empty components). isDir reports a trailing
// slash. An empty result names the destination itself (e.g. "./").
func cleanName(name string, lim Limits) (clean string, isDir bool, err error) {
	if name == "" {
		return "", false, reject(ReasonUnsafePaths, "empty entry name")
	}
	if len(name) > lim.MaxPathBytes {
		return "", false, reject(ReasonUnsafePaths, "entry name longer than %d bytes", lim.MaxPathBytes)
	}
	if UnsafeText(name) {
		return "", false, reject(ReasonUnsafePaths, "control character in entry name %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", false, reject(ReasonUnsafePaths, "absolute entry name %q", name)
	}
	isDir = strings.HasSuffix(name, "/")
	parts := make([]string, 0, strings.Count(name, "/")+1)
	for part := range strings.SplitSeq(name, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return "", false, reject(ReasonUnsafePaths, "parent reference in entry name %q", name)
		}
		if len(part) > maxComponentBytes {
			return "", false, reject(ReasonUnsafePaths, "entry name component longer than %d bytes", maxComponentBytes)
		}
		parts = append(parts, part)
	}
	if len(parts) > lim.MaxDepth {
		return "", false, reject(ReasonUnsafePaths, "entry name deeper than %d levels", lim.MaxDepth)
	}
	return strings.Join(parts, "/"), isDir, nil
}

// nameSet rejects names that appear twice and files whose path is also a
// directory, explicit or implied by a deeper entry.
type nameSet struct {
	kind map[string]nameKind
}

type nameKind uint8

const (
	kindNone nameKind = iota
	kindFile
	kindDir
	kindImpliedDir
)

func newNameSet() *nameSet { return &nameSet{kind: map[string]nameKind{}} }

// add registers a canonical name. Non-directories include skipped entries:
// a link and a file with the same name are still a duplicate.
func (s *nameSet) add(name string, isDir bool) error {
	for i := 0; i < len(name); i++ {
		if name[i] != '/' {
			continue
		}
		parent := name[:i]
		switch s.kind[parent] {
		case kindFile:
			return reject(ReasonUnsafePaths, "entry %q is inside the file %q", name, parent)
		case kindNone:
			s.kind[parent] = kindImpliedDir
		}
	}
	switch k := s.kind[name]; {
	case isDir && (k == kindFile || k == kindDir), !isDir && k != kindNone:
		return reject(ReasonUnsafePaths, "entry name %q appears twice", name)
	}
	if isDir {
		s.kind[name] = kindDir
	} else {
		s.kind[name] = kindFile
	}
	return nil
}
