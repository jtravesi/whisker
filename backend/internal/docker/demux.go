package docker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Stream ids in a multiplexed log stream (no TTY).
const (
	streamStdin  = 0
	streamStdout = 1
	streamStderr = 2
)

// Output is a job's captured output. Each stream keeps at most its cap;
// the rest is read and dropped, and Truncated says so.
type Output struct {
	Stdout, Stderr                   []byte
	StdoutTruncated, StderrTruncated bool
}

// Demux splits a multiplexed log stream: frames of an 8-byte header
// (stream id, three zero bytes, big-endian payload length) and a payload.
// It never holds more than the caps in memory. A malformed header ends
// the stream with an error; the output read so far is returned with it.
func Demux(r io.Reader, maxStdout, maxStderr int) (Output, error) {
	var out Output
	var header [8]byte
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, fmt.Errorf("read log frame header: %w", err)
		}
		if header[1] != 0 || header[2] != 0 || header[3] != 0 {
			return out, errors.New("malformed log frame header")
		}
		size := int64(binary.BigEndian.Uint32(header[4:]))
		var dst *[]byte
		var truncated *bool
		var limit int
		switch header[0] {
		case streamStdin, streamStdout:
			dst, truncated, limit = &out.Stdout, &out.StdoutTruncated, maxStdout
		case streamStderr:
			dst, truncated, limit = &out.Stderr, &out.StderrTruncated, maxStderr
		default:
			return out, errors.New("unknown log stream")
		}
		keep := min(size, int64(max(limit-len(*dst), 0)))
		if keep > 0 {
			buf := make([]byte, keep)
			if _, err := io.ReadFull(r, buf); err != nil {
				return out, fmt.Errorf("read log frame: %w", err)
			}
			*dst = append(*dst, buf...)
		}
		if rest := size - keep; rest > 0 {
			*truncated = true
			n, err := io.CopyN(io.Discard, r, rest)
			if err != nil || n != rest {
				return out, fmt.Errorf("read log frame: %w", errors.Join(err, io.ErrUnexpectedEOF))
			}
		}
	}
}
