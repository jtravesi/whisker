// Package logging builds the structured JSON logger used by every service.
package logging

import (
	"io"
	"log/slog"
)

// New returns a JSON logger tagged with the service name.
func New(w io.Writer, service string, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})).
		With("service", service)
}
