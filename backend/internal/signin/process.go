package signin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"
)

// openTimeout is enough for the files that people have: opening one takes
// less than a second.
const openTimeout = 5 * time.Second

// ErrBusy means that another certificate is being opened.
var ErrBusy = errors.New("another certificate is being opened")

// The question and the answer of the process. They go through its standard
// input and output, never through its arguments or environment.
type (
	openRequest struct {
		File     []byte `json:"file"`
		Password string `json:"password"`
	}
	openAnswer struct {
		PEM      string    `json:"pem"`
		Subject  string    `json:"subject"`
		Issuer   string    `json:"issuer"`
		NotAfter time.Time `json:"not_after"`
		Reason   Reason    `json:"reason,omitempty"`
		Field    Field     `json:"field,omitempty"`
	}
)

// Opener opens certificates in a process of its own, one at a time. A file
// says how much work it takes to open it, and Go cannot stop that work: it
// can only stop the process.
type Opener struct {
	path    string
	args    []string
	turn    chan struct{}
	timeout time.Duration
}

// NewOpener returns an Opener that runs path with args, which must call
// ServeOpen.
func NewOpener(path string, args ...string) *Opener {
	return &Opener{path: path, args: args, turn: make(chan struct{}, 1), timeout: openTimeout}
}

// Open reads the certificate and the key of a file. What is wrong with the
// file is in the Problem of the answer, not an error.
func (o *Opener) Open(ctx context.Context, file []byte, password Secret) (OpenedCertificate, error) {
	if len(file) == 0 || len(file) > MaxCertificateFile {
		return OpenedCertificate{Problem: ReasonOutOfRange, Field: FieldCertificate}, nil
	}
	if len(password) > maxSecret {
		return OpenedCertificate{Problem: ReasonWrongPassword, Field: FieldCertificatePassword}, nil
	}
	// Two people at once are rare: the second waits for the first.
	wait, stop := context.WithTimeout(ctx, o.timeout)
	defer stop()
	select {
	case o.turn <- struct{}{}:
		defer func() { <-o.turn }()
	case <-wait.Done():
		return OpenedCertificate{}, ErrBusy
	}
	in, err := json.Marshal(openRequest{File: file, Password: password.Reveal()})
	if err != nil {
		return OpenedCertificate{}, err
	}
	run, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	cmd := exec.CommandContext(run, o.path, o.args...) //nolint:gosec // G204: the program itself, never what a person writes
	// Not the settings of the api, which have its keys.
	cmd.Env = []string{"GOMAXPROCS=1", "GOMEMLIMIT=64MiB"}
	cmd.Stdin, cmd.WaitDelay = bytes.NewReader(in), time.Second
	out, err := cmd.Output()
	if run.Err() != nil && ctx.Err() == nil {
		return OpenedCertificate{Problem: ReasonInvalid, Field: FieldCertificate}, nil
	}
	if err != nil {
		// Without its output, which could have the key.
		return OpenedCertificate{}, fmt.Errorf("open a certificate: %w", err)
	}
	var a openAnswer
	if err := json.Unmarshal(out, &a); err != nil {
		return OpenedCertificate{}, errors.New("open a certificate: unexpected answer")
	}
	return OpenedCertificate{PEM: Secret(a.PEM), Subject: a.Subject, Issuer: a.Issuer, NotAfter: a.NotAfter, Problem: a.Reason, Field: a.Field}, nil
}

// ServeOpen is the process that Opener runs: it answers one question.
func ServeOpen(in io.Reader, out io.Writer) error {
	var req openRequest
	if err := json.NewDecoder(io.LimitReader(in, 1<<20)).Decode(&req); err != nil {
		return errors.New("unexpected question")
	}
	c, err := openCertificate(req.File, req.Password)
	var bad *certificateError
	if err != nil && !errors.As(err, &bad) {
		return errors.New("the certificate could not be opened")
	}
	a := openAnswer{PEM: c.PEM.Reveal(), Subject: c.Subject, Issuer: c.Issuer, NotAfter: c.NotAfter}
	if bad != nil {
		a.Reason, a.Field = bad.reason, bad.field
	}
	return json.NewEncoder(out).Encode(a)
}
