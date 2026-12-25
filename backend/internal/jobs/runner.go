// Package jobs runs tool jobs in short-lived sandboxed containers (SEC-10,
// SEC-11) through the dockerproxy service (SEC-12). The sandbox is fixed
// here, not chosen by callers: a non-root user, no network, a read-only
// root filesystem, no capabilities, no privilege escalation, the daemon's
// default seccomp and AppArmor profiles, and CPU, memory, pids, time and
// log-size limits.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
)

var (
	// ErrDocker marks Docker or the proxy being unreachable or failing, as
	// opposed to a job that ran and failed. Callers retry these without
	// blaming the input.
	ErrDocker = errors.New("docker unavailable")
	// ErrRefused marks a request Docker or the proxy refused (a 4xx
	// answer: a job setting over the proxy's limits, a missing image). It
	// is a configuration problem, not the input's fault, and it does not
	// go away by itself.
	ErrRefused = errors.New("docker refused the request")
)

// Sandbox settings every job gets.
const (
	// User is distroless's nonroot user, which tool images also use.
	User = "65532:65532"
	// jobPids is the default pids limit.
	jobPids = 64
	// DefaultLogMaxBytes bounds the output the daemon keeps per job unless
	// the spec asks for more.
	DefaultLogMaxBytes = 1 << 20
	// logReadMargin covers the last log entry, written past max-size
	// before the daemon rotates the file.
	logReadMargin = 64 << 10
	// CallTimeout bounds every Docker call except waiting for a job and
	// reading its log, which also gets a second per MiB it may hold.
	CallTimeout = 30 * time.Second
	// Default output caps.
	defaultMaxStdout = 64 << 10
	defaultMaxStderr = 64 << 10
	// What Spec.Watch gets, at most.
	watchLines = 20
	watchBytes = 64 << 10
)

// Mount is a volume mounted into a job.
type Mount struct {
	Volume string
	// Subpath mounts one file or directory of the volume instead of all
	// of it.
	Subpath  string
	Target   string
	ReadOnly bool
}

// Limits bound a job's resources.
type Limits struct {
	NanoCPUs    int64
	MemoryBytes int64
	// Pids defaults to 64.
	Pids    int64
	Timeout time.Duration
}

// Spec describes one job.
type Spec struct {
	// Kind names the job in labels and logs, e.g. "extract".
	Kind       string
	Image      string
	Entrypoint []string
	Cmd        []string
	Env        []string
	Mounts     []Mount
	Labels     map[string]string
	Limits     Limits
	// TmpfsBytes gives the job a writable /tmp of this size, in memory and
	// without executables, for tools that need one. None by default. It
	// counts towards the memory limit.
	TmpfsBytes int64
	// Output caps; 64 KiB each by default.
	MaxStdout, MaxStderr int
	// LogMaxBytes is the size of the log file the daemon keeps for the
	// job, 1 MiB by default. The daemon stores output JSON-encoded, so it
	// should be a few times MaxStdout+MaxStderr. Output past it is
	// rotated away from the start: a tool must detect a missing start.
	LogMaxBytes int64
	// DiscardStderr keeps the job's stderr out of the worker's log.
	DiscardStderr bool
	// Watch, if set, is called every WatchEvery while the job runs, with the
	// last lines of its stdout. They may be cut at both ends.
	Watch      func(stdout []byte)
	WatchEvery time.Duration
}

// Result is what a job left behind.
type Result struct {
	ExitCode  int
	TimedOut  bool
	OOMKilled bool
	docker.Output
	// Spec is what was run, set by the scan scheduler.
	Spec Spec
}

// Engine is the part of the Docker client the runner uses.
type Engine interface {
	CreateContainer(ctx context.Context, name string, spec docker.ContainerCreate) (string, error)
	Start(ctx context.Context, id string) error
	Wait(ctx context.Context, id string) (int64, error)
	Kill(ctx context.Context, id string) error
	Inspect(ctx context.Context, id string) (docker.ContainerInfo, error)
	Logs(ctx context.Context, id string, maxStdout, maxStderr int, maxRead int64) (docker.Output, error)
	Tail(ctx context.Context, id string, lines, maxBytes int) ([]byte, error)
	Remove(ctx context.Context, id string) error
	ListContainers(ctx context.Context, stack string) ([]docker.ContainerSummary, error)
	CreateVolume(ctx context.Context, spec docker.VolumeCreate) error
	RemoveVolume(ctx context.Context, name string) error
	ListVolumes(ctx context.Context, stack string) ([]docker.Volume, error)
}

// Runner runs jobs for one whisker stack.
type Runner struct {
	engine Engine
	// stack labels everything the runner creates (docker.LabelStack).
	stack  string
	logger *slog.Logger
	now    func() time.Time
}

// NewRunner returns a runner using engine (usually a *docker.Client). stack
// is the stack's id: the name of its uploads volume.
func NewRunner(engine Engine, stack string, logger *slog.Logger) *Runner {
	return &Runner{engine: engine, stack: stack, logger: logger, now: time.Now}
}

// classify wraps a Docker failure as ErrRefused (a 4xx answer other than
// a conflict, which clears up by itself) or ErrDocker.
func classify(what string, err error) error {
	var apiErr *docker.APIError
	if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != http.StatusConflict {
		return fmt.Errorf("%s: %w", what, errors.Join(ErrRefused, err))
	}
	return fmt.Errorf("%s: %w", what, errors.Join(ErrDocker, err))
}

// call runs one Docker call under CallTimeout.
func call[T any](ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	cctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return fn(cctx)
}

func call0(ctx context.Context, fn func(context.Context) error) error {
	_, err := call(ctx, func(ctx context.Context) (struct{}, error) { return struct{}{}, fn(ctx) })
	return err
}

// logMaxBytes is the spec's log file size, or the default.
func logMaxBytes(spec Spec) int64 {
	if spec.LogMaxBytes > 0 {
		return spec.LogMaxBytes
	}
	return DefaultLogMaxBytes
}

// ContainerSpec builds the create request for spec, with the sandbox, for
// the given stack.
func ContainerSpec(stack string, spec Spec) docker.ContainerCreate {
	pids := spec.Limits.Pids
	if pids == 0 {
		pids = jobPids
	}
	labels := map[string]string{}
	for k, v := range spec.Labels {
		labels[k] = v
	}
	labels[docker.LabelManaged] = "true"
	labels[docker.LabelStack] = stack
	labels[docker.LabelJob] = spec.Kind
	mounts := make([]docker.Mount, 0, len(spec.Mounts))
	for _, m := range spec.Mounts {
		dm := docker.Mount{Type: "volume", Source: m.Volume, Target: m.Target, ReadOnly: m.ReadOnly}
		if m.Subpath != "" {
			dm.VolumeOptions = &docker.VolumeOptions{Subpath: m.Subpath}
		}
		mounts = append(mounts, dm)
	}
	var tmpfs map[string]string
	if spec.TmpfsBytes > 0 {
		tmpfs = map[string]string{docker.TmpfsTarget: docker.TmpfsOptions(spec.TmpfsBytes)}
	}
	return docker.ContainerCreate{
		Image:      spec.Image,
		Entrypoint: spec.Entrypoint,
		Cmd:        spec.Cmd,
		Env:        spec.Env,
		User:       User,
		Labels:     labels,
		HostConfig: docker.HostConfig{
			NetworkMode:    "none",
			ReadonlyRootfs: true,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			Memory:         spec.Limits.MemoryBytes,
			MemorySwap:     spec.Limits.MemoryBytes,
			NanoCpus:       spec.Limits.NanoCPUs,
			PidsLimit:      pids,
			Mounts:         mounts,
			Tmpfs:          tmpfs,
			LogConfig: docker.LogConfig{Type: "json-file", Config: map[string]string{
				// In KiB, rounded up: the daemon's units are powers of 1024.
				"max-size": strconv.FormatInt((logMaxBytes(spec)+1023)/1024, 10) + "k", "max-file": "1",
			}},
		},
	}
}

// Run runs one job to completion and removes its container. A job that
// outlives its timeout is killed and reported as TimedOut. If ctx is
// cancelled the job is killed and removed and ctx's error is returned.
// Every Docker call but the wait is bounded by CallTimeout (the log read
// also by its size).
func (r *Runner) Run(ctx context.Context, spec Spec) (Result, error) {
	if spec.Limits.Timeout <= 0 || spec.Limits.MemoryBytes <= 0 || spec.Limits.NanoCPUs <= 0 {
		return Result{}, errors.New("job limits are required")
	}
	maxOut, maxErr := spec.MaxStdout, spec.MaxStderr
	if maxOut == 0 {
		maxOut = defaultMaxStdout
	}
	if maxErr == 0 {
		maxErr = defaultMaxStderr
	}
	name := docker.JobContainerName(uuid.New())
	id, err := call(ctx, func(cctx context.Context) (string, error) {
		return r.engine.CreateContainer(cctx, name, ContainerSpec(r.stack, spec))
	})
	if err != nil {
		// Cut short, the create may still have gone through: remove by name.
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			r.remove(ctx, name)
		}
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, classify("create job container", err)
	}
	defer r.remove(ctx, id)

	if err := call0(ctx, func(cctx context.Context) error { return r.engine.Start(cctx, id) }); err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, classify("start job container", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, spec.Limits.Timeout)
	defer cancel()
	stopWatching := r.watch(waitCtx, id, spec)
	var res Result
	code, err := r.engine.Wait(waitCtx, id)
	stopWatching()
	if err != nil {
		switch {
		case ctx.Err() != nil:
			r.kill(ctx, id)
			return Result{}, ctx.Err()
		case waitCtx.Err() != nil:
			res.TimedOut = true
			r.kill(ctx, id)
		default:
			return Result{}, classify("wait for job container", err)
		}
	}
	res.ExitCode = int(code)

	info, err := call(ctx, func(cctx context.Context) (docker.ContainerInfo, error) { return r.engine.Inspect(cctx, id) })
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, classify("inspect job container", err)
	}
	res.OOMKilled = info.State.OOMKilled
	if res.TimedOut {
		res.ExitCode = info.State.ExitCode
	}
	maxRead := (logMaxBytes(spec)+1023)/1024*1024 + logReadMargin
	// The daemon decodes the log file and streams it through the proxy:
	// allow at least 1 MiB/s on top of the usual call timeout.
	lctx, lcancel := context.WithTimeout(ctx, CallTimeout+time.Duration(maxRead>>20)*time.Second)
	out, err := r.engine.Logs(lctx, id, maxOut, maxErr, maxRead)
	lcancel()
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, classify("read job output", err)
	}
	res.Output = out
	return res, nil
}

// watch calls spec.Watch until the function it returns is called, which waits
// for the last call. Not being able to read the output is not a problem of
// the job.
func (r *Runner) watch(ctx context.Context, id string, spec Spec) (stop func()) {
	if spec.Watch == nil || spec.WatchEvery <= 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(spec.WatchEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			out, err := call(ctx, func(cctx context.Context) ([]byte, error) { return r.engine.Tail(cctx, id, watchLines, watchBytes) })
			if err != nil {
				r.logger.DebugContext(ctx, "read the output of a running job", "container", id, "error", err)
				continue
			}
			spec.Watch(out)
		}
	}()
	return func() { cancel(); <-done }
}

func (r *Runner) kill(ctx context.Context, id string) {
	if err := call0(context.WithoutCancel(ctx), func(cctx context.Context) error { return r.engine.Kill(cctx, id) }); err != nil {
		r.logger.WarnContext(ctx, "kill job container", "container", id, "error", err)
	}
}

// remove deletes the container even when ctx is cancelled.
func (r *Runner) remove(ctx context.Context, id string) {
	if err := call0(context.WithoutCancel(ctx), func(cctx context.Context) error { return r.engine.Remove(cctx, id) }); err != nil {
		r.logger.WarnContext(ctx, "remove job container; the sweep retries", "container", id, "error", err)
	}
}

// Cleanup removes the stack's job containers of one kind created before
// olderThan ago: leftovers of a worker that stopped mid-job. Each kind has
// its own timeout, so each is cleaned up against its own age. It returns
// how many it removed.
func (r *Runner) Cleanup(ctx context.Context, kind string, olderThan time.Duration) (int, error) {
	list, err := call(ctx, func(cctx context.Context) ([]docker.ContainerSummary, error) {
		return r.engine.ListContainers(cctx, r.stack)
	})
	if err != nil {
		return 0, classify("list job containers", err)
	}
	cutoff := r.now().Add(-olderThan).Unix()
	removed := 0
	var errs []error
	for _, c := range list {
		if !docker.Owned(c.Labels, r.stack) || c.Labels[docker.LabelJob] != kind || c.Created > cutoff {
			continue
		}
		if err := call0(ctx, func(cctx context.Context) error { return r.engine.Remove(cctx, c.ID) }); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// RemoveJobs force-removes the stack's job containers whose label key has
// the given value, running or not: e.g. the jobs a stopped worker left for
// an upload that is now claimed again. It returns how many it removed.
func (r *Runner) RemoveJobs(ctx context.Context, key, value string) (int, error) {
	list, err := call(ctx, func(cctx context.Context) ([]docker.ContainerSummary, error) {
		return r.engine.ListContainers(cctx, r.stack)
	})
	if err != nil {
		return 0, classify("list job containers", err)
	}
	removed := 0
	for _, c := range list {
		if !docker.Owned(c.Labels, r.stack) || c.Labels[key] != value {
			continue
		}
		if err := call0(ctx, func(cctx context.Context) error { return r.engine.Remove(cctx, c.ID) }); err != nil {
			return removed, classify("remove job container", err)
		}
		removed++
	}
	return removed, nil
}

// FreshVolume makes sure the named volume exists and is empty: it removes
// any volume left by an earlier attempt, then creates it. A volume still
// used by a leftover container fails with ErrDocker until the container
// is cleaned up.
func (r *Runner) FreshVolume(ctx context.Context, name string, labels map[string]string) error {
	if err := call0(ctx, func(cctx context.Context) error { return r.engine.RemoveVolume(cctx, name) }); err != nil {
		return classify("remove old volume", err)
	}
	all := map[string]string{}
	for k, v := range labels {
		all[k] = v
	}
	all[docker.LabelManaged] = "true"
	all[docker.LabelStack] = r.stack
	err := call0(ctx, func(cctx context.Context) error {
		return r.engine.CreateVolume(cctx, docker.VolumeCreate{Name: name, Driver: "local", Labels: all})
	})
	if err != nil {
		return classify("create volume", err)
	}
	return nil
}

// RemoveVolume removes a volume. It reports whether the volume was still
// in use (and so kept).
func (r *Runner) RemoveVolume(ctx context.Context, name string) (inUse bool, err error) {
	err = call0(ctx, func(cctx context.Context) error { return r.engine.RemoveVolume(cctx, name) })
	if docker.IsStatus(err, http.StatusConflict) {
		return true, nil
	}
	if err != nil {
		return false, classify("remove volume", err)
	}
	return false, nil
}

// Volumes lists the names of the stack's volumes.
func (r *Runner) Volumes(ctx context.Context) ([]string, error) {
	list, err := call(ctx, func(cctx context.Context) ([]docker.Volume, error) { return r.engine.ListVolumes(cctx, r.stack) })
	if err != nil {
		return nil, classify("list volumes", err)
	}
	names := make([]string, 0, len(list))
	for _, v := range list {
		if docker.Owned(v.Labels, r.stack) {
			names = append(names, v.Name)
		}
	}
	return names, nil
}
