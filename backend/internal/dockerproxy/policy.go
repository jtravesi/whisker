// Package dockerproxy is the only path from whisker to the Docker daemon
// (SEC-12). It allow-lists the Engine API calls the worker's job runner
// needs and, for the calls that create something, the exact settings a job
// may ask for: a compromised worker can only start more sandboxed jobs,
// never a privileged container, a host mount or a container on a real
// network (SEC-10, SEC-11).
package dockerproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"

	"github.com/jtravesi/whisker/backend/internal/docker"
)

// Policy holds what jobs may use.
type Policy struct {
	// Images are the image references jobs may run, compared exactly.
	// Jobs never pull or build, so a reference cannot be repointed
	// through the proxy.
	Images []string
	// UploadsVolume is the volume of stored archives. Jobs may mount one
	// archive of it, read-only, through a subpath. Its name is also the
	// stack's id (docker.LabelStack): the proxy only creates, lists and
	// touches objects labelled with it.
	UploadsVolume string
	// Upper bounds for the resource limits every job must set.
	MaxMemory   int64
	MaxNanoCPUs int64
	MaxPids     int64
}

// maxCreateBody bounds a create request body.
const maxCreateBody = 64 << 10

var (
	nonRootUser = regexp.MustCompile(`^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$`)
	logMaxSize  = regexp.MustCompile(`^[1-9][0-9]{0,6}[kmg]?$`)
	logMaxFile  = regexp.MustCompile(`^[1-9][0-9]?$`)
)

// requiredSecurityOpt keeps privilege escalation off and leaves the
// daemon's default seccomp and AppArmor profiles in place: any other
// option (seccomp=unconfined, apparmor=..., label=...) is refused.
const requiredSecurityOpt = "no-new-privileges:true"

// decodeStrict decodes exactly one JSON value into v, refusing unknown
// fields and trailing data. Fields outside the docker package's subset
// (Privileged, Binds, Devices, CapAdd, PidMode...) are unknown here.
func decodeStrict(r io.Reader, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxCreateBody+1))
	if err != nil {
		return err
	}
	if len(raw) > maxCreateBody {
		return errors.New("request body too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	if dec.More() {
		return errors.New("invalid request body: trailing data")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("invalid request body: trailing data")
	}
	return nil
}

// CheckCreate reports why a container create request breaks the policy.
func (p Policy) CheckCreate(c docker.ContainerCreate) error {
	if !slices.Contains(p.Images, c.Image) {
		return errors.New("image is not allowed")
	}
	if !nonRootUser.MatchString(c.User) {
		return errors.New("user must be a non-root uid:gid")
	}
	if !docker.Owned(c.Labels, p.UploadsVolume) {
		return errors.New("missing the managed or stack label")
	}
	h := c.HostConfig
	switch {
	case h.NetworkMode != "none":
		return errors.New("network mode must be none")
	case !h.ReadonlyRootfs:
		return errors.New("root filesystem must be read-only")
	case !slices.Equal(h.CapDrop, []string{"ALL"}):
		return errors.New("all capabilities must be dropped")
	case !slices.Equal(h.SecurityOpt, []string{requiredSecurityOpt}):
		return errors.New("security options must be exactly " + requiredSecurityOpt)
	case h.Memory <= 0 || h.Memory > p.MaxMemory:
		return errors.New("memory limit is missing or too high")
	case h.MemorySwap != h.Memory:
		return errors.New("swap must equal the memory limit")
	case h.NanoCpus <= 0 || h.NanoCpus > p.MaxNanoCPUs:
		return errors.New("cpu limit is missing or too high")
	case h.PidsLimit <= 0 || h.PidsLimit > p.MaxPids:
		return errors.New("pids limit is missing or too high")
	}
	if err := checkLogConfig(h.LogConfig); err != nil {
		return err
	}
	for _, m := range h.Mounts {
		if err := p.checkMount(m); err != nil {
			return err
		}
	}
	return nil
}

func checkLogConfig(l docker.LogConfig) error {
	if l.Type != "json-file" {
		return errors.New("log driver must be json-file")
	}
	if !logMaxSize.MatchString(l.Config["max-size"]) {
		return errors.New("log max-size is missing or invalid")
	}
	for k, v := range l.Config {
		switch {
		case k == "max-size":
		case k == "max-file" && logMaxFile.MatchString(v):
		default:
			return errors.New("log option is not allowed")
		}
	}
	return nil
}

func (p Policy) checkMount(m docker.Mount) error {
	if m.Type != "volume" {
		return errors.New("only volume mounts are allowed")
	}
	if !path.IsAbs(m.Target) || path.Clean(m.Target) != m.Target || m.Target == "/" {
		return errors.New("mount target must be a clean absolute path")
	}
	subpath := ""
	if m.VolumeOptions != nil {
		subpath = m.VolumeOptions.Subpath
	}
	switch {
	case docker.IsCodeVolumeName(m.Source):
		if subpath != "" {
			return errors.New("code volumes are mounted whole")
		}
	case m.Source == p.UploadsVolume && p.UploadsVolume != "":
		// One archive, read-only. Its name is an upload id: no "/" or "..".
		if !m.ReadOnly || !docker.IsUUID(subpath) {
			return errors.New("the uploads volume is mounted read-only, one archive at a time")
		}
	default:
		return errors.New("volume is not allowed")
	}
	return nil
}

// CheckVolume reports why a volume create request breaks the policy.
func (p Policy) CheckVolume(v docker.VolumeCreate) error {
	switch {
	case !docker.IsCodeVolumeName(v.Name):
		return errors.New("volume name is not allowed")
	case v.Driver != "" && v.Driver != "local":
		return errors.New("volume driver must be local")
	case !docker.Owned(v.Labels, p.UploadsVolume):
		return errors.New("missing the managed or stack label")
	}
	return nil
}
