// Package docker is the small subset of the Docker Engine API that whisker
// uses to run sandboxed tool jobs (SEC-10..12): request and response types,
// a client, and the decoder for multiplexed log streams.
//
// The worker never talks to the Docker socket directly. It talks to the
// dockerproxy service, which accepts exactly these types, so every field
// listed here is one the proxy validates (internal/dockerproxy). Adding a
// field means adding its check there first.
package docker

import (
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// APIVersion is the Engine API version the client speaks and the proxy
// accepts. 1.45 is the first with volume subpath mounts.
const APIVersion = "v1.45"

// Names and labels shared by the worker and the proxy.
const (
	// LabelManaged marks containers and volumes created for whisker jobs.
	// The proxy only lets the worker touch objects that carry it.
	LabelManaged = "whisker.managed"
	// LabelJob holds the job kind, e.g. "extract".
	LabelJob = "whisker.job"
	// LabelUpload holds the code upload a volume or job belongs to.
	LabelUpload = "whisker.upload"
	// LabelScanJob holds the scan job a tool container runs.
	LabelScanJob = "whisker.scan-job"
	// LabelStack holds the id of the whisker stack that owns an object:
	// the name of its uploads volume, unique on a Docker host. Two stacks
	// on one host never see or touch each other's jobs and volumes.
	LabelStack = "whisker.stack"
	// JobContainerPrefix starts every job container name.
	JobContainerPrefix = "whisker-job-"
	// CodeVolumePrefix starts every extracted-code volume name.
	CodeVolumePrefix = "whisker-code-"
	// trivyDBPrefix starts every version directory of the vulnerability
	// database volume.
	trivyDBPrefix = "db-"
	// TmpfsTarget is the only path a job may have a tmpfs at.
	TmpfsTarget = "/tmp"
)

// JobContainerName is the name of the container for job id.
func JobContainerName(id uuid.UUID) string { return JobContainerPrefix + id.String() }

// CodeVolumeName is the volume holding the extracted code of an upload.
func CodeVolumeName(upload uuid.UUID) string { return CodeVolumePrefix + upload.String() }

var uuidPattern = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var (
	jobContainerRE = regexp.MustCompile(`^` + JobContainerPrefix + uuidPattern + `$`)
	codeVolumeRE   = regexp.MustCompile(`^` + CodeVolumePrefix + uuidPattern + `$`)
	trivyDBRE      = regexp.MustCompile(`^` + trivyDBPrefix + `[0-9]{10}$`)
	uuidRE         = regexp.MustCompile(`^` + uuidPattern + `$`)
)

// IsJobContainerName reports whether name is a job container name.
func IsJobContainerName(name string) bool { return jobContainerRE.MatchString(name) }

// IsCodeVolumeName reports whether name is an extracted-code volume name.
func IsCodeVolumeName(name string) bool { return codeVolumeRE.MatchString(name) }

// TrivyDBVersion names the directory of the vulnerability database
// published at t: its Unix time, in ten digits so names sort by date. It
// reports false for a time outside that range.
func TrivyDBVersion(t time.Time) (string, bool) {
	name := fmt.Sprintf("%s%010d", trivyDBPrefix, t.Unix())
	return name, t.Unix() > 0 && IsTrivyDBVersion(name)
}

// IsTrivyDBVersion reports whether name is a database version directory.
func IsTrivyDBVersion(name string) bool { return trivyDBRE.MatchString(name) }

// TrivyDBTime is the publication time in a database version's name.
func TrivyDBTime(name string) (time.Time, bool) {
	if !IsTrivyDBVersion(name) {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(name[len(trivyDBPrefix):], 10, 64)
	return time.Unix(n, 0).UTC(), err == nil
}

// TmpfsOptions are the mount options of a job's tmpfs of size bytes: the
// proxy accepts exactly these.
func TmpfsOptions(size int64) string {
	return fmt.Sprintf("size=%d,mode=1777,noexec,nosuid,nodev", size)
}

// IsUUID reports whether s is a lowercase canonical UUID.
func IsUUID(s string) bool { return uuidRE.MatchString(s) }

// ContainerCreate is the body of POST /containers/create.
type ContainerCreate struct {
	Image      string            `json:"Image"`
	Entrypoint []string          `json:"Entrypoint,omitempty"`
	Cmd        []string          `json:"Cmd,omitempty"`
	Env        []string          `json:"Env,omitempty"`
	User       string            `json:"User"`
	Labels     map[string]string `json:"Labels"`
	HostConfig HostConfig        `json:"HostConfig"`
}

// HostConfig holds the sandbox settings of a job container.
type HostConfig struct {
	NetworkMode    string    `json:"NetworkMode"`
	ReadonlyRootfs bool      `json:"ReadonlyRootfs"`
	CapDrop        []string  `json:"CapDrop"`
	SecurityOpt    []string  `json:"SecurityOpt"`
	Memory         int64     `json:"Memory"`
	MemorySwap     int64     `json:"MemorySwap"`
	NanoCpus       int64     `json:"NanoCpus"`
	PidsLimit      int64     `json:"PidsLimit"`
	Mounts         []Mount   `json:"Mounts,omitempty"`
	LogConfig      LogConfig `json:"LogConfig"`
	// Tmpfs maps a path to its mount options (TmpfsTarget, TmpfsOptions).
	Tmpfs map[string]string `json:"Tmpfs,omitempty"`
}

// Mount is a volume mount. Bind mounts are not part of the subset; a tmpfs
// is requested through HostConfig.Tmpfs.
type Mount struct {
	Type          string         `json:"Type"`
	Source        string         `json:"Source"`
	Target        string         `json:"Target"`
	ReadOnly      bool           `json:"ReadOnly,omitempty"`
	VolumeOptions *VolumeOptions `json:"VolumeOptions,omitempty"`
}

// VolumeOptions selects a path inside the volume.
type VolumeOptions struct {
	NoCopy  bool   `json:"NoCopy,omitempty"`
	Subpath string `json:"Subpath,omitempty"`
}

// LogConfig bounds what the daemon keeps of a job's output.
type LogConfig struct {
	Type   string            `json:"Type"`
	Config map[string]string `json:"Config,omitempty"`
}

// CreateResponse is the answer to POST /containers/create.
type CreateResponse struct {
	ID       string   `json:"Id"`
	Warnings []string `json:"Warnings"`
}

// WaitResponse is the answer to POST /containers/{id}/wait.
type WaitResponse struct {
	StatusCode int64 `json:"StatusCode"`
	Error      *struct {
		Message string `json:"Message"`
	} `json:"Error,omitempty"`
}

// ContainerInfo is the part of GET /containers/{id}/json whisker reads.
type ContainerInfo struct {
	ID      string `json:"Id"`
	Created string `json:"Created"`
	Config  struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Status    string `json:"Status"`
		Running   bool   `json:"Running"`
		ExitCode  int    `json:"ExitCode"`
		OOMKilled bool   `json:"OOMKilled"`
	} `json:"State"`
}

// ContainerSummary is one entry of GET /containers/json.
type ContainerSummary struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Created int64             `json:"Created"`
	Labels  map[string]string `json:"Labels"`
	State   string            `json:"State"`
}

// VolumeCreate is the body of POST /volumes/create. Driver options are not
// part of the subset: with the local driver they can bind any host path.
type VolumeCreate struct {
	Name   string            `json:"Name"`
	Driver string            `json:"Driver,omitempty"`
	Labels map[string]string `json:"Labels"`
}

// Volume is one entry of GET /volumes.
type Volume struct {
	Name      string            `json:"Name"`
	Labels    map[string]string `json:"Labels"`
	CreatedAt string            `json:"CreatedAt"`
}

// VolumeList is the answer to GET /volumes.
type VolumeList struct {
	Volumes []Volume `json:"Volumes"`
}

// VolumeInfo is the part of GET /volumes/{name} whisker reads.
type VolumeInfo struct {
	Name   string            `json:"Name"`
	Labels map[string]string `json:"Labels"`
}

// ErrorResponse is the body of an Engine API error.
type ErrorResponse struct {
	Message string `json:"message"`
}
