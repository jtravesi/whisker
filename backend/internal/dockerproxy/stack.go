package dockerproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

// composeProject is the label Compose puts on all that it creates.
const composeProject = "com.docker.compose.project"

// maxStackAnswer bounds an answer of the daemon about the stack.
const maxStackAnswer = 4 << 20

// Stack returns the networks and the published ports of the Compose project
// that the container self belongs to. The proxy asks for itself: no client
// can make it ask.
func (p *Proxy) Stack(ctx context.Context, self string) (stack.Info, error) {
	if !containerRef.MatchString(self) {
		return stack.Info{}, errors.New("invalid container name")
	}
	var me struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := p.ask(ctx, "/containers/"+self+"/json", nil, &me); err != nil {
		return stack.Info{}, err
	}
	project := me.Config.Labels[composeProject]
	if project == "" {
		return stack.Info{}, errors.New("this container is not part of a Compose project")
	}
	b, err := json.Marshal(map[string][]string{"label": {composeProject + "=" + project}})
	if err != nil {
		return stack.Info{}, err
	}
	ofProject := string(b)

	info := stack.Info{Networks: []netip.Prefix{}, Ports: []uint16{}}
	var networks []struct {
		IPAM struct {
			Config []struct {
				Subnet string `json:"Subnet"`
			} `json:"Config"`
		} `json:"IPAM"`
	}
	if err := p.ask(ctx, "/networks", url.Values{"filters": {ofProject}}, &networks); err != nil {
		return stack.Info{}, err
	}
	for _, n := range networks {
		for _, c := range n.IPAM.Config {
			if c.Subnet == "" {
				continue
			}
			subnet, err := netip.ParsePrefix(c.Subnet)
			if err != nil {
				return stack.Info{}, fmt.Errorf("network subnet: %w", err)
			}
			info.Networks = append(info.Networks, subnet.Masked())
		}
	}
	if len(info.Networks) == 0 {
		return stack.Info{}, errors.New("the Compose project has no networks")
	}

	// Stopped ones too: Compose creates them all before it starts any.
	var containers []struct {
		ID    string `json:"Id"`
		Ports []struct {
			PublicPort uint16 `json:"PublicPort"`
		} `json:"Ports"`
	}
	if err := p.ask(ctx, "/containers/json", url.Values{"all": {"1"}, "filters": {ofProject}}, &containers); err != nil {
		return stack.Info{}, err
	}
	for _, c := range containers {
		// The ones in use, chosen by Docker or by the operator.
		for _, port := range c.Ports {
			info.Ports = append(info.Ports, port.PublicPort)
		}
		if !fullID.MatchString(c.ID) {
			return stack.Info{}, errors.New("container list returned no id")
		}
		// And the ones it will use when it starts.
		var full struct {
			HostConfig struct {
				PortBindings map[string][]struct {
					HostPort string `json:"HostPort"`
				} `json:"PortBindings"`
			} `json:"HostConfig"`
		}
		err := p.ask(ctx, "/containers/"+c.ID+"/json", nil, &full)
		if docker.IsStatus(err, http.StatusNotFound) {
			continue // removed meanwhile
		}
		if err != nil {
			return stack.Info{}, err
		}
		for _, bindings := range full.HostConfig.PortBindings {
			for _, b := range bindings {
				if port, err := strconv.ParseUint(b.HostPort, 10, 16); err == nil {
					info.Ports = append(info.Ports, uint16(port))
				}
			}
		}
	}
	slices.Sort(info.Ports)
	info.Ports = slices.DeleteFunc(slices.Compact(info.Ports), func(port uint16) bool { return port == 0 })
	return info, nil
}

// ask reads a JSON answer of the daemon.
func (p *Proxy) ask(ctx context.Context, apiPath string, query url.Values, out any) error {
	resp, err := p.send(ctx, http.MethodGet, apiPath, query, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &docker.APIError{Status: resp.StatusCode, Message: "GET " + apiPath}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxStackAnswer)).Decode(out)
}

// WriteStack writes what belongs to the stack to the file.
func (p *Proxy) WriteStack(ctx context.Context, self, file string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	info, err := p.Stack(ctx, self)
	if err != nil {
		return err
	}
	info.WrittenAt = time.Now().UTC()
	return stack.Write(file, info)
}

// KeepStack writes the file again until ctx ends.
func (p *Proxy) KeepStack(ctx context.Context, self, file string) {
	t := time.NewTicker(stack.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := p.WriteStack(ctx, self, file); err != nil && ctx.Err() == nil {
				p.logger.ErrorContext(ctx, "the networks of the stack could not be written", "error", err)
			}
		}
	}
}
