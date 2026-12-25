// Package driver runs one ZAP job inside its container (F-007). It starts
// ZAP, tells it what to do through its local API, and writes what it found in
// the format of internal/zap/report.
//
// ZAP has a file format for this (its Automation Framework), but it says
// nothing until the end. This way a job shows how it goes, and one that runs
// out of time still gives what it found.
package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

// contextName is the name of the scope inside ZAP.
const contextName = "scan"

const (
	// Free space in /tmp, where ZAP keeps what it visits: with less than the
	// first the crawl ends, and with less than the second, everything does.
	crawlSpace = 0.35
	minSpace   = 0.08
	// Threads of the active scan. Each one may have a browser.
	activeThreads = 3
	maxDepth      = 10
	// missedDepth is how far links are followed to find what the browser missed.
	missedDepth  = 2
	browserTries = 2
	// maxFailures is how many times in a row ZAP may not say how it goes.
	maxFailures = 5
	// startPolls is how many polls the crawl with a browser has to start.
	startPolls = 10
	// quiet is how many polls a crawler has to end once it is told to.
	quiet = 30
)

// errStopped ends a phase because the job has no more time or space.
var errStopped = errors.New("stopped")

type job struct {
	cfg   report.Config
	zap   *api
	dead  <-chan struct{}
	log   *slog.Logger
	out   *writer
	poll  time.Duration
	space func() float64
	start time.Time
	// keeper has the session, in a gray box scan, and lost closes when there
	// is none any more.
	keeper *engine.Keeper
	lost   <-chan struct{}

	// stopped is one of report's reasons, once the job must end.
	stopped string
	last    report.Progress
	end     report.End
}

// Run runs the job. An error means that there is no result. creds are only for
// a gray box scan.
func Run(ctx context.Context, cfg report.Config, creds engine.Credentials, out io.Writer, log *slog.Logger) error {
	start := time.Now()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lines := &writer{w: out, left: cfg.OutputBytes}
	var keeper *engine.Keeper
	var addr *net.TCPAddr
	var err error
	socket := filepath.Join(report.ScanDir, gateway.ScanSocket)
	if cfg.SignIn == nil {
		addr, err = forward(ctx, socket)
	} else if keeper, err = engine.Keep(ctx, *cfg.SignIn, creds, socket, engine.Options{
		Full: cfg.Full,
		Say:  func(s engine.Session) { _ = lines.line(report.Line{Session: &s}) },
		Code: func(n int64) error { return lines.line(report.Line{Code: n}) },
	}, log); err == nil {
		addr = keeper.Addr()
	}
	if err != nil {
		return err
	}
	zap, dead, stop, err := launch(ctx, cfg, addr)
	if err != nil {
		return err
	}
	defer stop()
	j := &job{cfg: cfg, zap: zap, dead: dead, log: log, poll: time.Second, space: freeSpace, start: start, out: lines}
	if keeper != nil {
		j.keeper, j.lost = keeper, keeper.Lost()
	}
	return j.run(ctx)
}

func (j *job) run(ctx context.Context) error {
	if err := j.configure(ctx); err != nil {
		return err
	}
	if j.keeper != nil {
		j.progress(report.SigningIn, 0)
		if failed, err := j.keeper.Start(); err != nil {
			return err
		} else if failed != nil {
			failed.Picture = nil
			j.end.SignIn = failed
			return j.out.line(report.Line{End: &j.end})
		}
	}
	j.progress(report.Crawling, 0)
	reason, err := j.reach(ctx)
	if err != nil {
		return err
	}
	if j.gone() {
		return j.collect(ctx)
	}
	if reason != "" {
		j.end.Unreached = reason
		return j.out.line(report.Line{End: &j.end})
	}
	phases := []func(context.Context) error{j.crawl, j.passive}
	if j.cfg.Full {
		phases = append(phases, j.active, j.passive)
	}
	for _, phase := range phases {
		if err := phase(ctx); errors.Is(err, errStopped) {
			j.log.Warn("the job ends early", "reason", j.stopped, "phase", j.last.Phase)
			if j.keeper != nil {
				j.keeper.Stop() // or ZAP would wait for it
			}
			j.halt(ctx)
			break
		} else if err != nil {
			return err
		}
	}
	if j.keeper != nil {
		j.gone()
		j.keeper.Stop()
	}
	return j.collect(ctx)
}

// gone says whether there is no session any more, which ends the job. What
// ZAP was doing may have ended before because of that.
func (j *job) gone() bool {
	select {
	case <-j.lost:
		if j.stopped == "" {
			j.stopped = report.StoppedSession
		}
		return true
	default:
		return false
	}
}

// halt stops all that ZAP is doing, to read what it found until now.
func (j *job) halt(ctx context.Context) {
	for _, action := range []string{"spider/action/stopAllScans", "ajaxSpider/action/stop", "ascan/action/stopAllScans"} {
		if err := j.zap.call(ctx, action, nil, nil); err != nil {
			j.log.Warn("ZAP did not stop", "error", err)
		}
	}
	for range quiet {
		var out struct{ Status string }
		if err := j.zap.call(ctx, "ajaxSpider/view/status", nil, &out); err == nil && out.Status == "stopped" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(j.poll):
		}
	}
}

// wait calls done every poll until it says true, or the job has to end. ZAP
// may be too busy to answer: only when it does not for a while, the job ends.
func (j *job) wait(ctx context.Context, done func() (bool, error)) error {
	failures := 0
	for {
		ok, err := done()
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			failures++
			j.log.Warn("ZAP does not say how it goes", "error", err)
		case j.gone():
			return errStopped
		case ok:
			return nil
		default:
			failures = 0
		}
		switch {
		case failures == maxFailures:
			j.stopped = report.StoppedError
			return errStopped
		case j.elapsed() >= time.Duration(j.cfg.Total)*time.Second:
			j.stopped = report.StoppedTime
			return errStopped
		case j.space() < minSpace:
			j.stopped = report.StoppedSpace
			return errStopped
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-j.dead:
			return errors.New("ZAP stopped")
		case <-j.lost:
			j.gone()
			return errStopped
		case <-time.After(j.poll):
		}
	}
}

func (j *job) elapsed() time.Duration { return time.Since(j.start) }

func (j *job) progress(phase report.Phase, urls int) {
	p := report.Progress{Phase: phase, URLs: max(urls, j.last.URLs)}
	if p != j.last {
		j.last = p
		_ = j.out.line(report.Line{Progress: &p})
	}
}

func join(ids []int) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.Itoa(id)
	}
	return strings.Join(s, ",")
}

type option struct {
	name   string
	params map[string]string
}

func (j *job) configure(ctx context.Context) error {
	var version struct{ Version string }
	if err := j.zap.call(ctx, "core/view/version", nil, &version); err != nil {
		return err
	}
	start := report.Start{Version: version.Version}
	for _, kind := range []string{"pscan", "ascan"} {
		var list struct{ Scanners []struct{ ID string } }
		if err := j.zap.call(ctx, kind+"/view/scanners", nil, &list); err != nil {
			return err
		}
		for _, s := range list.Scanners {
			id, err := strconv.Atoi(s.ID)
			if err != nil {
				return fmt.Errorf("rule %q: %w", s.ID, err)
			}
			start.Rules = append(start.Rules, id)
		}
	}
	slices.Sort(start.Rules)
	if err := j.out.line(report.Line{Start: &start}); err != nil {
		return err
	}
	yes := strconv.FormatBool
	options := []option{
		{"pscan/action/disableAllScanners", nil},
		{"pscan/action/enableScanners", map[string]string{"ids": join(j.cfg.Passive)}},
		{"ascan/action/disableAllScanners", nil},
		{"context/action/newContext", map[string]string{"contextName": contextName}},
		{"spider/action/setOptionPostForm", map[string]string{"Boolean": yes(j.cfg.Full)}},
		{"spider/action/setOptionMaxDepth", map[string]string{"Integer": strconv.Itoa(maxDepth)}},
		{"ajaxSpider/action/setOptionBrowserId", map[string]string{"String": "firefox-headless"}},
		{"ajaxSpider/action/setOptionNumberOfBrowsers", map[string]string{"Integer": "1"}},
		{"ajaxSpider/action/setOptionMaxDuration", map[string]string{"Integer": strconv.FormatInt(max(j.cfg.Crawl/60, 1), 10)}},
	}
	if j.cfg.Full {
		options = append(options,
			option{"ascan/action/enableScanners", map[string]string{"ids": join(slices.Concat(j.cfg.Active, j.cfg.Helpers))}},
			option{"ascan/action/setOptionThreadPerHost", map[string]string{"Integer": strconv.Itoa(activeThreads)}},
			option{"ascan/action/setOptionHostPerScan", map[string]string{"Integer": "1"}},
		)
	}
	in, out := patterns(j.cfg)
	for _, re := range in {
		options = append(options, option{"context/action/includeInContext", map[string]string{"contextName": contextName, "regex": re}})
	}
	for _, re := range out {
		options = append(options, option{"context/action/excludeFromContext", map[string]string{"contextName": contextName, "regex": re}})
	}
	for _, o := range options {
		if err := j.zap.call(ctx, o.name, o.params, nil); err != nil {
			return err
		}
	}
	return nil
}

// patterns writes the scope as the regular expressions of a ZAP context.
func patterns(cfg report.Config) (include, exclude []string) {
	// A path as it is, and as a URL has it.
	path := func(p string) string {
		if p == "/" {
			return "(?:/.*)?"
		}
		escaped := (&url.URL{Path: p}).EscapedPath()
		return "(?:" + regexp.QuoteMeta(p) + "|" + regexp.QuoteMeta(escaped) + `)(?:[/?#].*)?`
	}
	for _, h := range cfg.Hosts {
		name := regexp.QuoteMeta(h.Name)
		if strings.Contains(h.Name, ":") {
			name = `\[` + name + `\]`
		}
		origin := "https?://" + name + ":" + strconv.Itoa(h.Port)
		if scheme := map[int]string{80: "http", 443: "https"}[h.Port]; scheme != "" {
			origin = "(?:" + origin + "|" + scheme + "://" + name + ")"
		}
		allowed := cfg.Allowed
		if len(allowed) == 0 {
			include = append(include, "^"+origin+"(?:[/?#].*)?$")
		}
		for _, p := range allowed {
			include = append(include, "^"+origin+path(p)+"$")
		}
	}
	for _, p := range cfg.Excluded {
		exclude = append(exclude, "(?i)^https?://[^/]+"+path(p)+"$")
	}
	return include, exclude
}

type zapMessage struct {
	RequestHeader, RequestBody, ResponseHeader, ResponseBody string
	// Timestamp is when it was sent, and RTT how long it took, in
	// milliseconds.
	Timestamp, RTT string
}

// times are when it was sent and answered.
func (m zapMessage) times() (sent, answered time.Time) {
	at, _ := strconv.ParseInt(m.Timestamp, 10, 64)
	took, _ := strconv.ParseInt(m.RTT, 10, 64)
	sent = time.UnixMilli(at)
	return sent, sent.Add(time.Duration(took) * time.Millisecond)
}

var gatewayHeader = regexp.MustCompile(`(?im)^` + gateway.Header + `:[ \t]*([a-z_]+)`)

// blockedBy returns the gateway's reason if it wrote the response, and not
// the application.
func (m zapMessage) blockedBy() string {
	if found := gatewayHeader.FindStringSubmatch(m.ResponseHeader); found != nil {
		return found[1]
	}
	return ""
}

// reach asks for the start URL. It returns the gateway's reason if the
// application never answers.
func (j *job) reach(ctx context.Context) (string, error) {
	const tries = 3
	for try := 1; ; try++ {
		var out struct{ AccessURL []zapMessage }
		err := j.zap.call(ctx, "core/action/accessUrl", map[string]string{"url": j.cfg.StartURL, "followRedirects": "false"}, &out)
		reason := string(gateway.ReasonNoResponse)
		if err == nil && len(out.AccessURL) > 0 && out.AccessURL[0].ResponseHeader != "" {
			reason = out.AccessURL[0].blockedBy()
		}
		if reason == "" || try == tries {
			return reason, ctx.Err()
		}
		j.log.Warn("the start URL does not answer", "reason", reason, "error", err)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-j.dead:
			return "", errors.New("ZAP stopped")
		case <-time.After(3 * j.poll):
		}
	}
}

func (j *job) found(ctx context.Context) (int, error) {
	var list struct{ Urls []string }
	if err := j.zap.call(ctx, "core/view/urls", nil, &list); err != nil {
		return 0, err
	}
	rules := scope.Scope{Hosts: j.cfg.Hosts, Allowed: j.cfg.Allowed, Excluded: j.cfg.Excluded}
	urls := map[string]bool{}
	for _, raw := range list.Urls {
		if l, ok := scope.Locate(raw); ok && rules.Check(l.Host, l.Escaped) == nil {
			urls[l.Text] = true
		}
	}
	return len(urls), nil
}

// crawl follows links and forms, and then uses a browser for what only
// JavaScript finds. It has a time limit of its own, which is not a failure.
func (j *job) crawl(ctx context.Context) error {
	limit := time.Duration(j.cfg.Crawl) * time.Second
	begin := time.Now()
	n := 0
	// until waits for a crawler, and tells it to end at its limit.
	until := func(limit time.Duration, status, idle, stop string, params map[string]string) (limited bool, err error) {
		polls := 0
		err = j.wait(ctx, func() (bool, error) {
			// Counting takes a while in a large site.
			if n++; n%5 == 1 {
				urls, err := j.found(ctx)
				if err != nil {
					return false, err
				}
				j.progress(report.Crawling, urls)
			}
			var out struct{ Status string }
			if err := j.zap.call(ctx, status, params, &out); err != nil {
				return false, err
			}
			if out.Status == idle {
				return true, nil
			}
			if limited {
				polls++
				return polls >= quiet, nil
			}
			if time.Since(begin) < limit && j.space() > crawlSpace {
				return false, nil
			}
			j.log.Info("the crawl reached its limit", "crawler", status, "free_space", j.space())
			if err := j.zap.call(ctx, stop, params, nil); err != nil {
				return false, err
			}
			limited = true
			return false, nil
		})
		return limited, err
	}
	links := func(limit time.Duration) error {
		var spider struct{ Scan string }
		if err := j.zap.call(ctx, "spider/action/scan", map[string]string{"url": j.cfg.StartURL, "contextName": contextName}, &spider); err != nil {
			return err
		}
		_, err := until(limit, "spider/view/status", "100", "spider/action/stop", map[string]string{"scanId": spider.Scan})
		return err
	}
	if err := links(limit / 2); err != nil {
		return err
	}
	pauses := j.pauses()
	// On a busy computer the browser may take too long to start.
	for try := 1; try <= browserTries; try++ {
		j.browse(true)
		if err := j.zap.call(ctx, "ajaxSpider/action/scan", map[string]string{"url": j.cfg.StartURL, "contextName": contextName}, nil); err != nil {
			return err
		}
		if err := j.browserStarts(ctx); err != nil {
			return err
		}
		limited, err := until(limit, "ajaxSpider/view/status", "stopped", "ajaxSpider/action/stop", nil)
		j.browse(false)
		if err != nil {
			return err
		}
		var results struct{ NumberOfResults string }
		if err := j.zap.call(ctx, "ajaxSpider/view/numberOfResults", nil, &results); err != nil {
			return err
		}
		// It finds at least the start URL, if it had the time.
		j.end.NoBrowser = results.NumberOfResults == "0" && !limited
		if !j.end.NoBrowser {
			break
		}
		j.log.Warn("the headless browser found nothing", "try", try)
	}
	// The browser goes on without the pages that take long, as they do while
	// the session is renewed. Then the links in those that it found are
	// followed, because ZAP starts from all the pages that it knows. Not far:
	// where any address has an answer, relative links make longer ones forever.
	if j.pauses() > pauses && time.Since(begin) < limit {
		if err := j.zap.call(ctx, "spider/action/setOptionMaxDepth", map[string]string{"Integer": strconv.Itoa(missedDepth)}, nil); err != nil {
			return err
		}
		if err := links(limit); err != nil {
			return err
		}
	}
	urls, err := j.found(ctx)
	if err != nil {
		return err
	}
	j.progress(report.Crawling, urls)
	return nil
}

// pauses is how many times the session has been renewed.
func (j *job) pauses() int {
	if j.keeper == nil {
		return 0
	}
	return j.keeper.Pauses()
}

// browse says that a new browser is about to crawl, or that it has ended.
func (j *job) browse(on bool) {
	if j.keeper != nil {
		j.keeper.Browse(on)
	}
}

// browserStarts waits until the crawl with a browser has started. ZAP answers
// before that, and until then its status is "stopped", as if it had ended.
func (j *job) browserStarts(ctx context.Context) error {
	polls := 0
	return j.wait(ctx, func() (bool, error) {
		var out struct{ Status, NumberOfResults string }
		if err := j.zap.call(ctx, "ajaxSpider/view/status", nil, &out); err != nil || out.Status == "running" {
			return err == nil, err
		}
		// It may have ended already.
		if err := j.zap.call(ctx, "ajaxSpider/view/numberOfResults", nil, &out); err != nil {
			return false, err
		}
		polls++
		return out.NumberOfResults != "0" || polls >= startPolls, nil
	})
}

// passive waits until the rules have read all the responses.
func (j *job) passive(ctx context.Context) error {
	if j.last.Phase == report.Crawling {
		j.progress(report.Passive, 0)
	}
	return j.wait(ctx, func() (bool, error) {
		var out struct{ RecordsToScan string }
		err := j.zap.call(ctx, "pscan/view/recordsToScan", nil, &out)
		return out.RecordsToScan == "0", err
	})
}

func (j *job) active(ctx context.Context) error {
	j.progress(report.Active, 0)
	var in struct{ Context struct{ ID string } }
	if err := j.zap.call(ctx, "context/view/context", map[string]string{"contextName": contextName}, &in); err != nil {
		return err
	}
	var scan struct{ Scan string }
	if err := j.zap.call(ctx, "ascan/action/scan", map[string]string{"contextId": in.Context.ID, "recurse": "true"}, &scan); err != nil {
		return err
	}
	err := j.wait(ctx, func() (bool, error) {
		var out struct{ Status string }
		err := j.zap.call(ctx, "ascan/view/status", map[string]string{"scanId": scan.Scan}, &out)
		return out.Status == "100", err
	})
	if err != nil {
		return err
	}
	finished, err := j.finished(ctx, scan.Scan)
	j.end.Rules = append(j.end.Rules, finished...)
	return err
}

// finished returns the active rules that ran until the end on every host.
func (j *job) finished(ctx context.Context, scan string) ([]int, error) {
	// A list of hosts, each one followed by its rules, in lists of texts:
	// name, ID, quality, status, time, requests, alerts.
	var out struct{ ScanProgress []json.RawMessage }
	if err := j.zap.call(ctx, "ascan/view/scanProgress", map[string]string{"scanId": scan}, &out); err != nil {
		return nil, err
	}
	done := map[int]bool{}
	for _, raw := range out.ScanProgress {
		var host struct {
			HostProcess []struct{ Plugin []string }
		}
		if json.Unmarshal(raw, &host) != nil {
			continue // the name of the host
		}
		for _, p := range host.HostProcess {
			if len(p.Plugin) < 4 {
				return nil, errors.New("ascan/view/scanProgress: unexpected answer")
			}
			id, err := strconv.Atoi(p.Plugin[1])
			if err != nil {
				return nil, fmt.Errorf("ascan/view/scanProgress: %w", err)
			}
			ok := p.Plugin[3] == "Complete"
			if before, seen := done[id]; seen {
				ok = ok && before
			}
			done[id] = ok
			if !ok {
				j.log.Warn("a rule did not finish", "rule", id, "status", p.Plugin[3])
			}
		}
	}
	maps.DeleteFunc(done, func(id int, ok bool) bool { return !ok || !slices.Contains(j.cfg.Active, id) })
	return slices.Sorted(maps.Keys(done)), nil
}
