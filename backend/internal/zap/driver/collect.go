package driver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

const alertPage = 500

// errFull: the output is over the limit of the job.
var errFull = errors.New("the output is over the limit")

// writer writes lines of JSON, up to a size, and nothing after the end.
type writer struct {
	mu    sync.Mutex
	w     io.Writer
	left  int64
	ended bool
	// repeated are the last progress and the last state of the session. The
	// worker only sees the last lines, so they are written again now and then.
	repeated [2]repeated
}

type repeated struct {
	line []byte
	ago  int
}

// repeatAfter is how many lines later, fewer than the worker sees.
const repeatAfter = 10

func (w *writer) line(l report.Line) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ended {
		return nil
	}
	// Room for the last line, which says that it did not fit.
	if int64(len(b))+1 > w.left && (l.End == nil || l.End.Stopped != report.StoppedOutput) {
		return errFull
	}
	w.left -= int64(len(b)) + 1
	w.ended = l.End != nil
	b = append(b, '\n')
	if l.Finding == nil && !w.ended {
		for i, is := range []bool{l.Progress != nil, l.Session != nil} {
			r := &w.repeated[i]
			if r.ago++; is {
				*r = repeated{line: b}
			} else if r.ago >= repeatAfter && int64(len(r.line)) < w.left {
				w.left -= int64(len(r.line))
				b, r.ago = slices.Concat(b, r.line), 0
			}
		}
	}
	_, err = w.w.Write(b)
	return err
}

type alert struct {
	PluginID, MessageID, Method, URL, Param, Evidence, Confidence string
}

// maxCases is how many cases of a finding are kept to choose which to show.
const maxCases = 20

type found struct {
	alert
	loc scope.Location
}

// group is the cases of one finding.
type group struct {
	rule  int
	cases []found
	urls  map[string]bool
}

var confidences = map[string]int{"low": 1, "medium": 2, "high": 3}

// collect writes the findings and the end of the output. It has to end before
// the container does, even if not everything is written.
func (j *job) collect(ctx context.Context) error {
	deadline := time.Now().Add(time.Duration(j.cfg.Collect) * time.Second)
	blocked, err := j.blocked(ctx, deadline)
	if err != nil {
		// Not worth losing the findings: best looks at each message too.
		j.log.Warn("ZAP did not say what the gateway answered", "error", err)
	}
	groups, err := j.groups(ctx, blocked)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if time.Now().After(deadline) {
			j.stopped = report.StoppedTime
			break
		}
		c, msg, err := j.best(ctx, g.cases)
		if err != nil {
			return err
		}
		if msg == nil {
			continue
		}
		f := report.Finding{
			Rule: g.rule, Method: c.Method, URL: c.loc.Text, Confidence: c.Confidence, URLTotal: len(g.urls),
			Param: report.Cut(report.Text(c.Param), report.MaxParam),
		}
		hide := func(s string) string { return s }
		if j.keeper != nil {
			sent, answered := msg.times()
			hide, f.Unsure = j.keeper.Hiding(sent, answered).Hide, j.keeper.Unsure(sent)
			msg.RequestHeader = j.keeper.Show(msg.RequestHeader, c.loc.Text)
			f.Param = report.Cut(report.Text(hide(c.Param)), report.MaxParam)
		}
		var asked, answered []string
		f.Request, asked = report.NewMessage(msg.RequestHeader, msg.RequestBody, hide)
		f.Response, answered = report.NewMessage(msg.ResponseHeader, msg.ResponseBody, hide)
		f.Evidence = report.Cut(report.HideIn(report.Text(hide(c.Evidence)), slices.Concat(asked, answered)), report.MaxEvidence)
		for u := range g.urls {
			f.URLs = append(f.URLs, u)
		}
		slices.Sort(f.URLs)
		f.URLs = f.URLs[:min(len(f.URLs), report.MaxURLs)]
		if err := j.out.line(report.Line{Finding: &f}); errors.Is(err, errFull) {
			j.stopped = report.StoppedOutput
			break
		} else if err != nil {
			return err
		}
	}
	j.end.Stopped, j.end.URLs = j.stopped, j.last.URLs
	if j.stopped == "" {
		// Each one reads every response, so all of them ran.
		j.end.Rules = append(j.end.Rules, j.cfg.Passive...)
	}
	err = j.out.line(report.Line{End: &j.end})
	if errors.Is(err, errFull) {
		return j.out.line(report.Line{End: &report.End{Stopped: report.StoppedOutput}})
	}
	return err
}

// best returns the clearest case that the application answered, and its
// message. A rule may take the gateway's answer for the application's.
func (j *job) best(ctx context.Context, cases []found) (found, *zapMessage, error) {
	slices.SortStableFunc(cases, func(a, b found) int { return confidences[b.Confidence] - confidences[a.Confidence] })
	var unsure *zapMessage
	var other found
	for _, c := range cases {
		var msg struct{ Message zapMessage }
		if err := j.zap.call(ctx, "core/view/message", map[string]string{"id": c.MessageID}, &msg); err != nil {
			return found{}, nil, err
		}
		if msg.Message.blockedBy() != "" {
			continue
		}
		if j.keeper != nil {
			if sent, _ := msg.Message.times(); j.keeper.Unsure(sent) {
				// Better one that surely had the session.
				if unsure == nil {
					other, unsure = c, &msg.Message
				}
				continue
			}
		}
		return c, &msg.Message, nil
	}
	return other, unsure, nil
}

// blocked returns the messages of the crawl that the gateway answered. ZAP
// reads all of them for this, so it may use half of the time.
func (j *job) blocked(ctx context.Context, deadline time.Time) (map[string]bool, error) {
	ctx, cancel := context.WithDeadline(ctx, time.Now().Add(time.Until(deadline)/2))
	defer cancel()
	var byHeader struct{ UrlsByHeaderRegex []struct{ ID string } }
	if err := j.zap.call(ctx, "search/view/urlsByHeaderRegex", map[string]string{"regex": `(?im)^` + gateway.Header + `:`}, &byHeader); err != nil {
		return nil, err
	}
	blocked := make(map[string]bool, len(byHeader.UrlsByHeaderRegex))
	for _, m := range byHeader.UrlsByHeaderRegex {
		blocked[m.ID] = true
	}
	return blocked, nil
}

// groups joins the alerts that are the same finding (F-011): those of a
// passive rule by host and parameter, and those of an active one also by
// method and path.
func (j *job) groups(ctx context.Context, blocked map[string]bool) ([]*group, error) {
	rules := scope.Scope{Hosts: j.cfg.Hosts, Allowed: j.cfg.Allowed, Excluded: j.cfg.Excluded}
	byKey := map[string]*group{}
	order := []*group{}
	for start := 0; ; start += alertPage {
		var page struct{ Alerts []alert }
		err := j.zap.call(ctx, "core/view/alerts", map[string]string{"start": strconv.Itoa(start), "count": strconv.Itoa(alertPage)}, &page)
		if err != nil {
			return nil, err
		}
		for _, a := range page.Alerts {
			rule, err := strconv.Atoi(a.PluginID)
			passive := slices.Contains(j.cfg.Passive, rule)
			a.Confidence = strings.ToLower(a.Confidence)
			if err != nil || (!passive && !slices.Contains(j.cfg.Active, rule)) || confidences[a.Confidence] == 0 || blocked[a.MessageID] {
				continue
			}
			if j.keeper != nil {
				a.URL = j.keeper.HideURL(a.URL)
			}
			loc, ok := scope.Locate(a.URL)
			if !ok || rules.Check(loc.Host, loc.Escaped) != nil {
				continue
			}
			key := []string{a.PluginID, loc.HostPort(), a.Param}
			if !passive {
				key = append(key, a.Method, scope.PathTemplate(loc.Path))
			}
			k := strings.Join(key, "\x00")
			g := byKey[k]
			if g == nil {
				g = &group{rule: rule, urls: map[string]bool{}}
				byKey[k] = g
				order = append(order, g)
			}
			if len(g.cases) < maxCases {
				g.cases = append(g.cases, found{a, loc})
			}
			g.urls[loc.Text] = true
		}
		if len(page.Alerts) < alertPage {
			return order, nil
		}
	}
}
