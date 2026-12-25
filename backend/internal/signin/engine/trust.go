package engine

import (
	"errors"
	"slices"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// What a job writes is not trusted (SEC-15): a page may have taken over its
// browser. The worker checks here that it is something that it can be, and
// hides and cuts its texts again.
const (
	maxURL   = 2048
	maxName  = 100
	maxNames = 20
)

var errResult = errors.New("the job wrote a result that it cannot write")

var (
	failures = []Reason{
		ReasonPage, ReasonField, ReasonCredentials, ReasonCode, ReasonCertificate, ReasonPerson, ReasonHost, ReasonNoSession, ReasonTimeout,
	}
	doubts = []Reason{ReasonSame, ReasonCheck}
	// problems are the reasons of the gateway that are not already one of
	// signing in.
	problems = []gateway.Reason{
		gateway.ReasonPath, gateway.ReasonPathAmbiguous, gateway.ReasonHostMismatch, gateway.ReasonProtocol, gateway.ReasonMalformed,
		gateway.ReasonTooLarge, gateway.ReasonAddress, gateway.ReasonAddressNotApproved, gateway.ReasonSignInLimit,
		gateway.ReasonUnresolved, gateway.ReasonUnreachable, gateway.ReasonCertificate, gateway.ReasonNoResponse,
		gateway.ReasonClientCertificate, gateway.ReasonGateway,
	}
)

// Verify checks a result that a job with these steps wrote. The host and the
// picture are for the caller.
func (r *Result) Verify(steps []Step, hide *signin.Hider) error {
	// A page can ask for a code that the test user has no seed for.
	coded := r.Step == StepCode && r.Reason == ReasonPerson && slices.Contains(steps, StepPassword)
	if !slices.Contains(steps, r.Step) && !coded || r.Index != nil && (*r.Index < 0 || *r.Index > 1000) {
		return errResult
	}
	switch r.Status {
	case Passed:
		if r.Proof == nil || r.Reason != "" {
			return errResult
		}
		r.Index, r.Detail, r.Gateway, r.URL, r.Host, r.Picture = nil, "", "", "", nil, nil
	case NotConfirmed, Failed:
		if r.Proof != nil || !slices.Contains(map[Status][]Reason{NotConfirmed: doubts, Failed: failures}[r.Status], r.Reason) {
			return errResult
		}
		r.Ends = nil
	default:
		return errResult
	}
	show := func(s *string, most int) { *s = Cut(hide.Hide(*s), most) }
	show(&r.Detail, maxDetail)
	show(&r.URL, maxURL)
	if !slices.Contains(problems, gateway.Reason(r.Gateway)) {
		r.Gateway = ""
	}
	if r.Host != nil && (r.Reason != ReasonHost || hide.Hide(r.Host.Name) != r.Host.Name) {
		r.Host = nil
	}
	if r.Ends != nil && r.Ends.Year() > 9999 {
		r.Ends = nil
	}
	if p := r.Proof; p != nil {
		show(&p.URL, maxURL)
		show(&p.Shows, maxDetail)
		show(&p.Lacks, maxDetail)
		for _, a := range []*Answer{&p.With, &p.Without} {
			show(&a.Location, maxURL)
			if a.Status < 0 || a.Status > 999 {
				a.Status = 0
			}
		}
		for _, names := range []*[]string{&p.Cookies, &p.Headers} {
			*names = (*names)[:min(len(*names), maxNames)]
			for i := range *names {
				show(&(*names)[i], maxName)
			}
		}
	}
	return nil
}

// Verify leaves in the state of a session only what it can have. now is the
// clock of the worker, which is the one of its containers.
func (s Session) Verify(now time.Time) (Session, bool) {
	if !slices.Contains([]SessionState{SessionSigningIn, SessionSignedIn, SessionLost}, s.State) ||
		s.Attempt < 0 || s.Attempt > maxTries || s.Renewals < 0 || s.Renewals > 1<<30 || s.LostSeconds < 0 || s.LostSeconds > 1<<30 {
		return Session{}, false
	}
	if s.Checked.After(now.Add(time.Minute)) || s.Checked.Before(now.AddDate(0, 0, -30)) {
		s.Checked = time.Time{}
	}
	if s.Ends.Before(now.AddDate(0, 0, -30)) || s.Ends.Year() > 9999 {
		s.Ends = time.Time{}
	}
	if !slices.Contains(failures, s.Reason) && !slices.Contains(doubts, s.Reason) {
		s.Reason = ""
	}
	return s, true
}
