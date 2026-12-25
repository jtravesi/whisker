// What the page of a gray box scan says about its session (F-008, design:
// ScanDetail04). What the target said is data: it is only shown as text
// (SEC-16).

import { explain, STEP_LABELS } from "../logintests/format.ts";
import type { Method } from "../testusers/format.ts";
import { formatDuration, formatSeconds, hhmm, type ScanJob } from "./format.ts";

type Session = NonNullable<ScanJob["session"]>;
type Problem = NonNullable<ScanJob["sign_in_problem"]>;

/** How many times whisker tries to sign in again before it gives up. */
const TRIES = 3;

interface SessionText {
  tone: "accent" | "success" | "warning" | "danger";
  icon: "running" | "check" | "refresh" | "cross";
  /** The chip. */
  state: string;
  line: string;
}

const lowerFirst = (text: string) => text.charAt(0).toLowerCase() + text.slice(1);
const withoutStop = (text: string) => text.replace(/\.$/, "");

/** Why it could not sign in, without a full stop. */
function reasonTitle(p: Problem, method: Method): string {
  return withoutStop(explainProblem(p, method).title);
}

function explainProblem(p: Problem, method: Method) {
  return explain(
    {
      ...p,
      steps: p.step ? [{ step: p.step, state: "failed" }] : [],
      time_limit_seconds: 180,
    },
    method,
  );
}

/** The session of a job: as it goes or, once the job has ended, as it was. */
export function sessionText(
  session: Session,
  method: Method,
  running: boolean,
  now: number,
): SessionText | null {
  const renewed =
    session.renewals > 0
      ? `renewed ${session.renewals} ${session.renewals === 1 ? "time" : "times"}`
      : "";
  const worked = session.checked_at
    ? `It last worked at ${hhmm(new Date(session.checked_at))}. `
    : "";
  const lost = session.lost_seconds
    ? `without a session for ${formatSeconds(session.lost_seconds)}`
    : "";
  switch (session.state) {
    case "signing_in":
      // It ended before knowing.
      if (!running) return null;
      return session.attempt
        ? {
            tone: "warning",
            icon: "refresh",
            state: "Signing in again…",
            line: `${worked}Signing in, attempt ${session.attempt} of ${TRIES}.`,
          }
        : { tone: "accent", icon: "running", state: "Signing in…", line: "" };
    case "signed_in": {
      const parts = running
        ? [
            session.checked_at ? `last checked ${agoText(session.checked_at, now)}` : "",
            renewed,
            lost,
            endText(session.ends_at, method, now),
          ]
        : [renewed || "never renewed", lost];
      const line = parts.filter(Boolean).join(" · ");
      return {
        tone: "success",
        icon: "check",
        state: running ? "Signed in" : "Signed in until the end",
        line: line.charAt(0).toUpperCase() + line.slice(1),
      };
    }
    case "lost": {
      const why =
        method === "token"
          ? "whisker cannot renew a pasted token or cookie."
          : session.reason
            ? `Could not sign in again after ${TRIES} attempts: ${lowerFirst(reasonTitle({ reason: session.reason }, method))}.`
            : "It was lost again and again right after signing in.";
      return {
        tone: "danger",
        icon: "cross",
        state: "Session lost",
        line: `${worked}${why} ZAP stopped.`,
      };
    }
  }
}

/** The clocks of whisker and of this computer may differ a little. */
function agoText(at: string, now: number): string {
  const seconds = Math.max(0, Math.round((now - Date.parse(at)) / 1000));
  return `${formatSeconds(seconds)} ago`;
}

function endText(at: string | undefined, method: Method, now: number): string {
  if (!at || Date.parse(at) <= now) return "";
  const left = formatDuration(new Date(now).toISOString(), at);
  return method === "token" ? `ends in ${left}` : `next renewal in ${left}`;
}

/** Why a scan could not sign in (design: ScanDetail04, Could not sign in). */
export function signInFailure(
  p: Problem,
  user: { name: string; method: Method },
): { label: string; text: string } {
  switch (p.reason) {
    case "certificate_expired":
      return {
        label: "Certificate expired",
        text: `The client certificate of ${user.name} has expired. No request was sent.`,
      };
    case "credentials_unreadable":
      return {
        label: "Credentials cannot be read",
        text: `The key of whisker changed since the credentials of ${user.name} were typed. No request was sent.`,
      };
    default: {
      const at = p.step ? ` at step “${STEP_LABELS[p.step]}”` : "";
      const { text } = explainProblem(p, user.method);
      return {
        label: "Could not sign in",
        text: `${reasonTitle(p, user.method)}${at}. ${text} Nothing was crawled. No findings.`,
      };
    }
  }
}
