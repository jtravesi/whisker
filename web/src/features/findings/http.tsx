import { useLayoutEffect, useRef, useState, type ReactNode } from "react";

import type { components } from "../../api/schema.gen.ts";
import { Icon } from "../../components/icons.tsx";
import { Button, SrOnly } from "../../components/ui.tsx";
import { formatBytes, formatCount } from "../scans/format.ts";
import a from "../users/admin.module.css";
import s from "./findings.module.css";
import type { FindingLocation } from "./format.ts";
import { markEvidence, markParameter, type Part } from "./highlight.ts";
import { CopyButton, FoundAsChips } from "./parts.tsx";

// An HTTP finding: where it is, the request and the response that show it,
// and the URLs affected (designs: FindingDetail and FindingHttp). All of it
// comes from the scanned application: plain text, never links (SEC-16).

type Evidence = components["schemas"]["HttpEvidence"];
type Message = components["schemas"]["HttpMessage"];

export function HttpPanel({
  http,
  evidence,
}: {
  http: NonNullable<FindingLocation["http"]>;
  evidence: Evidence | undefined;
}) {
  const request = markParameter(evidence?.request.text ?? "", http.parameter);
  const hidden =
    evidence?.found_as.signed_in &&
    [evidence.request.text, evidence.response.text].some((x) => x.includes("[hidden]"));
  return (
    <>
      <div className={s.pathRow}>
        <span className={s.method}>{http.method}</span>
        <span className={s.path}>
          <bdi>{http.url}</bdi>
        </span>
      </div>
      <dl className={s.httpFacts}>
        <Fact label="Parameter">
          {http.parameter ? (
            <span className={s.path}>{http.parameter}</span>
          ) : (
            <span className={s.noCode}>None</span>
          )}
        </Fact>
        {evidence?.text && (
          <Fact label="Evidence">
            <span className={s.path}>{evidence.text}</span>
          </Fact>
        )}
        {evidence && (
          <Fact label="Found as">
            <FoundAsChips list={[evidence.found_as]} />
          </Fact>
        )}
      </dl>
      {evidence && (
        <>
          <MessagePanel
            title="Evidence request"
            marked="parameter highlighted"
            message={evidence.request}
            parts={request}
            // The parameter can be a header that the response lacks.
            open={request.some((p) => p.marked)}
          />
          <MessagePanel
            title="Evidence response"
            marked="evidence highlighted"
            message={evidence.response}
            parts={markEvidence(evidence.response.text, evidence.text)}
            open
          />
          {hidden && (
            <span className={s.descriptionNote}>
              whisker replaced the test user’s credentials and session tokens with{" "}
              <span className={s.path}>[hidden]</span> before storing these.
            </span>
          )}
        </>
      )}
    </>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={s.field}>
      <dt className={s.fieldLabel}>{label}</dt>
      <dd className={s.fieldValue}>{children}</dd>
    </div>
  );
}

/** A request or a response, which scrolls to what it highlights. */
function MessagePanel({
  title,
  marked,
  message,
  parts,
  open,
}: {
  title: string;
  /** Said next to the title when something is highlighted. */
  marked: string;
  message: Message;
  parts: Part[];
  open: boolean;
}) {
  const text = useRef<HTMLPreElement>(null);
  useLayoutEffect(() => {
    const first = text.current?.querySelector("mark");
    // With some lines before it.
    if (text.current && first) text.current.scrollTop = first.offsetTop - 80;
  }, [message.text]);
  return (
    <details className={s.message} open={open}>
      <summary>
        <span className={s.messageArrow}>
          <Icon name="chevronDown" size={14} />
        </span>
        {title}
        {parts.some((p) => p.marked) && <span className={s.messageHint}>· {marked}</span>}
      </summary>
      {/* It scrolls, so the keyboard has to reach it. */}
      <pre ref={text} className={s.messageText} tabIndex={0} aria-label={title}>
        {parts.map((p, i) =>
          p.marked ? (
            <mark key={i} className={s.mark}>
              {p.text}
            </mark>
          ) : (
            p.text
          ),
        )}
      </pre>
      {message.binary && (
        <div className={s.messageNote}>
          Binary body ({message.binary.type}, {formatBytes(message.binary.size)}) not shown.
        </div>
      )}
      {message.cut && (
        <div className={s.messageNote}>It was longer: whisker keeps the first 16 KB.</div>
      )}
    </details>
  );
}

/** With more URLs than this, there is a filter and the rest are hidden. */
const SHOWN = 10;

/** The URLs where a passive rule found the same (design: FindingHttp). */
export function AffectedUrls({ evidence }: { evidence: Evidence }) {
  const [filter, setFilter] = useState("");
  const [all, setAll] = useState(false);
  const { urls, urls_total: total } = evidence;
  const long = urls.length > SHOWN;
  const wanted = filter.trim().toLowerCase();
  const match = urls.filter((u) => u.toLowerCase().includes(wanted));
  const shown = all ? match : match.slice(0, SHOWN);
  return (
    <section className={s.section} aria-labelledby="finding-urls">
      <h3 id="finding-urls" className={s.sectionTitle}>
        Affected URLs · {formatCount(total)}
      </h3>
      {long && (
        <div className={a.filters}>
          <label className={a.search}>
            <Icon name="search" />
            <SrOnly>Filter URLs</SrOnly>
            <input
              type="search"
              placeholder="Filter URLs…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </label>
        </div>
      )}
      <ul className={s.urls}>
        {shown.map((u) => (
          <li key={u} className={s.path}>
            <bdi>{u}</bdi>
          </li>
        ))}
      </ul>
      {long && (
        <>
          <div className={s.pathRow}>
            {match.length > SHOWN && (
              <Button variant="secondary" className={a.pagerButton} onClick={() => setAll(!all)}>
                {all ? "Show fewer" : `Show all ${formatCount(match.length)}`}
              </Button>
            )}
            <CopyButton label="Copy list" text={match.join("\n")} disabled={match.length === 0} />
          </div>
          <span className={s.descriptionNote} aria-live="polite">
            {match.length === 0
              ? "No URL matches the filter."
              : `Showing ${formatCount(shown.length)} of ${formatCount(match.length)}${wanted ? " that match" : ""}. The same issue was found on every URL.`}
          </span>
        </>
      )}
      {total > urls.length && (
        <span className={s.descriptionNote}>
          whisker keeps the first {formatCount(urls.length)} of {formatCount(total)} URLs.
        </span>
      )}
    </section>
  );
}
