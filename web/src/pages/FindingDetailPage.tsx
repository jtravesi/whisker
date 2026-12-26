import { useState } from "react";
import { Link, useLocation, useParams } from "react-router";

import { Chip, cx, Notice, SrOnly } from "../components/ui.tsx";
import { useVulnerability } from "../features/findings/api.ts";
import s from "../features/findings/findings.module.css";
import {
  CONFIDENCE_LABELS,
  cweLabel,
  linesText,
  locationText,
  owaspCode,
  secretPlace,
  toolLine,
  type FromList,
  type Vulnerability,
  type VulnerabilityDetail,
} from "../features/findings/format.ts";
import { AffectedUrls, HttpPanel } from "../features/findings/http.tsx";
import {
  CodePanel,
  DataFlow,
  CopyButton,
  DependencyPanel,
  FoundAsChips,
  SecretPanel,
  SeverityChip,
  StatusChip,
} from "../features/findings/parts.tsx";
import { CvssCard, ScorePanel } from "../features/findings/score.tsx";
import { ReportTexts } from "../features/findings/texts.tsx";
import { History, TriagePanel } from "../features/findings/triage.tsx";
import { canAnalyse, isArchived, type Project } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { formatCount, TOOLS } from "../features/scans/format.ts";
import a from "../features/users/admin.module.css";

/**
 * Finding detail (design: FindingDetail): one vulnerability with its header,
 * CVSS, CWE, OWASP and CAPEC, location, occurrences, report texts, triage and
 * history. What comes from the tool, the scanned code or people's comments is
 * rendered as text (SEC-16).
 */
export function FindingDetailPage() {
  const { project, me } = useProjectContext();
  const { findingId = "" } = useParams();
  const finding = useVulnerability(project.id, findingId);
  const from = useLocation().state as Partial<FromList> | null;

  if (finding.isPending) return null;
  const f = finding.data;
  if (!f) {
    return (
      <Notice tone="error" icon="alert">
        {finding.isError
          ? "The finding could not be loaded. Reload the page to try again."
          : "This finding does not exist, or you do not have access to it."}
      </Notice>
    );
  }
  const base = `/projects/${project.name}`;
  const canTriage = canAnalyse(project, me) && !isArchived(project);
  return (
    <>
      <div className={s.detailHead}>
        <Link
          to={{
            pathname: from?.all ? "/findings" : `${base}/findings`,
            search: from?.search ?? "",
          }}
          className={s.back}
        >
          ← Back to findings
        </Link>
        <div className={s.metaRow}>
          <SeverityChip severity={f.severity} large />
          <StatusChip status={f.status} />
          <span className={s.metaLabel}>Confidence</span>
          <strong className={s.metaValue}>{CONFIDENCE_LABELS[f.confidence]}</strong>
        </div>
        <h2 className={s.detailTitle}>{f.title}</h2>
        <div className={s.ruleRow}>
          <span className={s.ruleTool}>
            {toolLine(f)} {f.tool_version} ·{" "}
          </span>
          <span className={s.rule}>{f.rule_id}</span>
        </div>
        {f.found_as.length > 0 && (
          <div className={s.foundAs}>
            Found as <FoundAsChips list={f.found_as} />
          </div>
        )}
        <span className={s.seenIn}>
          First seen in scan <ScanLink scan={f.first_scan} base={base} /> · last seen in scan{" "}
          <ScanLink scan={f.last_scan} base={base} />
        </span>
      </div>
      {f.evidence?.session_lost && (
        <Notice tone="warning" icon="alert">
          <strong>Maybe tested without a session.</strong> Its request was sent while the session
          was lost in scan <ScanLink scan={f.last_scan} base={base} />. Check it by hand.
        </Notice>
      )}
      <div className={s.cards}>
        <CvssCard key={`cvss-${f.id}`} vulnerability={f} project={project} canAdjust={canTriage} />
        <section className={s.card} aria-label="CWE">
          <span className={s.cardLabel}>CWE</span>
          <ul className={s.cardList}>
            {f.weaknesses.map((w) => (
              <li key={w.id} className={s.cweItem}>
                <span className={s.cweBig}>{cweLabel(w.id)}</span>
                {w.name && <span className={s.cweName}>{w.name}</span>}
              </li>
            ))}
          </ul>
        </section>
        <section className={s.card} aria-label="OWASP Top 10:2025">
          <span className={s.cardLabel}>OWASP Top 10:2025</span>
          {f.owasp ? (
            <div className={s.cardList}>
              <span className={s.owaspCode}>{owaspCode(f.owasp.id)}</span>
              <span className={s.owaspName}>{f.owasp.name}</span>
            </div>
          ) : (
            <span className={s.notMapped}>Not mapped</span>
          )}
        </section>
        <CapecCard key={`capec-${f.id}`} patterns={f.attack_patterns} />
      </div>
      <LocationSection vulnerability={f} project={project} />
      {f.evidence && f.evidence.urls_total > 1 && (
        <AffectedUrls key={`urls-${f.id}`} evidence={f.evidence} />
      )}
      <div className={s.columns}>
        <div className={s.column}>
          <Occurrences vulnerability={f} base={base} />
          <ReportTexts key={f.id} project={project} vulnerability={f} canEdit={canTriage} />
          <History vulnerability={f} />
        </div>
        <div className={s.column}>
          <TriagePanel projectId={project.id} vulnerability={f} canTriage={canTriage} />
          <ScorePanel key={f.id} project={project} vulnerability={f} canAdjust={canTriage} />
        </div>
      </div>
    </>
  );
}

/** The location panel of the finding's category (design: FindingDetail, Location variants). */
function LocationSection({
  vulnerability: f,
  project,
}: {
  vulnerability: VulnerabilityDetail;
  project: Project;
}) {
  const { file = "", dependency, secret, http } = f.location;
  return (
    <section className={s.section} aria-labelledby="finding-location">
      <h3 id="finding-location" className={s.sectionTitle}>
        Location · {http ? "HTTP" : dependency ? "dependency" : secret ? "secret" : "code"}
      </h3>
      {http ? (
        <HttpPanel key={f.id} http={http} evidence={f.evidence} />
      ) : dependency ? (
        <DependencyPanel
          file={file}
          dependency={dependency}
          advisories={f.advisories}
          version={project.cvss_version}
        />
      ) : secret ? (
        <SecretPanel place={secretPlace(f.location)} type={secret.type} />
      ) : (
        <>
          <div className={s.pathRow}>
            <span className={s.path}>
              <bdi>{file}</bdi>
            </span>
            <span className={s.lines}>{linesText(f.location)}</span>
            <CopyButton label="Copy path" text={file} />
          </div>
          <CodePanel location={f.location} />
          {f.location.data_flow && <DataFlow flow={f.location.data_flow} />}
        </>
      )}
    </section>
  );
}

function ScanLink({ scan, base }: { scan: Vulnerability["first_scan"]; base: string }) {
  return <Link to={`${base}/scans/${scan.id}`}>#{scan.number}</Link>;
}

/** The scans that found it, newest first (design: FindingDetail, Occurrences). */
function Occurrences({
  vulnerability: f,
  base,
}: {
  vulnerability: VulnerabilityDetail;
  base: string;
}) {
  const shown = f.occurrences.length;
  const foundAs = f.occurrences.some((o) => o.found_as);
  return (
    <section className={s.section} aria-labelledby="finding-occurrences">
      <h3 id="finding-occurrences" className={s.sectionTitle}>
        Occurrences · {formatCount(f.occurrences_total)}
      </h3>
      <div className={a.tableWrap}>
        <table className={a.table}>
          <thead>
            <tr>
              <th scope="col">Tool</th>
              <th scope="col">Scan</th>
              {foundAs && <th scope="col">Found as</th>}
              <th scope="col">Location</th>
              <th scope="col">
                <SrOnly>New</SrOnly>
              </th>
            </tr>
          </thead>
          <tbody>
            {f.occurrences.map((o) => {
              const location = locationText(o);
              return (
                <tr key={o.scan.id}>
                  <td>{TOOLS[o.tool].name}</td>
                  <td>
                    <ScanLink scan={o.scan} base={base} />
                  </td>
                  {foundAs && <td>{o.found_as && <FoundAsChips list={[o.found_as]} />}</td>}
                  <td>
                    <span className={cx(s.location, s.locationWide)} title={location}>
                      <bdi>{location}</bdi>
                    </span>
                  </td>
                  <td>{o.new && <Chip tone="accent">New</Chip>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {shown < f.occurrences_total && (
        <span className={s.descriptionNote}>
          Showing the newest {formatCount(shown)} of {formatCount(f.occurrences_total)}.
        </span>
      )}
    </section>
  );
}

const PATTERNS_SHOWN = 3;

/**
 * The attack patterns MITRE relates to the CWE IDs (design: FindingDetail,
 * which draws one). They are not proof of anything here.
 */
function CapecCard({ patterns }: { patterns: VulnerabilityDetail["attack_patterns"] }) {
  const [all, setAll] = useState(false);
  const shown = all ? patterns : patterns.slice(0, PATTERNS_SHOWN);
  return (
    <section className={s.card} aria-label="CAPEC">
      <span className={s.cardLabel}>CAPEC · related attacks</span>
      {patterns.length === 0 ? (
        <span className={s.notMapped}>MITRE lists none for this weakness</span>
      ) : (
        <ul className={s.cardList}>
          {shown.map((x) => (
            <li key={x.id} className={s.cweItem}>
              <span className={s.cweBig}>CAPEC-{x.id}</span>
              <span className={s.owaspName}>{x.name}</span>
            </li>
          ))}
        </ul>
      )}
      {patterns.length > PATTERNS_SHOWN && (
        <button
          type="button"
          className={cx(s.restore, s.cardMore)}
          aria-expanded={all}
          onClick={() => setAll((x) => !x)}
        >
          {all ? "Show fewer" : `Show all ${patterns.length}`}
        </button>
      )}
    </section>
  );
}
