import { Link, useParams } from "react-router";

import { Notice } from "../components/ui.tsx";
import { useFinding } from "../features/findings/api.ts";
import s from "../features/findings/findings.module.css";
import {
  CONFIDENCE_LABELS,
  cweLabel,
  formatScore,
  linesText,
  owaspCode,
  rating,
  scores,
  secretPlace,
  toolLine,
  type Finding,
} from "../features/findings/format.ts";
import {
  CodePanel,
  CopyPathButton,
  DependencyPanel,
  EstimatedTag,
  SecretPanel,
  SeverityChip,
} from "../features/findings/parts.tsx";
import type { Project } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { useScan } from "../features/scans/api.ts";

/**
 * Finding detail (design: FindingDetail, 0.1 frame): header, CVSS, CWE and
 * OWASP, code location and description, read-only. Everything shown comes
 * from the tool or the scanned code and is rendered as text (SEC-16).
 */
export function FindingDetailPage() {
  const { project } = useProjectContext();
  const { findingId = "" } = useParams();
  const finding = useFinding(project.id, findingId);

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
  return (
    <>
      <div className={s.detailHead}>
        <Link to={`${base}/findings?scan=${f.scan_id}`} className={s.back}>
          ← Back to findings
        </Link>
        <div className={s.metaRow}>
          <SeverityChip severity={f.severity} large />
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
        <FoundIn projectId={project.id} scanId={f.scan_id} base={base} />
      </div>
      <div className={s.cards}>
        <CvssCard finding={f} project={project} />
        <section className={s.card} aria-label="CWE">
          <span className={s.cardLabel}>CWE</span>
          <ul className={s.cardList}>
            {f.cwe.map((id) => (
              <li key={id} className={s.cweBig}>
                {cweLabel(id)}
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
      </div>
      <LocationSection finding={f} />
      <section className={s.section} aria-labelledby="finding-description">
        <h3 id="finding-description" className={s.sectionTitle}>
          Description
        </h3>
        <p className={s.description}>{f.description}</p>
        <span className={s.descriptionNote}>Text from the tool, shown as plain text.</span>
      </section>
    </>
  );
}

/** The location panel of the finding's category (design: FindingDetail, Location variants). */
function LocationSection({ finding: f }: { finding: Finding }) {
  const { file, dependency, secret } = f.location;
  return (
    <section className={s.section} aria-labelledby="finding-location">
      <h3 id="finding-location" className={s.sectionTitle}>
        Location · {dependency ? "dependency" : secret ? "secret" : "code"}
      </h3>
      {dependency ? (
        <DependencyPanel id={f.rule_id} file={file} dependency={dependency} />
      ) : secret ? (
        <SecretPanel place={secretPlace(f.location)} type={secret.type} />
      ) : (
        <>
          <div className={s.pathRow}>
            <span className={s.path}>
              <bdi>{file}</bdi>
            </span>
            <span className={s.lines}>{linesText(f.location)}</span>
            <CopyPathButton path={file} />
          </div>
          <CodePanel location={f.location} />
        </>
      )}
    </section>
  );
}

/** "Found in scan #13"; shares the scan detail page's query. */
function FoundIn({ projectId, scanId, base }: { projectId: string; scanId: string; base: string }) {
  const scan = useScan(projectId, scanId);
  if (!scan.data) return null;
  return (
    <span className={s.foundIn}>
      Found in scan <Link to={`${base}/scans/${scanId}`}>#{scan.data.number}</Link>
    </span>
  );
}

/** Both CVSS versions; the project's version is shown first (design: FindingDetail). */
function CvssCard({ finding, project }: { finding: Finding; project: Project }) {
  const { shown, other } = scores(finding, project.cvss_version);
  return (
    <section className={s.card} aria-label="CVSS">
      <span className={s.cardLabel}>CVSS · shown version {shown.version}</span>
      <div className={s.cardBody}>
        <div className={s.scoreRow}>
          <span className={s.bigScore}>{formatScore(shown.score)}</span>
          <div className={s.scoreVersion}>
            <span className={s.versionLabel}>CVSS {shown.version}</span>
            <SeverityChip severity={rating(shown.score)} />
          </div>
          {shown.estimated && (
            <span className={s.estimatedFrom}>
              {shown.version} estimated from {shown.basis}
            </span>
          )}
        </div>
        <span className={s.vector}>{shown.vector}</span>
        <span className={s.otherScore}>
          CVSS {other.version} <strong>{formatScore(other.score)}</strong>
          {other.estimated && " "}
          <EstimatedTag score={other} />
        </span>
        <span className={`${s.vector} ${s.vectorOther}`}>{other.vector}</span>
      </div>
    </section>
  );
}
