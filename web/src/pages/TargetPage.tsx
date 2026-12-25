import { useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";

import { Button, Notice } from "../components/ui.tsx";
import { canAnalyse, canManage, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { useTargetScans } from "../features/scans/api.ts";
import { formatDateTime, INTENSITY_LABELS } from "../features/scans/format.ts";
import { StatusChip } from "../features/scans/parts.tsx";
import {
  justSaved,
  useAuthorisations,
  useTarget,
  useWaitingAddresses,
} from "../features/targets/api.ts";
import {
  changesText,
  hostText,
  scopeOf,
  scopeSummary,
  recordedText,
  type Authorisation,
  type Target,
} from "../features/targets/format.ts";
import { HostNotices } from "../features/targets/HostNotices.tsx";
import {
  ApprovalChip,
  AuthorisationChip,
  Card,
  Fact,
  Person,
  ScopeView,
  SignInHosts,
  TargetActions,
} from "../features/targets/parts.tsx";
import {
  ApproveDialog,
  AuthoriseDialog,
  DeleteTargetDialog,
} from "../features/targets/TargetDialogs.tsx";
import s from "../features/targets/targets.module.css";
import { TestUsersPanel } from "../features/testusers/TestUsersPanel.tsx";
import a from "../features/users/admin.module.css";

/**
 * A target with its test users, its scope and its authorisation (designs:
 * Targets, target page; TargetUsers).
 */
export function TargetPage() {
  const { project, me } = useProjectContext();
  const { targetId = "" } = useParams();
  const target = useTarget(project.id, targetId);
  const navigate = useNavigate();
  const location = useLocation();
  const [dialog, setDialog] = useState<"authorise" | "delete" | null>(null);
  const [recorded, setRecorded] = useState(false);
  const manager = canManage(project, me);
  const analyst = canAnalyse(project, me);
  const editable = manager && !isArchived(project);
  const base = `/projects/${project.name}/targets`;

  if (target.isPending) return null;
  const t = target.data;
  if (!t) {
    return (
      <Notice tone="error" icon="alert">
        {target.isError
          ? "The target could not be loaded. Reload the page to try again."
          : "This target does not exist."}
      </Notice>
    );
  }
  const authorise = () => {
    setRecorded(false);
    setDialog("authorise");
  };
  return (
    <>
      <div className={s.targetHead}>
        <div className={s.targetTitles}>
          <h2 className={`${s.pageTitle} ${s.name}`}>{t.name}</h2>
          <div className={s.targetLine}>
            <span className={s.url}>{t.start_url}</span>
            <AuthorisationChip state={t.authorisation_state} />
            <ApprovalChip target={t} />
          </div>
        </div>
        {editable && (
          <TargetActions
            target={t}
            project={project.name}
            onAuthorise={authorise}
            onDelete={() => setDialog("delete")}
          />
        )}
      </div>
      {!manager && (
        <Notice tone="info" icon="lock">
          You can read this target. Managers of the project can change it.
        </Notice>
      )}
      {recorded && (
        <Notice tone="success" icon="check">
          {recordedText(t.name, t.hosts)}
        </Notice>
      )}
      <HostNotices projectId={project.id} target={t} editable={editable} />
      <TestUsersPanel
        projectId={project.id}
        projectName={project.name}
        target={t}
        manager={manager}
        analyst={analyst}
        editable={editable}
        testable={analyst && !isArchived(project)}
      />
      <div className={s.columns}>
        <div className={s.stack}>
          <Card title="Scope">
            <ScopeView scope={scopeOf(t)} limits={t} />
          </Card>
          <SignInHosts
            hosts={t.sign_in_hosts}
            action={
              editable && (
                <Link to={`${base}/${t.id}/edit`} aria-label="Edit sign-in hosts">
                  Edit
                </Link>
              )
            }
          />
          <RecentScans projectId={project.id} projectName={project.name} targetId={t.id} />
        </div>
        <AuthorisationCard
          projectId={project.id}
          target={t}
          {...(editable ? { onAuthorise: authorise } : {})}
        />
      </div>
      {justSaved(location.state) && me.global_role === "admin" && <ApproveOnSave targetId={t.id} />}
      {dialog === "authorise" && (
        <AuthoriseDialog
          projectId={project.id}
          target={t}
          onClose={() => setDialog(null)}
          onRecorded={() => {
            setRecorded(true);
            setDialog(null);
          }}
        />
      )}
      {dialog === "delete" && (
        <DeleteTargetDialog
          projectId={project.id}
          target={t}
          onClose={() => setDialog(null)}
          onDeleted={() => void navigate(base)}
        />
      )}
    </>
  );
}

/** Offers an admin who has just saved the target to approve what waits (SEC-02). */
function ApproveOnSave({ targetId }: { targetId: string }) {
  const navigate = useNavigate();
  const waiting = useWaitingAddresses(targetId);
  const [first, ...others] = waiting.data ?? [];
  if (!first) return null;
  return (
    <ApproveDialog
      addresses={[first, ...others]}
      // Going back to this page or loading it again does not ask again.
      onClose={() => void navigate(".", { replace: true, state: null })}
    />
  );
}

/** The newest scans of the target (design: Targets, target page). */
function RecentScans({
  projectId,
  projectName,
  targetId,
}: {
  projectId: string;
  projectName: string;
  targetId: string;
}) {
  const scans = useTargetScans(projectId, targetId);
  return (
    <Card title="Recent scans">
      {scans.isError && !scans.data && (
        <p className={s.small}>The scans could not be loaded. Reload the page to try again.</p>
      )}
      {scans.data?.length === 0 && <p className={s.small}>Never scanned</p>}
      {scans.data && scans.data.length > 0 && (
        <div className={a.tableWrap}>
          <table className={a.table}>
            <thead>
              <tr>
                <th scope="col">Scan</th>
                <th scope="col">Intensity</th>
                <th scope="col">Status</th>
                <th scope="col">Started</th>
              </tr>
            </thead>
            <tbody>
              {scans.data.map((x) => (
                <tr key={x.id}>
                  <td>
                    <Link to={`/projects/${projectName}/scans/${x.id}`}>#{x.number}</Link>
                  </td>
                  <td>{x.intensity ? INTENSITY_LABELS[x.intensity] : "—"}</td>
                  <td>
                    <StatusChip status={x.status} />
                  </td>
                  <td>{x.started_at ? formatDateTime(x.started_at) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function AuthorisationCard({
  projectId,
  target,
  onAuthorise,
}: {
  projectId: string;
  target: Target;
  onAuthorise?: () => void;
}) {
  const records = useAuthorisations(projectId, target.id);
  const [open, setOpen] = useState(false);
  const current = target.authorisation;
  const previous = (records.data ?? []).filter((r) => r.id !== current?.id);
  return (
    <Card title="Authorisation">
      <div>
        <AuthorisationChip state={target.authorisation_state} />
      </div>
      {!current && (
        <p className={s.small}>
          Before the first scan, a Manager records that testing this scope is authorised.
        </p>
      )}
      {current?.end && (
        <Notice tone="warning" icon="refresh">
          <strong>The scope was widened after this record</strong> on{" "}
          {formatDateTime(current.end.at)} by {current.end.by.username}:{" "}
          {changesText(current.end.widened)}. Record the authorisation again before the next scan.
        </Notice>
      )}
      {current && <Record record={current} />}
      {onAuthorise && (
        <Button
          variant={target.authorisation_state === "authorised" ? "secondary" : "primary"}
          icon="shield"
          onClick={onAuthorise}
        >
          Record authorisation
        </Button>
      )}
      {records.isError && <p className={s.small}>The previous records could not be loaded.</p>}
      {previous.length > 0 && (
        <button
          type="button"
          className={s.linkButton}
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
        >
          Previous records ({previous.length})
        </button>
      )}
      {open &&
        previous.map((r) => (
          <div key={r.id} className={s.previous}>
            <Record record={r} />
          </div>
        ))}
    </Card>
  );
}

function Record({ record: r }: { record: Authorisation }) {
  return (
    <div className={s.facts}>
      <Fact label="Recorded by">
        <Person user={r.recorded_by} />
      </Fact>
      <Fact label="When">{formatDateTime(r.recorded_at)}</Fact>
      <Fact label="Reference">
        {r.reference ? <span className={s.code}>{r.reference}</span> : "None"}
      </Fact>
      <Fact label="Scope recorded">
        <span title={[...r.scope.hosts, ...r.scope.sign_in_hosts].map(hostText).join("\n")}>
          {scopeSummary(r.scope)}
        </span>
      </Fact>
    </div>
  );
}
