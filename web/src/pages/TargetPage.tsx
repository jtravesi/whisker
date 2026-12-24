import { useState } from "react";
import { useLocation, useNavigate, useParams } from "react-router";

import { api } from "../api/client.ts";
import { Button, Notice } from "../components/ui.tsx";
import { canManage, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { formatDateTime } from "../features/scans/format.ts";
import {
  justSaved,
  useAuthorisations,
  useRefreshTargets,
  useTarget,
  useWaitingAddresses,
} from "../features/targets/api.ts";
import {
  changesText,
  hostText,
  isAddress,
  scopeOf,
  scopeSummary,
  targetErrorText,
  type Authorisation,
  type HostState,
  type Target,
} from "../features/targets/format.ts";
import {
  ApprovalChip,
  AuthorisationChip,
  Card,
  Fact,
  Person,
  ScopeView,
  TargetActions,
} from "../features/targets/parts.tsx";
import {
  ApproveDialog,
  AuthoriseDialog,
  DeleteTargetDialog,
} from "../features/targets/TargetDialogs.tsx";
import s from "../features/targets/targets.module.css";

/** A target with its scope and its authorisation (design: Targets, target page). */
export function TargetPage() {
  const { project, me } = useProjectContext();
  const { targetId = "" } = useParams();
  const target = useTarget(project.id, targetId);
  const navigate = useNavigate();
  const location = useLocation();
  const [dialog, setDialog] = useState<"authorise" | "delete" | null>(null);
  const [recorded, setRecorded] = useState(false);
  const manager = canManage(project, me);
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
            base={base}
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
          Authorisation recorded for {t.name}.
        </Notice>
      )}
      <HostNotices projectId={project.id} target={t} editable={editable} />
      <div className={s.columns}>
        <Card title="Scope">
          <ScopeView scope={scopeOf(t)} limits={t} />
        </Card>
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

/** Says it of a host: "a.example:443 resolves to", "10.0.0.1:443 is". */
const leadsTo = (h: HostState) => `${hostText(h)} ${isAddress(h.host) ? "is" : "resolves to"}`;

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

/** What was found about the hosts when the target was saved (SEC-02). */
function HostNotices({
  projectId,
  target,
  editable,
}: {
  projectId: string;
  target: Target;
  editable: boolean;
}) {
  const refresh = useRefreshTargets();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const unchecked = target.hosts.some((h) => h.status === "unchecked");
  const unresolved = target.hosts.filter((h) => h.status === "unresolved");
  const pending = target.hosts.filter((h) => h.approval === "pending");
  const denied = target.hosts.filter((h) => h.approval === "refused" || h.approval === "revoked");

  async function askAgain() {
    setBusy(true);
    setError("");
    const failed = "The request could not be sent. Check your connection and try again.";
    try {
      const { error: err, response } = await api.POST(
        "/api/v1/projects/{projectId}/targets/{targetId}/address-requests",
        { params: { path: { projectId, targetId: target.id } } },
      );
      if (!response.ok) setError(targetErrorText(err, failed));
      await refresh();
    } catch {
      setError(failed);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      {unchecked && (
        <Notice tone="warning" icon="alert">
          <strong>The hosts of this target have not been checked.</strong> It was saved before
          whisker looked for private addresses. A Manager must edit it and save it again before the
          first scan.
        </Notice>
      )}
      {unresolved.map((h) => (
        <Notice key={hostText(h)} tone="warning" icon="alert">
          <strong>{hostText(h)} did not resolve to any address</strong> when the target was last
          saved. Check the name. whisker looks it up again when a scan starts.
        </Notice>
      ))}
      {pending.map((h) => (
        <Notice key={hostText(h)} tone="warning" icon="lock">
          <strong>
            {h.this_computer
              ? `${hostText(h)} is the computer where whisker runs.`
              : `${leadsTo(h)} a private address.`}
          </strong>{" "}
          An admin of whisker must approve it before any scan reaches it. Admins see the request in
          Users › Private addresses.
        </Notice>
      ))}
      {denied.map((h) => (
        <Notice key={hostText(h)} tone="error" icon="lock">
          <strong>
            {h.approval === "refused"
              ? `An admin refused the private address of ${hostText(h)}.`
              : `An admin revoked the approval of ${hostText(h)}.`}
          </strong>{" "}
          {h.refusal_reason && `Reason: “${h.refusal_reason}”. `}
          Scans cannot reach it.
        </Notice>
      ))}
      {denied.length > 0 && editable && (
        <div>
          <Button
            variant="secondary"
            icon="refresh"
            className={s.smallButton}
            disabled={busy}
            onClick={() => void askAgain()}
          >
            Ask again
          </Button>
        </div>
      )}
    </>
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
        <span title={r.scope.hosts.map(hostText).join("\n")}>{scopeSummary(r.scope)}</span>
      </Fact>
    </div>
  );
}
