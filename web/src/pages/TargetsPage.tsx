import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Notice } from "../components/ui.tsx";
import { canManage, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import p from "../features/projects/projects.module.css";
import { formatDateTime } from "../features/scans/format.ts";
import { useTargets } from "../features/targets/api.ts";
import { recordedText, scopeSummary, type Target } from "../features/targets/format.ts";
import { ApprovalChip, AuthorisationChip, TargetActions } from "../features/targets/parts.tsx";
import { AuthoriseDialog, DeleteTargetDialog } from "../features/targets/TargetDialogs.tsx";
import s from "../features/targets/targets.module.css";
import a from "../features/users/admin.module.css";

type DialogState = { kind: "authorise" | "delete"; target: Target } | null;

/** Targets tab of a project (design: Targets). */
export function TargetsPage() {
  const { project, me } = useProjectContext();
  const targets = useTargets(project.id);
  const [dialog, setDialog] = useState<DialogState>(null);
  const [recorded, setRecorded] = useState<Target | null>(null);
  const editable = canManage(project, me) && !isArchived(project);
  const base = `/projects/${project.name}/targets`;

  if (targets.isPending) return <Skeleton />;
  if (!targets.data) {
    return (
      <Notice tone="error" icon="alert">
        Targets could not be loaded.{" "}
        <button type="button" className={s.linkButton} onClick={() => void targets.refetch()}>
          Try again
        </button>
      </Notice>
    );
  }
  const rows = targets.data;
  return (
    <>
      {recorded && (
        <Notice tone="success" icon="check">
          {recordedText(recorded.name, recorded.hosts)}
        </Notice>
      )}
      {rows.length === 0 ? (
        <NoTargets editable={editable} manager={canManage(project, me)} newTarget={`${base}/new`} />
      ) : (
        <>
          <p className={s.intro}>
            A target is a running web application that black box scans may test. Each target has its
            own scope: what may be tested and what is off limits.
          </p>
          <div className={a.tableWrap}>
            <table className={a.table}>
              <thead>
                <tr>
                  <th scope="col">Target</th>
                  <th scope="col">Scope</th>
                  <th scope="col">Authorisation</th>
                  <th scope="col">Last scan</th>
                  <th scope="col" className={s.right}>
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <div className={s.target}>
                        <Link to={`${base}/${t.id}`} className={s.name}>
                          {t.name}
                        </Link>
                        <span className={s.cut} title={t.start_url}>
                          <bdi>{t.start_url}</bdi>
                        </span>
                      </div>
                    </td>
                    <td>{scopeSummary(t)}</td>
                    <td>
                      <div className={s.chips}>
                        <AuthorisationChip state={t.authorisation_state} />
                        <ApprovalChip target={t} />
                      </div>
                    </td>
                    <td>
                      {t.last_scan ? (
                        <>
                          <Link to={`/projects/${project.name}/scans/${t.last_scan.id}`}>
                            #{t.last_scan.number}
                          </Link>{" "}
                          · {formatDateTime(t.last_scan.created_at)}
                        </>
                      ) : (
                        <span className={s.never}>Never scanned</span>
                      )}
                    </td>
                    <td className={s.right}>
                      {editable ? (
                        <TargetActions
                          target={t}
                          project={project.name}
                          onAuthorise={() => {
                            setRecorded(null);
                            setDialog({ kind: "authorise", target: t });
                          }}
                          onDelete={() => setDialog({ kind: "delete", target: t })}
                        />
                      ) : (
                        <Link to={`${base}/${t.id}`} aria-label={`View ${t.name}`}>
                          View
                        </Link>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {dialog?.kind === "authorise" && (
        <AuthoriseDialog
          projectId={project.id}
          target={dialog.target}
          onClose={() => setDialog(null)}
          onRecorded={() => {
            setRecorded(dialog.target);
            setDialog(null);
          }}
        />
      )}
      {dialog?.kind === "delete" && (
        <DeleteTargetDialog
          projectId={project.id}
          target={dialog.target}
          onClose={() => setDialog(null)}
          onDeleted={() => setDialog(null)}
        />
      )}
    </>
  );
}

function Skeleton() {
  return (
    <div aria-busy="true" aria-label="Loading targets" className={s.skeleton}>
      {["60%", "85%", "75%", "40%"].map((width) => (
        <div key={width} style={{ width }} />
      ))}
    </div>
  );
}

function NoTargets({
  editable,
  manager,
  newTarget,
}: {
  editable: boolean;
  manager: boolean;
  newTarget: string;
}) {
  const navigate = useNavigate();
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="target" size={20} />
      </span>
      <span className={p.emptyTitle}>No targets yet</span>
      {editable && (
        <>
          <span className={p.emptyText}>
            Add the web application you want to scan, with the hosts and paths that may be tested.
          </span>
          <Button icon="plus" onClick={() => void navigate(newTarget)}>
            Add target
          </Button>
        </>
      )}
      {!manager && (
        <span className={p.emptyText}>A Manager of this project adds targets and their scope.</span>
      )}
    </div>
  );
}
