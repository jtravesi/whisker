import { Fragment, useState, type FormEvent, type ReactNode } from "react";

import { api } from "../../api/client.ts";
import { Dialog } from "../../components/Dialog.tsx";
import { Icon, type IconName } from "../../components/icons.tsx";
import { Button, Field, Notice } from "../../components/ui.tsx";
import { errorCode } from "../projects/format.ts";
import p from "../projects/projects.module.css";
import { formatDateTime } from "../scans/format.ts";
import { getTarget, useRefreshTargets } from "./api.ts";
import {
  addressName,
  addressText,
  fieldErrorText,
  scopeOf,
  targetErrorText,
  type PrivateAddress,
  type Target,
} from "./format.ts";
import { Card, ChangeItem, Fact, HostName, ScopeView, SignInHosts } from "./parts.tsx";
import type { ScopeChange } from "./scope.ts";
import s from "./targets.module.css";

// The dialogs of the target screens (design: TargetDialogs) and of Private
// addresses (design: AdminAddresses).

const NOT_SAVED = "The change could not be saved. Check your connection and try again.";

export function Buttons({
  confirm,
  icon,
  danger = false,
  disabled,
  busy = false,
  onClose,
  onConfirm,
}: {
  confirm: string;
  icon?: IconName;
  danger?: boolean;
  disabled: boolean;
  /** While it is being saved: closing would not stop it. */
  busy?: boolean;
  onClose: () => void;
  /** Without it, the button submits the form it is in. */
  onConfirm?: () => void;
}) {
  return (
    <div className={p.buttons}>
      <Button variant="secondary" disabled={busy} onClick={onClose}>
        Cancel
      </Button>
      <Button
        variant={danger ? "danger" : "primary"}
        type={onConfirm ? "button" : "submit"}
        disabled={disabled}
        {...(onConfirm ? { onClick: onConfirm } : {})}
        {...(icon ? { icon } : {})}
      >
        {confirm}
      </Button>
    </div>
  );
}

export function ErrorNotice({ children }: { children: string }) {
  if (!children) return null;
  return (
    <Notice tone="error" icon="alert">
      {children}
    </Notice>
  );
}

/** Runs a change; whatever happens, the lists are read again. */
function useRun(onDone: () => void) {
  const refresh = useRefreshTargets();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run(call: () => Promise<{ error?: unknown; response: Response }>) {
    setBusy(true);
    setError("");
    try {
      const { error: err, response } = await call();
      if (response.ok) {
        onDone();
        await refresh();
        return;
      }
      setError(targetErrorText(err, NOT_SAVED));
      await refresh();
    } catch {
      setError(NOT_SAVED);
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, run };
}

/** Records that testing the scope shown is authorised (SEC-03). */
export function AuthoriseDialog({
  projectId,
  target: opened,
  onClose,
  onRecorded,
}: {
  projectId: string;
  target: Target;
  onClose: () => void;
  onRecorded: () => void;
}) {
  // The scope the person confirms: it only changes when the dialog says so.
  const [target, setTarget] = useState(opened);
  const [changed, setChanged] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [reference, setReference] = useState("");
  const [referenceError, setReferenceError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const refresh = useRefreshTargets();

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!confirmed) return;
    setBusy(true);
    setError("");
    setReferenceError("");
    try {
      const { error: err, response } = await api.POST(
        "/api/v1/projects/{projectId}/targets/{targetId}/authorisations",
        {
          params: { path: { projectId, targetId: target.id } },
          body: { version: target.version, reference: reference.trim() },
        },
      );
      if (response.ok) {
        onRecorded();
        await refresh();
        return;
      }
      const wrong = err && "fields" in err ? err.fields?.[0] : undefined;
      if (wrong) setReferenceError(fieldErrorText(wrong, reference));
      else if (errorCode(err) === "target_changed") {
        const now = await getTarget(projectId, target.id);
        if (now) {
          setTarget(now);
          setChanged(true);
          setConfirmed(false);
        } else setError(targetErrorText({ error: "not found" }, NOT_SAVED));
        await refresh();
      } else setError(targetErrorText(err, NOT_SAVED));
    } catch {
      setError(NOT_SAVED);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open title="Record authorisation" width={620} busy={busy} onClose={onClose}>
      <form className={p.form} onSubmit={submit} noValidate>
        <ErrorNotice>{error}</ErrorNotice>
        {changed && (
          <Notice tone="warning" icon="refresh">
            <strong>The target changed while this dialog was open.</strong> This is its scope now.
            Check it and confirm again.
          </Notice>
        )}
        <p className={p.dialogText}>
          Record for <span className={s.code}>{target.name}</span>. whisker keeps your name, the
          date and this scope.
        </p>
        <Card title="Scope being authorised">
          <ScopeView scope={scopeOf(target)} limits={target} />
        </Card>
        <SignInHosts hosts={target.sign_in_hosts} />
        <label className={s.check}>
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
          />
          <span>
            I confirm that the owner of these systems authorised testing this exact scope.
          </span>
        </label>
        <Field
          label="Reference · optional"
          placeholder="For example a contract or ticket number"
          maxLength={200}
          value={reference}
          error={referenceError}
          onChange={(e) => setReference(e.target.value)}
        />
        <Buttons
          confirm="Record authorisation"
          icon="shield"
          disabled={!confirmed || busy}
          busy={busy}
          onClose={onClose}
        />
      </form>
    </Dialog>
  );
}

/** Asks before saving a scope that ends the authorisation. */
export function WidenDialog({
  name,
  changes,
  busy,
  onClose,
  onConfirm,
}: {
  name: string;
  changes: ScopeChange[];
  busy: boolean;
  onClose: () => void;
  onConfirm: () => void;
}) {
  return (
    <Dialog open title="Save a wider scope?" width={480} busy={busy} onClose={onClose}>
      <p className={p.dialogText}>These changes let scans reach more than what was authorised:</p>
      <ul className={s.list}>
        {changes.map((c, i) => (
          <li key={i} className={s.widening}>
            <Icon name="alert" size={15} />
            <span>
              <ChangeItem change={c} />
            </span>
          </li>
        ))}
      </ul>
      <p className={p.dialogText}>
        The current authorisation of <span className={s.code}>{name}</span> ends. A Manager must
        record it again before the next scan. Running scans keep the scope they started with.
      </p>
      <Buttons
        confirm="Save and end authorisation"
        disabled={busy}
        busy={busy}
        onClose={onClose}
        onConfirm={onConfirm}
      />
    </Dialog>
  );
}

export function DeleteTargetDialog({
  projectId,
  target,
  onClose,
  onDeleted,
}: {
  projectId: string;
  target: Target;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const { busy, error, run } = useRun(onDeleted);
  return (
    <Dialog open title={`Delete ${target.name}?`} width={440} busy={busy} onClose={onClose}>
      <ErrorNotice>{error}</ErrorNotice>
      <p className={p.dialogText}>
        The target, its scope and its authorisation records are deleted. Its scans and findings are
        kept and still show the scope they used.
      </p>
      <Buttons
        confirm="Delete target"
        icon="trash"
        danger
        disabled={busy}
        busy={busy}
        onClose={onClose}
        onConfirm={() =>
          void run(() =>
            api.DELETE("/api/v1/projects/{projectId}/targets/{targetId}", {
              params: { path: { projectId, targetId: target.id } },
            }),
          )
        }
      />
    </Dialog>
  );
}

export type Decision = "approve" | "refuse" | "revoke";

/**
 * Approves private addresses, admins only (SEC-02): one from the list, or
 * all that a target waits for when an admin saves it.
 */
export function ApproveDialog({
  addresses,
  onClose,
}: {
  addresses: [PrivateAddress, ...PrivateAddress[]];
  onClose: () => void;
}) {
  const refresh = useRefreshTargets();
  // What the person confirms: only what was approved leaves it.
  const [left, setLeft] = useState(addresses);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [first, ...others] = left;
  const many = others.length > 0;
  const here = left.filter((a) => a.this_computer).length;
  const askedBy = [
    ...new Set(left.map((a) => `${a.requested_by.username} · ${formatDateTime(a.requested_at)}`)),
  ];

  async function approve() {
    setBusy(true);
    setError("");
    const failed: PrivateAddress[] = [];
    let why = "";
    for (const a of left) {
      try {
        const { error: err, response } = await api.POST(
          "/api/v1/private-addresses/{addressId}/approve",
          { params: { path: { addressId: a.id } } },
        );
        if (response.ok) continue;
        why = targetErrorText(err, NOT_SAVED);
      } catch {
        why = NOT_SAVED;
      }
      failed.push(a);
    }
    const [again, ...rest] = failed;
    if (again) {
      setLeft([again, ...rest]);
      setError(why);
    } else onClose();
    await refresh();
    setBusy(false);
  }

  return (
    <Dialog
      open
      title={many ? `Approve ${left.length} private addresses?` : `Approve ${addressName(first)}?`}
      width={500}
      busy={busy}
      onClose={onClose}
    >
      <ErrorNotice>{error}</ErrorNotice>
      <div className={s.facts}>
        {left.map((a) => (
          <Fragment key={a.id}>
            <Fact label="Address">
              {a.this_computer ? addressText(a) : <span className={s.code}>{a.address}</span>}
            </Fact>
            <Fact label="Host">
              <HostName of={a} />
              {a.sign_in && " · sign-in only"}
            </Fact>
          </Fragment>
        ))}
        <Fact label="Project · target">
          {first.project.name} · {first.target.name}
        </Fact>
        <Fact label="Asked by">
          {askedBy.map((who) => (
            <div key={who}>{who}</div>
          ))}
        </Fact>
      </div>
      {here < left.length && (
        <p className={p.dialogText}>
          {many
            ? "Only these addresses are approved. If a"
            : "Only this address is approved. If the"}{" "}
          host later resolves to another private address, scans block it until that one is approved
          too.
        </p>
      )}
      {here > 0 && (
        <p className={p.dialogText}>
          This computer is the one where whisker runs. Scans of this target will reach what listens
          on {here > 1 ? "these ports" : "this port"} of it.
        </p>
      )}
      <Buttons
        confirm={many ? "Approve addresses" : "Approve address"}
        icon="check"
        disabled={busy}
        busy={busy}
        onClose={onClose}
        onConfirm={() => void approve()}
      />
    </Dialog>
  );
}

/** Approve, refuse or revoke a private address, admins only (SEC-02). */
export function DecisionDialog({
  decision,
  address: a,
  onClose,
}: {
  decision: Decision;
  address: PrivateAddress;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const { busy, error, run } = useRun(onClose);
  const params = { path: { addressId: a.id } };
  const target = <span className={s.code}>{a.target.name}</span>;

  const dialog = (
    title: string,
    width: number,
    body: ReactNode,
    buttons: { confirm: string; icon: IconName; danger?: boolean },
    call: Parameters<typeof run>[0],
  ) => (
    <Dialog open title={title} width={width} busy={busy} onClose={onClose}>
      <ErrorNotice>{error}</ErrorNotice>
      {body}
      <Buttons
        {...buttons}
        disabled={busy}
        busy={busy}
        onClose={onClose}
        onConfirm={() => void run(call)}
      />
    </Dialog>
  );

  switch (decision) {
    case "approve":
      return <ApproveDialog addresses={[a]} onClose={onClose} />;
    case "refuse":
      return dialog(
        `Refuse ${addressName(a)}?`,
        460,
        <>
          <p className={p.dialogText}>
            Scans of {target} stay blocked for {addressName(a)}. The people of the project see
            “Refused” on the target.
          </p>
          <label className={p.field}>
            Reason · optional, shown on the target
            <textarea
              rows={2}
              maxLength={200}
              className={p.textarea}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
        </>,
        { confirm: "Refuse", icon: "cross", danger: true },
        () =>
          api.POST("/api/v1/private-addresses/{addressId}/refuse", {
            params,
            // One line, as the API stores it.
            body: { reason: reason.replace(/[\s\p{C}]+/gu, " ").trim() },
          }),
      );
    case "revoke":
      return dialog(
        `Revoke ${addressName(a)}?`,
        460,
        <p className={p.dialogText}>
          From now on scans cannot reach {a.this_computer ? addressName(a) : "this address"}. The
          queued and running scans of target {target} {a.sign_in && "that use it "}are cancelled. It
          shows “Revoked”, and a Manager can ask for it again.
        </p>,
        { confirm: "Revoke", icon: "ban", danger: true },
        () => api.POST("/api/v1/private-addresses/{addressId}/revoke", { params }),
      );
  }
}
