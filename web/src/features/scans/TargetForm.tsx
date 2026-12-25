import { useId, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";

import { api } from "../../api/client.ts";
import { Icon, type IconName } from "../../components/icons.tsx";
import { Button, cx, Notice } from "../../components/ui.tsx";
import { errorCode, formatDate } from "../projects/format.ts";
import { Select } from "../projects/parts.tsx";
import p from "../projects/projects.module.css";
import { useRefreshTargets, useTargets } from "../targets/api.ts";
import { hostsReady, hostText, scopeSummary, type Target } from "../targets/format.ts";
import { HostNotices } from "../targets/HostNotices.tsx";
import { AuthoriseDialog } from "../targets/TargetDialogs.tsx";
import t from "../targets/targets.module.css";
import { useRefreshTestUsers, useTestUsers } from "../testusers/api.ts";
import { useRefreshScans, useScanTools } from "./api.ts";
import {
  INTENSITY_LABELS,
  MODE_SHORT,
  scanErrorText,
  siteName,
  ZAP_STEPS,
  type ScanIntensity,
} from "./format.ts";
import s from "./scans.module.css";
import { canSignIn, SignInAs } from "./SignInAs.tsx";

// Launching a scan of a target: black box (F-007, design: ScanNew03) and gray
// box (F-008, design: ScanNew04).

const NOT_LAUNCHED = "The scan could not be launched. Try again.";

/** A radio button drawn as a card (design: ScanNew03, Mode and Intensity). */
export function Choice({
  name,
  icon,
  title,
  badge,
  checked,
  onChoose,
  children,
}: {
  name: string;
  icon: IconName;
  title: string;
  badge?: ReactNode;
  checked: boolean;
  onChoose: () => void;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <label className={cx(s.choice, checked && s.choiceOn)}>
      <span className={s.choiceTitle}>
        <input
          type="radio"
          name={name}
          checked={checked}
          onChange={onChoose}
          aria-labelledby={`${id}-title`}
          aria-describedby={`${id}-text`}
        />
        <Icon name={icon} size={18} />
        <span id={`${id}-title`}>{title}</span>
        {badge}
      </span>
      <span id={`${id}-text`} className={s.choiceText}>
        {children}
      </span>
    </label>
  );
}

/**
 * The target, the test user of a gray box scan, the intensity and the launch
 * bar. The page keeps it when the mode changes, with what was chosen.
 */
export function TargetForm({
  mode,
  projectId,
  projectName,
  manager,
  wanted,
}: {
  mode: "black_box" | "gray_box";
  projectId: string;
  projectName: string;
  /** Managers can record the authorisation and add targets. */
  manager: boolean;
  /** The target of the link that opened the page. */
  wanted: string | null;
}) {
  const navigate = useNavigate();
  const targets = useTargets(projectId);
  const refreshTargets = useRefreshTargets();
  const refreshUsers = useRefreshTestUsers();
  const tools = useScanTools();
  const refreshScans = useRefreshScans(projectId);
  const [chosen, setChosen] = useState(wanted);
  const [chosenUser, setChosenUser] = useState<string | null>(null);
  const [intensity, setIntensity] = useState<ScanIntensity>("passive");
  // What the person confirmed can change: a target as it was at that moment,
  // and as whom.
  const [confirmed, setConfirmed] = useState("");
  const [recording, setRecording] = useState<Target | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState({ mode, text: "" });
  const setError = (text: string) => setFailed({ mode, text });
  const error = failed.mode === mode ? failed.text : "";

  const gray = mode === "gray_box";
  const target = targets.data?.find((x) => x.id === chosen);
  const users = useTestUsers(projectId, target?.id ?? "", gray && target !== undefined);

  if (targets.isPending) return null;
  if (!targets.data) {
    return (
      <Notice tone="error" icon="alert">
        The targets could not be loaded. Reload the page to try again.
      </Notice>
    );
  }
  const list = targets.data;
  // The first one, and still that one when the list changes.
  if (chosen === null && list[0]) setChosen(list[0].id);
  if (gray && target && chosenUser === null && users.data?.[0]) setChosenUser(users.data[0].id);
  const user = gray ? users.data?.find((u) => u.id === chosenUser) : undefined;
  const base = `/projects/${projectName}`;
  const full = intensity === "full";
  const toConfirm = target
    ? `${mode} ${target.id} ${target.version}${user ? ` ${user.id} ${user.version}` : ""}`
    : "";
  const accepted = !full || (target !== undefined && confirmed === toConfirm);
  const ready =
    target !== undefined &&
    target.authorisation_state === "authorised" &&
    hostsReady(gray ? [...target.hosts, ...target.sign_in_hosts] : target.hosts) &&
    (!gray || (user !== undefined && canSignIn(user))) &&
    accepted;

  function choose(id: string) {
    setChosen(id);
    setChosenUser(null);
    setConfirmed("");
    setError("");
  }
  function chooseUser(id: string) {
    setChosenUser(id);
    setConfirmed("");
    setError("");
  }
  function setLevel(level: ScanIntensity) {
    setIntensity(level);
    setConfirmed("");
  }

  async function launch() {
    if (!ready) return;
    setBusy(true);
    setError("");
    try {
      const { data, error: err } = await api.POST("/api/v1/projects/{projectId}/scans", {
        params: { path: { projectId } },
        body: {
          mode,
          ...(user && { test_user_id: user.id, test_user_version: user.version }),
          target_id: target.id,
          target_version: target.version,
          intensity,
          tools: ["zap"],
          ...(full && { accept_data_changes: true }),
        },
      });
      void refreshTargets();
      if (gray) void refreshUsers();
      if (data) {
        void refreshScans();
        void navigate(`${base}/scans/${data.id}`);
        return;
      }
      const code = errorCode(err);
      setError(
        code === "not found"
          ? `This target${gray ? " or its test user" : ""} no longer exists.`
          : scanErrorText(code, NOT_LAUNCHED),
      );
    } catch {
      setError(NOT_LAUNCHED);
    } finally {
      setBusy(false);
    }
  }

  const summary = [
    MODE_SHORT[mode],
    INTENSITY_LABELS[intensity],
    target ? siteName(target.start_url) + (user ? ` as ${user.name}` : "") : "no target",
    ...(target && !accepted && (!gray || user) ? ["check the box above to launch"] : []),
  ].join(" · ");

  return (
    <>
      <section className={s.section} aria-labelledby="target-title">
        <h2 id="target-title" className={s.sectionTitle}>
          Target
        </h2>
        {list.length === 0 ? (
          <div className={p.empty}>
            <span className={p.emptyIcon}>
              <Icon name="target" size={20} />
            </span>
            <span className={p.emptyTitle}>No targets yet</span>
            <span className={p.emptyText}>
              {manager ? (
                <>
                  Add one in <Link to={`${base}/targets`}>Targets</Link>.
                </>
              ) : (
                "A Manager of this project adds them in Targets."
              )}
            </span>
          </div>
        ) : (
          <>
            <Select
              label="Target"
              fieldClassName={s.targetField}
              value={target?.id ?? ""}
              onChange={(e) => choose(e.target.value)}
            >
              {!target && (
                <option value="" disabled>
                  Choose a target
                </option>
              )}
              {list.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name} · {siteName(x.start_url)}
                </option>
              ))}
            </Select>
            {!target && (
              <Notice tone="warning" icon="alert">
                This target no longer exists. Choose another one.
              </Notice>
            )}
            {target && (
              <>
                <TargetSummary target={target} href={`${base}/targets/${target.id}`} />
                <AuthorisationNotice
                  target={target}
                  onRecord={manager ? () => setRecording(target) : null}
                />
                <HostNotices
                  projectId={projectId}
                  target={target}
                  editable={manager}
                  launching={mode}
                />
              </>
            )}
          </>
        )}
      </section>
      {gray && target && (
        <>
          {users.isError && !users.data && (
            <Notice tone="error" icon="alert">
              The test users could not be loaded. Reload the page to try again.
            </Notice>
          )}
          {users.data && (
            <SignInAs
              // A login test that is open belongs to its target.
              key={target.id}
              projectId={projectId}
              projectName={projectName}
              target={target}
              users={users.data}
              user={user}
              manager={manager}
              timeLimit={tools.data?.find((x) => x.mode === "gray_box")?.time_limit_seconds}
              onChoose={chooseUser}
            />
          )}
        </>
      )}
      {list.length > 0 && (
        <>
          <fieldset className={s.choices}>
            <legend>Intensity</legend>
            <div className={s.choiceGrid}>
              <Choice
                name="intensity"
                icon="eye"
                title={INTENSITY_LABELS.passive}
                checked={!full}
                onChoose={() => setLevel("passive")}
              >
                {gray
                  ? "Signs in, crawls and watches the responses. Sends no attacks."
                  : "Crawls the target and watches the responses. Sends no attacks."}
              </Choice>
              <Choice
                name="intensity"
                icon="bolt"
                title={INTENSITY_LABELS.full}
                checked={full}
                onChoose={() => setLevel("full")}
              >
                {gray
                  ? "Adds the active scan, signed in. Sends real attacks as this user."
                  : "Adds the active scan. Sends real attacks that can change or delete data in the target."}
              </Choice>
            </div>
            {full && gray && target && user && (
              <Notice tone="error" icon="alert">
                <strong>Full acts as {user.name}.</strong> It can change or delete whatever this
                account can, even the account itself: its password, its orders, its data. Exclude
                the pages that change the password or delete the account, so the scan does not lock
                itself out.{" "}
                {target.excluded_paths.length > 0 ? (
                  <>
                    Now excluded: <Codes list={target.excluded_paths} />.
                  </>
                ) : (
                  "Now nothing is excluded."
                )}{" "}
                {manager ? (
                  <Link to={`${base}/targets/${target.id}/edit`}>Edit excluded paths</Link>
                ) : (
                  "A Manager of this project can exclude them."
                )}
              </Notice>
            )}
            {full && !gray && (
              <Notice tone="error" icon="alert">
                <strong>Full sends real attacks.</strong> ZAP will submit forms, inject payloads and
                call every URL it finds within the scope, including actions that create, change or
                delete data. Use a test system with data you can lose.
              </Notice>
            )}
            {full && target && (!gray || user) && (
              <label className={cx(t.check, s.confirm)}>
                <input
                  type="checkbox"
                  checked={accepted}
                  onChange={(e) => setConfirmed(e.target.checked ? toConfirm : "")}
                />
                <span>
                  I understand that this scan can{" "}
                  {user ? (
                    <>
                      change or delete data of <strong>{user.name}</strong>
                    </>
                  ) : (
                    "change data"
                  )}{" "}
                  in <span className={s.mono}>{siteName(target.start_url)}</span>.
                </span>
              </label>
            )}
          </fieldset>
          <section className={s.section} aria-labelledby="zap-title">
            <h2 id="zap-title" className={s.sectionTitle}>
              Tools
            </h2>
            <div className={cx(s.toolOption, s.toolFixed)}>
              <Icon name="check" />
              <span className={s.toolText}>
                <span className={s.toolName}>ZAP</span>
                <span className={s.toolLine}>
                  {gray
                    ? `Signs in${user ? ` as ${user.name}` : ""}, then ${ZAP_STEPS[intensity].toLowerCase()} · set by the intensity.`
                    : `${ZAP_STEPS[intensity]} · set by the intensity. Black box scans use ZAP only.`}
                </span>
              </span>
            </div>
          </section>
        </>
      )}
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <div className={s.launchBar}>
        <span className={s.launchText}>{summary}</span>
        <Button icon="play" disabled={!ready || busy} onClick={() => void launch()}>
          Launch scan
        </Button>
      </div>
      {recording && (
        <AuthoriseDialog
          projectId={projectId}
          target={recording}
          onClose={() => setRecording(null)}
          onRecorded={() => setRecording(null)}
        />
      )}
    </>
  );
}

function Codes({ list }: { list: string[] }) {
  return list.map((x, i) => (
    <span key={x}>
      {i > 0 && ", "}
      <span className={t.code}>{x}</span>
    </span>
  ));
}

/** What the scan can reach, in short; the target's page has all of it. */
function TargetSummary({ target, href }: { target: Target; href: string }) {
  const rate = target.max_requests_per_second;
  return (
    <div className={s.targetSummary}>
      <span>
        <strong>Scope:</strong> <Codes list={target.hosts.map(hostText)} /> ·{" "}
        {target.allowed_paths.length > 0 ? (
          <>
            only <Codes list={target.allowed_paths} />
          </>
        ) : (
          "every path"
        )}
      </span>
      <span>
        <strong>Off limits:</strong>{" "}
        {target.excluded_paths.length > 0 ? <Codes list={target.excluded_paths} /> : "nothing"}
      </span>
      <span className={s.targetLimits}>
        At most {rate} {rate === 1 ? "request" : "requests"} per second · invalid certificates{" "}
        {target.accept_invalid_certificates ? "accepted" : "rejected"} ·{" "}
        <Link to={href}>View target</Link>
      </span>
    </div>
  );
}

/** Whether testing the target is authorised, and who can record that it is. */
function AuthorisationNotice({
  target,
  onRecord,
}: {
  target: Target;
  onRecord: (() => void) | null;
}) {
  const record = onRecord && (
    <button type="button" className={cx(t.linkButton, s.inlineLink)} onClick={onRecord}>
      Record authorisation
    </button>
  );
  const a = target.authorisation;
  switch (target.authorisation_state) {
    case "authorised":
      if (!a) return null;
      return (
        <Notice tone="success" icon="shield">
          {[
            `Authorised by ${a.recorded_by.username} on ${formatDate(a.recorded_at)}`,
            `scope: ${scopeSummary(a.scope)}`,
            ...(a.reference ? [`reference ${a.reference}`] : []),
          ].join(" · ")}
          .
        </Notice>
      );
    case "not_recorded":
      return (
        <Notice tone="warning" icon="shield">
          <strong>Authorisation not recorded.</strong>{" "}
          {record ? (
            <>Record that testing this scope is authorised. {record}</>
          ) : (
            "A Manager of this project must record it before a scan can launch."
          )}
        </Notice>
      );
    case "scope_changed":
      return (
        <Notice tone="warning" icon="refresh">
          <strong>The scope changed after the authorisation.</strong>{" "}
          {record ? (
            <>Record it again for the current scope. {record}</>
          ) : (
            "A Manager of this project must record it again."
          )}
        </Notice>
      );
  }
}
