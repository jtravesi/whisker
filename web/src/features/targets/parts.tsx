import { useId, type ReactNode } from "react";
import { useNavigate } from "react-router";

import type { components } from "../../api/schema.gen.ts";
import { Icon, type IconName } from "../../components/icons.tsx";
import { RowMenu } from "../../components/RowMenu.tsx";
import { Button, Chip, cx } from "../../components/ui.tsx";
import { Avatar } from "../projects/parts.tsx";
import { usePrivateAddresses } from "./api.ts";
import {
  APPROVAL,
  AUTHORISATION,
  changeText,
  hostText,
  targetApproval,
  type Target,
} from "./format.ts";
import type { Host, Scope, ScopeChange } from "./scope.ts";
import s from "./targets.module.css";

export function AuthorisationChip({ state }: { state: Target["authorisation_state"] }) {
  const { tone, icon, text } = AUTHORISATION[state];
  return (
    <Chip tone={tone} icon={icon}>
      {text}
    </Chip>
  );
}

/** The state of the target's private hosts; nothing when it has none. */
export function ApprovalChip({ target }: { target: Target }) {
  const approval = targetApproval([...target.hosts, ...target.sign_in_hosts]);
  if (!approval) return null;
  const { tone, icon, text } = APPROVAL[approval];
  return (
    <Chip tone={tone} icon={icon}>
      {text}
    </Chip>
  );
}

/** Edit and the ••• menu, for who can change the target. */
export function TargetActions({
  target,
  project,
  onAuthorise,
  onDelete,
}: {
  target: Target;
  /** Its project's name. */
  project: string;
  onAuthorise: () => void;
  onDelete: () => void;
}) {
  const navigate = useNavigate();
  const base = `/projects/${project}`;
  const edit = () => void navigate(`${base}/targets/${target.id}/edit`);
  return (
    <div className={s.actions}>
      <Button variant="secondary" icon="edit" className={s.smallButton} onClick={edit}>
        Edit
      </Button>
      <RowMenu
        label={`More actions for ${target.name}`}
        actions={[
          { label: "Record authorisation", icon: "shield", onSelect: onAuthorise },
          { label: "Edit", icon: "edit", onSelect: edit },
          {
            label: "New scan with this target",
            icon: "play",
            onSelect: () => void navigate(`${base}/scans/new?target=${target.id}`),
          },
          { label: "Delete…", icon: "trash", danger: true, onSelect: onDelete },
        ]}
      />
    </div>
  );
}

export function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className={s.card}>
      <h2 className={s.cardTitle}>{title}</h2>
      {children}
    </section>
  );
}

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={s.fact}>
      <span className={s.factLabel}>{label}</span>
      <span className={s.factValue}>{children}</span>
    </div>
  );
}

export function Person({ user }: { user: components["schemas"]["UserRef"] }) {
  return (
    <span className={s.person}>
      <Avatar user={{ ...user, display_name: "" }} size={24} />
      {user.username}
    </span>
  );
}

function Group({
  title,
  icon,
  tone,
  items,
}: {
  title: string;
  icon: IconName;
  tone: string | undefined;
  items: ReactNode[];
}) {
  return (
    <div className={s.group}>
      <span className={s.groupTitle}>{title}</span>
      <ul className={s.list}>
        {items.map((item, i) => (
          <li key={i} className={tone}>
            <Icon name={icon} size={15} />
            <span>{item}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A host and its port. In a narrow column the line breaks before the port. */
export function HostName({ of }: { of: Host }) {
  const text = hostText(of);
  const port = text.lastIndexOf(":");
  return (
    <span className={s.code}>
      {text.slice(0, port)}
      <wbr />
      {text.slice(port)}
    </span>
  );
}

const paths = (list: string[]) =>
  list.map((p) => (
    <span key={p} className={s.code}>
      {p}
    </span>
  ));

/**
 * What a target lets scans reach, and what is off limits. Used by the
 * target's page, the form's preview and the authorisation dialog.
 */
export function ScopeView({
  scope,
  limits,
  narrow = false,
}: {
  scope: Scope;
  limits: Pick<Target, "max_requests_per_second" | "accept_invalid_certificates">;
  narrow?: boolean;
}) {
  const rate = limits.max_requests_per_second;
  return (
    <div className={cx(s.scope, narrow && s.narrow)}>
      <div className={s.column}>
        <Group
          title="Will be scanned · hosts"
          icon="check"
          tone={s.allowed}
          items={scope.hosts.map((h) => (
            <HostName key={hostText(h)} of={h} />
          ))}
        />
        <Group
          title="Allowed paths"
          icon="check"
          tone={s.allowed}
          items={
            scope.allowed_paths.length > 0 ? paths(scope.allowed_paths) : ["Whole host, every path"]
          }
        />
      </div>
      <div className={s.column}>
        <Group
          title="Off limits · excluded paths"
          icon="ban"
          tone={s.excluded}
          items={scope.excluded_paths.length > 0 ? paths(scope.excluded_paths) : ["None"]}
        />
        <Group
          title="Limits"
          icon="info"
          tone={s.limit}
          items={[
            `${rate} ${rate === 1 ? "request" : "requests"} per second at most`,
            limits.accept_invalid_certificates
              ? "Invalid certificates accepted"
              : "Invalid certificates rejected",
          ]}
        />
      </div>
    </div>
  );
}

/**
 * The hosts that scans use only to sign in, apart from those they test
 * (design: TargetUsers). Nothing when the target has none.
 */
export function SignInHosts({ hosts, action }: { hosts: Host[]; action?: ReactNode }) {
  const id = useId();
  if (hosts.length === 0) return null;
  return (
    <section className={cx(s.card, s.signIn)} aria-labelledby={id}>
      <div className={s.cardHead}>
        <h2 id={id} className={s.cardTitle}>
          <Icon name="key" size={16} />
          Sign-in hosts · sign-in only
        </h2>
        {action}
      </div>
      <p className={s.small}>
        Hosts that only receive sign-in requests, such as a separate login server. whisker never
        crawls or attacks them.
      </p>
      <ul className={s.list}>
        {hosts.map((h) => (
          <li key={hostText(h)}>
            <Icon name="key" size={15} />
            <HostName of={h} />
          </li>
        ))}
      </ul>
    </section>
  );
}

/** One thing that widened a scope: "Added host shop.example.com:443". */
export function ChangeItem({ change }: { change: ScopeChange }) {
  const { text, what } = changeText(change);
  return (
    <>
      {text}
      {what && (
        <>
          {" "}
          <span className={s.code}>{what}</span>
        </>
      )}
    </>
  );
}

/** How many private addresses wait for an admin; nothing when none does. */
export function PendingCount({ label }: { label: (n: number) => string }) {
  const n = usePrivateAddresses().data?.pending_total ?? 0;
  if (n === 0) return null;
  return (
    <span className={s.count}>
      <span aria-hidden="true">{n}</span>
      <span className={s.countLabel}>{label(n)}</span>
    </span>
  );
}
