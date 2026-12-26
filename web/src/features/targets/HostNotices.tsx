import { useState } from "react";

import { api } from "../../api/client.ts";
import { Button, Notice } from "../../components/ui.tsx";
import { useRefreshTargets } from "./api.ts";
import { hostText, isAddress, targetErrorText, type HostState, type Target } from "./format.ts";
import s from "./targets.module.css";

/** Says it of a host: "a.example:443 resolves to", "10.0.0.1:443 is". */
const leadsTo = (h: HostState) => `${hostText(h)} ${isAddress(h.host) ? "is" : "resolves to"}`;

/** What was found about the hosts when the target was saved (SEC-02). */
export function HostNotices({
  projectId,
  target,
  editable,
  launching,
}: {
  projectId: string;
  target: Target;
  editable: boolean;
  /** How the scan that they stop would go, on New scan. */
  launching?: "signed_in" | "signed_out";
}) {
  const refresh = useRefreshTargets();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // A scan that does not sign in does not use the sign-in hosts, so they do not stop it.
  const hosts =
    launching === "signed_out" ? target.hosts : [...target.hosts, ...target.sign_in_hosts];
  const unchecked = target.hosts.some((h) => h.status === "unchecked");
  const unresolved = hosts.filter((h) => h.status === "unresolved");
  const pending = hosts.filter((h) => h.approval === "pending");
  const denied = hosts.filter((h) => h.approval === "refused" || h.approval === "revoked");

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
            {launching && "Waiting for an admin. "}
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
