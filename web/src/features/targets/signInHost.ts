import { useState } from "react";

import { api } from "../../api/client.ts";
import { errorCode } from "../projects/format.ts";
import { useRefreshTargets } from "./api.ts";
import { fieldErrorText, hostText, scopeOf, targetErrorText, type Target } from "./format.ts";
import type { Host } from "./scope.ts";

const NOT_ADDED = "The host was not added. Check your connection and try again.";

/** Adds a sign-in host to a target, which ends its authorisation (SEC-03). */
export function useAddSignInHost(projectId: string, target: Target) {
  const refresh = useRefreshTargets();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  /** Whether it was added. */
  async function add(host: Host): Promise<boolean> {
    setBusy(true);
    setError("");
    try {
      const scope = scopeOf(target);
      const { error: err, response } = await api.PUT(
        "/api/v1/projects/{projectId}/targets/{targetId}",
        {
          params: { path: { projectId, targetId: target.id } },
          body: {
            ...scope,
            sign_in_hosts: [...scope.sign_in_hosts, host],
            name: target.name,
            start_url: target.start_url,
            max_requests_per_second: target.max_requests_per_second,
            accept_invalid_certificates: target.accept_invalid_certificates,
            version: target.version,
            end_authorisation: target.authorisation_state === "authorised",
          },
        },
      );
      if (!response.ok) {
        const code = errorCode(err);
        const wrong = err && "fields" in err ? err.fields?.[0] : undefined;
        if (wrong) setError(fieldErrorText(wrong, hostText(host)));
        // Someone edited or authorised the target since this page read it.
        else if (code === "target_changed" || code === "scope_widened")
          setError("The target has changed meanwhile. Check what it says now and try again.");
        else setError(targetErrorText(err, NOT_ADDED));
      }
      await refresh();
      return response.ok;
    } catch {
      setError(NOT_ADDED);
      return false;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, add };
}
