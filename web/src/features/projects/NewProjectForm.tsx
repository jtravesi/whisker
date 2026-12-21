import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";

import { api } from "../../api/client.ts";
import { Icon } from "../../components/icons.tsx";
import { Button, Chip, cx, Notice } from "../../components/ui.tsx";
import type { CurrentUser } from "../../session/session.ts";
import { USERS_KEY } from "../users/UserDialogs.tsx";
import { PROJECTS_KEY, useRefreshProjects } from "./api.ts";
import { DescriptionField, NameField, SettingsFields } from "./fields.tsx";
import {
  errorCode,
  errorText,
  NAME_ERROR,
  NAME_PATTERN,
  type CvssVersion,
  type MemberUser,
  type ReportLanguage,
} from "./format.ts";
import { MAX_RESULTS, overflowLine, UserCombobox } from "./parts.tsx";
import s from "./projects.module.css";

/** Active users an admin can pick as First Manager (GET /users is admin-only). */
function useActiveUsers(enabled: boolean) {
  return useQuery({
    queryKey: USERS_KEY,
    queryFn: async () => {
      const { data, response } = await api.GET("/api/v1/users");
      if (!data) throw new Error(`GET /users failed: ${response.status}`);
      return data.users;
    },
    enabled,
    select: (users) =>
      users
        .filter((u) => u.status !== "disabled")
        .map((u): MemberUser => ({ id: u.id, username: u.username, display_name: u.display_name })),
  });
}

/**
 * New project panel under the projects list (design: ProjectsStates). Users
 * become the first Manager; admins pick the First Manager, themselves by
 * default.
 */
export function NewProjectForm({ me, onCancel }: { me: CurrentUser; onCancel: () => void }) {
  const isAdmin = me.global_role === "admin";
  const navigate = useNavigate();
  const qc = useQueryClient();
  const refresh = useRefreshProjects();
  const nameRef = useRef<HTMLInputElement>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [language, setLanguage] = useState<ReportLanguage>("en");
  const [cvss, setCvss] = useState<CvssVersion>("4.0");
  const self: MemberUser = { id: me.id, username: me.username, display_name: me.display_name };
  const [manager, setManager] = useState<MemberUser | null>(isAdmin ? self : null);
  const [query, setQuery] = useState("");
  const [nameError, setNameError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const users = useActiveUsers(isAdmin);

  // The panel opens on request: start typing the name right away.
  useEffect(() => {
    nameRef.current?.focus();
    nameRef.current?.scrollIntoView?.({ block: "nearest" });
  }, []);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    const all = users.data ?? [];
    const found =
      manager || !q
        ? all
        : all.filter((u) => u.username.includes(q) || u.display_name.toLowerCase().includes(q));
    // The admin first, as in the design.
    return [...found].sort((a, b) => Number(b.id === me.id) - Number(a.id === me.id));
  }, [users.data, query, manager, me.id]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (!NAME_PATTERN.test(name)) {
      setNameError(NAME_ERROR);
      nameRef.current?.focus();
      return;
    }
    setNameError("");
    setBusy(true);
    try {
      const { data, error: err } = await api.POST("/api/v1/projects", {
        body: {
          name,
          report_language: language,
          cvss_version: cvss,
          ...(description.trim() ? { description: description.trim() } : {}),
          ...(isAdmin && manager && manager.id !== me.id ? { first_manager_id: manager.id } : {}),
        },
      });
      if (data) {
        // Open the new project at once, without waiting for a refetch.
        qc.setQueryData([...PROJECTS_KEY, "byName", data.name], data);
        void navigate(`/projects/${data.name}/members`);
        void refresh();
        return;
      }
      const code = errorCode(err);
      if (code === "name_taken" || code === "invalid request") {
        setNameError(code === "name_taken" ? errorText(err) : NAME_ERROR);
        nameRef.current?.focus();
      } else setError(errorText(err));
    } catch {
      setError(errorText(null));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className={cx(s.panel, s.newPanel)} onSubmit={submit} noValidate aria-label="New project">
      <h2 className={s.panelTitle}>New project</h2>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <NameField ref={nameRef} value={name} onChange={setName} error={nameError} />
      <DescriptionField value={description} onChange={setDescription} />
      <SettingsFields language={language} cvss={cvss} onLanguage={setLanguage} onCvss={setCvss} />
      {isAdmin ? (
        <UserCombobox
          label={
            <>
              First Manager <Chip tone="violet">Admins only</Chip>
            </>
          }
          query={query}
          onQueryChange={setQuery}
          selected={manager}
          onSelect={setManager}
          results={matches.slice(0, MAX_RESULTS)}
          footer={overflowLine(matches.length)}
          youId={me.id}
        >
          <span className={s.hint}>Defaults to you. Search by username or display name.</span>
        </UserCombobox>
      ) : (
        <p className={s.note}>
          <Icon name="info" size={14} />
          You become the first Manager of this project.
        </p>
      )}
      <div className={s.buttons}>
        <Button variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={busy}>
          Create project
        </Button>
      </div>
    </form>
  );
}
