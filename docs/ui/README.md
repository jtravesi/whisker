# UI design handoff

Designed with Claude Design. Claude Code implements the web UI **only** from what is in this folder. If a screen or state is missing, stop and ask for a new design iteration instead of inventing it.

## Iteration 1 (version 0.1)
| Screen | Source (authoritative) | Notes |
|---|---|---|
| Findings list | `source/Main.dc.html` | Severity summary, filters, findings table, pagination. Superseded by iteration 1d (`source/Findings.dc.html`) |
| Finding detail | `source/FindingDetailIter1.dc.html` | Taxonomy cards (CVSS, CWE, OWASP, CAPEC), data flow + code, editable report texts, triage, CVSS, history. Superseded by iteration 1d (`source/FindingDetail.dc.html`); renamed so 1d could use the name |
| Projects | `source/Projects.dc.html` | Projects table with role, new project form (report language, CVSS version). Superseded by iteration 1c (`source/ProjectsStates.dc.html`) |
| New scan and progress | `source/NewScan.dc.html` | Scan mode, archive upload, tools, live job progress, scan history. Superseded by iteration 1d (`source/ScanNew.dc.html`, `source/ScanDetail.dc.html`, `source/Scans.dc.html`) |
| Login | `source/Login.dc.html` | Username, password, TOTP code, lockout notice |
| Design tokens | `source/Tokens.dc.html`, `tokens.json` | Periwinkle palette: dark (default) and light themes, severity colours, type |
| Brand | `source/BrandFinal.dc.html`, `../brand/` | Logo (sitting kitten), wordmark, app icon, favicon |

The `.dc.html` sources here are the authoritative copy.

## Iteration 1b (version 0.1, F-001)
Authentication and users. Reuses the iteration 1 tokens and shell. Each screen comes in dark and light (`*Light.dc.html`). Behaviour: `docs/specs.md`, F-001 acceptance criteria.

| Screen | Source (authoritative) | Notes |
|---|---|---|
| Login states | `source/LoginStates.dc.html`, `source/LoginStatesLight.dc.html` | Default (code field hidden), failed attempt (one generic message), MFA step, session expired; static lockout notice under the form |
| MFA enrollment, required for admins | `source/MfaRequired.dc.html`, `source/MfaRequiredLight.dc.html` | QR, manual key, confirm code, wrong-code state; blocks the app, only Log out |
| Forced password change | `source/PasswordForced.dc.html`, `source/PasswordForcedLight.dc.html` | After an admin reset; live rule checklist; blocks the app, only Log out |
| User menu and account | `source/Account.dc.html`, `source/AccountLight.dc.html` | User menu (profile, password, MFA, theme, log out); read-only profile; voluntary password change; MFA off / on (user) / on (admin) |
| Users admin | `source/Users.dc.html`, `source/UsersLight.dc.html` | Users list with role, MFA, status, last login; row actions; self-lockout actions disabled with the reason |
| Users admin dialogs | `source/UsersDialogs.dc.html`, `source/UsersDialogsLight.dc.html` | Create user, temporary password shown once, change role, disable, enable, reset password, reset MFA, unlock |
| Audit log | `source/AuditLog.dc.html`, `source/AuditLogLight.dc.html` | Read-only table with filters and pagination (tab next to Users). Intentionally not implemented: the "Export CSV" button and the "kept for 365 days" footer (no export in 0.1, the log is kept indefinitely, `docs/specs.md` F-001) and the free-text search box (the Action, User and Date filters remain) |

## Tokens derived from the iteration 1b sources
The `.dc.html` sources use colours that the first `tokens.json` did not name. They were added to `tokens.json` with role names, taking the exact value each source uses in its dark and light variant. Nothing new was invented. CSS uses only tokens.

| Token | Dark | Light | Used for |
|---|---|---|---|
| `surface-3` | `#151B24` | `#FFFFFF` | Secondary buttons (Copy, Log out) |
| `menu` | `#161C26` | `#FFFFFF` | Popover menus (user menu, row menus) |
| `surface-active` | `#1A212B` | `#EEEFFA` | Pressed or open badge, menu item hover |
| `divider` | `#1E252F` | `#E6E7F2` | Dividers, sidebar and section borders |
| `avatar` | `#24324A` | `#E0E3FB` | Avatar circle |
| `avatar-fg` | `#E6EBF2` | `#262A6B` | Avatar initials |
| `chip-bg` | `#1A2230` | `#EEF1F5` | Neutral chips and notices (MFA off, session expired) |
| `chip-fg` | `#B7C0CC` | `#4B5563` | Neutral chip text, sidebar nav text |
| `success-bg` | `#1D2A1F` | `#DDF4E4` | Success chips and notices (MFA on, active) |
| `success-fg` | `#8FDDA6` | `#17643A` | Met password rules, success text |
| `warning-bg` | `#352E12` | `#FFF4CC` | Warning notices (MFA required, password reset) |
| `warning-fg` | `#F5D67E` | `#7A5A00` | Warning notice text |
| `danger-bg` | `#3A1621` | `#FDE4E9` | Error notices, danger buttons |
| `danger-fg` | `#FF9AAE` | `#A3122F` | Error text, invalid field border |
| `danger-border` | `#6B2435` | `#F2B8C4` | Danger button border |
| `violet-bg` | `#2A2333` | `#EEE7FB` | Violet chips (Users list) |
| `violet-fg` | `#CDB8F0` | `#5B3A9E` | Violet chip text |
| `qr-bg` | `#FFFFFF` | `#FFFFFF` | QR code background |
| `qr-fg` | `#0D1117` | `#13152A` | QR code modules |
| `shadow-menu` | `rgba(0,0,0,.28)` | `rgba(0,0,0,.28)` | Menu shadow |
| `shadow-dialog` | `rgba(0,0,0,.35)` | `rgba(0,0,0,.35)` | Dialog shadow |
| `overlay` | `rgba(4,6,10,.62)` | `rgba(19,21,42,.42)` | Dialog backdrop |
| `table-head` | `#131922` | `#F4F4FA` | Table header row (Users, Audit log) |
| `nav-fg` | `#B7C0CC` | `#3B3F5C` | Sidebar navigation links |

`status.light` now holds the light values the sources show for `open`, `confirmed` and `accepted-risk`. `false-positive` and `fixed` still have no light design.

The light sources also use slightly different values for four roles that already had tokens: `text-2` (`#2E3150`), `border-strong` (`#C4C6DC`), `accent-hover` (`#3730A3`) and `surface-2` (`#F9F9FD`). The existing `tokens.json` values are kept, so every screen shares one palette. Changing them would be a decision for a future design iteration.

Implementation notes for iteration 1b:
- The filter buttons of the Users and Audit log screens ("Role: All ▾") are native `<select>` elements with the same look. Other designs use native selects too (Projects, FindingDetail), so no custom dropdown is drawn.
- Empty results ("No users match these filters.") and errors inside dialogs use the existing table and error notice styles.

## Iteration 1c (version 0.1, F-002)
Projects and members. Reuses the iteration 1 and 1b tokens, shell, tables and dialogs. Each screen comes in dark and light (`*Light.dc.html`). Behaviour: `docs/specs.md`, F-002 acceptance criteria.

| Screen | Source (authoritative) | Notes |
|---|---|---|
| Projects list and New project | `source/ProjectsStates.dc.html`, `source/ProjectsStatesLight.dc.html` | Supersedes the list and form of `source/Projects.dc.html`. Search box, Status filter (Active, Archived, All), Archived chip, "No scans yet" rows, "Admin · Not a member" role, empty states; New project form for users and for admins (First Manager search), name errors, description counter from 450 characters |
| Project page and navigation | `source/ProjectPage.dc.html`, `source/ProjectPageLight.dc.html` | Project header (name, Archived chip, your role) and tabs Findings · Scans · Members · Settings under the breadcrumb, one URL per tab (`/projects/<name>/<tab>`), Findings is the landing tab; archived notice on every tab, with Restore for Managers and admins |
| Project settings | `source/ProjectSettings.dc.html`, `source/ProjectSettingsLight.dc.html` | Edit form with saved and validation states, danger zone (Archive, or Restore and Delete when archived), read-only view for Analysts and Viewers with created date and creator |
| Project members | `source/ProjectMembers.dc.html`, `source/ProjectMembersLight.dc.html` | Members table with role, added date and Disabled chip; Add member search (hint under 2 characters, no matches, up to 10 results); row menu; last-Manager actions disabled with the reason; read-only view for Analysts and Viewers |
| Project dialogs | `source/ProjectDialogs.dc.html`, `source/ProjectDialogsLight.dc.html` | Archive, restore, change role (small dialog with a native select), delete (disabled until the typed name matches), remove member |

States the design describes instead of drawing them:
- Viewer or Analyst on an active project, and an admin who is not a member: the Manager layout, with the actions their role allows (F-001 roles table); the role chip reads "Admin" for a non-member admin.
- More than 10 search matches (Add member, First Manager): the first 10 and the line "Showing 10 of N. Type more to narrow the search." in place of "4 of 4 matches".
- Loading and server errors (list, search, save): the 1b error notice at the top of the form or table; previous data stays visible while loading.
- Narrow screens are out of scope for 0.1.

Deviations from the sources, decided against `docs/specs.md`:
- **Generate report** follows the F-001 roles table, not the frames that hide it: Viewers can generate reports, and so can every role on an archived project (F-002). The button is the one from `source/Main.dc.html`.
- The sidebar user badge in the Analyst and Viewer frames shows the sample admin; the app shows the signed-in user.

Tokens: no new colour roles.
- Role chips: Manager `accent-soft` with `accent-hover` text, Analyst `success-bg` / `success-fg`, Viewer, Archived and Disabled `chip-bg` / `chip-fg`, Admin `violet-bg` / `violet-fg`. The design's handoff calls the Manager text colour "accent-soft-text"; it is the existing `accent-hover`, as the web already uses for selected items.
- The search results popover uses `rgba(0,0,0,.22)` as its shadow; it is implemented with the existing `shadow-menu`.
- The light sources use the same four off-palette values listed for iteration 1b (`#2E3150`, `#C4C6DC`, `#3730A3`, `#F9F9FD`); the existing tokens are kept.
- Severity counts in the projects table show a letter and the count (C 3, H 11…) with an accessible label, so severity is not conveyed by colour alone. This replaces the colour-only boxes of iteration 1.

Implementation notes for iteration 1c:
- The project page shows only the tabs whose features exist: **Members** and **Settings**. Members is the landing tab (`/projects/<name>` opens `/projects/<name>/members`) until Findings exists; Findings and Scans, and the New scan and Generate report buttons, arrive with their features (F-004 onwards). The projects list keeps the designed "No scans yet" and "No findings" values until then.
- The projects list is the home page after sign-in, for every role, until the Dashboard exists. Its footer reads "N active projects" (or archived, or all), without "Click a project name to open its Findings."
- An archived project's Settings tab shows the read-only values to Managers and admins too, above the danger zone (Restore, Delete): the API refuses edits to archived projects.
- "Created … by" shows the creator's username: the API returns a user reference without the display name.
- The Audit log has no project column, so project events name the project in the Action column, following the "Role changed: User → Admin" pattern: "Project created: acme-webshop", "Member added to acme-webshop as Viewer", "Member role changed in acme-webshop: Analyst → Manager". A deleted project keeps the name it had when the event happened.
- A URL for a project that does not exist, or that the user cannot see, shows the 1b error notice "This project does not exist, or you do not have access to it." (the API answers both the same way).
- The Change role dialog shows a hint for each role; the design draws the Viewer one, and the Manager and Analyst hints follow the F-001 roles table.
- Search results (Add member, First Manager) open as a popover over the content below the field.

## Iteration 1d (versions 0.1 to 1.0, F-003 to F-016)
Scans and findings, designed for the whole product up to 1.0 so later versions need no new design round for them. Reuses the iteration 1, 1b and 1c tokens, shell, tables, chips and dialogs. Each screen comes in dark and light (`*Light.dc.html`). Behaviour: `docs/specs.md`, F-003, F-004 and F-011 to F-015.

| Screen | Source (authoritative) | Notes |
|---|---|---|
| New scan ★ | `source/ScanNew.dc.html` | The four modes with their inputs (archive upload, target, test users, login test chip, authorisation notice), tools per mode; upload states (uploading, extracting, ready, rejected with its reason, too large, network error) |
| Scans ★ | `source/Scans.dc.html` | Project scan history and the global Scans page (Project column and filter, no New scan); status and failure reason chips; "Uploaded code" bar with Delete uploaded code for Managers |
| Scan detail and progress ★ | `source/ScanDetail.dc.html` | Header, one card per tool job (queued, waiting for extraction, running with DAST phases, done with file counts, failed with reason and hint, cancelled), verification section, upload rejected, partial results, cancelled and code-deleted notices |
| Scan dialogs | `source/ScanDialogs.dc.html` | Cancel scan, Delete uploaded code and its result notice |
| Dashboard | `source/Dashboard.dc.html` | Global dashboard and the project Overview tab: open vulnerabilities by severity, OWASP category, tool, mode and status; recent scans |
| Findings ★ | `source/Findings.dc.html` | Deduplicated vulnerabilities with severity summary, search, filters, verdict and status columns; the global Findings page; empty, running, no-findings and partial-results states |
| Finding detail ★ | `source/FindingDetail.dc.html` | Taxonomy cards, a location variant per category (code with data flow, dependency, secret, HTTP evidence, correlated code ↔ HTTP), occurrences, report texts with edit and restore, triage, CVSS, verification with proof, history; Viewer read-only view |
| Finding dialogs | `source/FindingDialogs.dc.html` | CVSS editor (metrics, live vector and score, mandatory justification), restore original text |
| Reports | `source/Reports.dc.html` | Generate report dialog (type, format, scope filters, false positives excluded by default) and the sidebar Reports page with the generated reports |

How to read the boards:
- Orange dashed pills ("0.2", "0.6"...) mark the version an element arrives in. They are canvas notes, never part of the UI (inside tables they appear on the first row only). Untagged elements arrive in 0.1. The `annotation` colours they use are not in `tokens.json`.
- Every ★ screen ends with a frame tagged "0.1 frame": what version 0.1 implements, with nothing from later versions. Implement 0.1 from those frames, and each later version by adding the elements tagged with it.

Placement choices made by the design:
- The project dashboard is a separate first tab, **Overview** (0.2). Findings stays the landing tab.
- The reports list is the sidebar **Reports** page, with Project and Type filters. Generate report in the project header opens a dialog; Viewers and archived projects can generate too.
- **Delete uploaded code** is a Managers-only bar at the bottom of the project Scans tab, also shown on archived projects (0.1).
- The Scans tables merge Started and Duration into one column; the global Findings page merges status and verification into one column.
- The triage panel changes status inline (status, optional comment, Save): there is no status-change dialog.
- New scan in 0.1 has no mode selector: it opens on the source code panel.

States the design describes instead of drawing them:
- New scan, black box and gray box: the white box frame without the parts the mode doesn't use (black box: no source code and no test users; gray box: no source code). SAST only is the 0.1 frame.
- Scan detail for black or gray box: only the ZAP and Nuclei cards, plus verification from 0.6.
- Archived project, Findings and Finding detail: the archived notice at the top; triage, score and verification panels in the Viewer read-only view; Edit texts, Adjust vector and Verify hidden; Generate report stays.
- Report generation failed: the 1b error notice "The report could not be generated. Try again."
- Nothing to delete: the uploaded-code bar reads "No uploaded code" and its button is disabled.
- Dependency with no fixed version: "Installed → fixed" shows "No fixed version yet".
- Loading, server errors and long pagination: the 1b and 1c patterns.

Tokens added to `tokens.json` (dark / light):
| Token | Dark | Light | Used for |
|---|---|---|---|
| `severity.none` dot / bg / fg | `#8B96A5` / `#1C222B` / `#C2CAD5` | `#6B7280` / `#EEF1F5` / `#4B5563` | Severity None (CVSS 0.0); replaces iteration 1's "Info" label |
| `status.light.false-positive` bg / fg | | `#F8E6E6` / `#8A2D2D` | Light False positive chip (dark already existed) |
| `status.light.fixed` bg / fg | | `#D9F1F4` / `#0B5F6A` | Light Fixed chip (dark already existed) |
| `code-bg` | `#0B0F14` | `#F4F5FA` | Code, request and response panels |
| `code-highlight-bg` | `#2A2410` | `#FFF6D6` | Matched lines |
| `code-highlight-border` | `#F2C94C` | `#C99A00` | Matched lines marker |
| `code-line-number` | `#8590A0` | `#5C607A` | Line numbers |
| `chart-track` | `#1E252F` | `#E6E7F2` | Bar backgrounds in the dashboard |

The handoff names the triage status tokens `status-open`, `status-confirmed`...; they are the existing `status` group. Scan status and verdict chips reuse `chip-*`, `success-*`, `danger-*` and `violet-*`. The light sources use the same four off-palette values listed for iteration 1b; the existing tokens are kept.

Notes for implementation, from comparing the 0.1 frames with what 0.1 stores:
- Code snippets hold only the lines the tool matched (start to end line), not the surrounding lines the design shows. The code panel shows the stored lines, numbered from the start line, all highlighted.
- The uploaded-code bar shows the number of archives, their total size and the retention days, from `GET /projects/{id}/code`, which also gives New scan the archive size limit for its drop zone and its "Refused before sending" check.
- Tool names, versions and rule IDs in the designs are illustrative (e.g. "Opengrep 1.9.2", `js.express.sqli.string-concat`); the app shows what the finding carries.

Implementation notes for the 0.1 scan screens (New scan, Scans, Scan detail, scan dialogs):
- The project tabs are **Scans**, **Members** and **Settings** until Findings exists; Members stays the landing tab until then. New scan and a scan's detail page have no tabs and no header buttons, as in their 0.1 frames. The header's New scan button shows on the tabs, for Analysts and above on active projects.
- A scan's URL holds its id (`/projects/<name>/scans/<id>`), not its number: the API looks scans up by id. The breadcrumb shows the number ("Scans / #13").
- New scan offers the tools the API accepts (the `ScanTool` enum): Opengrep in 0.1. Trivy and the others appear with their versions. A tool's line under its name is the design's for that tool.
- Users are shown by username, with initials from it: scans return a user reference without the display name (as "Created … by", iteration 1c).
- The design draws the Unsafe paths rejection only; the other reasons follow its pattern: "Rejected: Too large. The extracted content is over the size limit. Nothing was kept.", "Too many files … more files than the limit allows", "Unsupported or corrupt archive … corrupt, encrypted, or not a zip or tar.gz file". On the scan page the same reason ends "No tool ran."
- Server refusals of an upload use the "Refused before sending" box with "not uploaded": not an archive, over the limit, the server busy or out of space (these two with Retry upload), archived project, file name not accepted. A refusal without Retry offers "Choose another file" in the file row, as the Rejected state does.
- A job card's skipped-files hint says "over the file size limit" instead of "over 1 MB": the limit is configurable (`OPENGREP_MAX_FILE_KB`).
- The one-tool-failed notice names the tools: "1 of 1 tool failed. Opengrep found nothing because it did not finish." The result notice after deleting code says "in use by a queued or running scan": queued scans keep their code too.
- Running chips, spinners and the job card's indeterminate bar animate; they stay still with `prefers-reduced-motion`.
- Screens poll while something is in progress: the Scans list every 5 s while a listed scan is queued or running, a scan every 3 s until it finishes, an upload every 2 s while it is being extracted.
- The global Scans and Findings pages (sidebar) are not in 0.1: the API has no cross-project lists yet.

## How to use the sources
- The `.dc.html` files are HTML with inline styles. Treat them as the visual spec: layout, spacing, colours, type sizes and copy. Rebuild them as React components; do not ship the `.dc.html` files.
- All colours come from `tokens.json`. Implement them as CSS custom properties with a `data-theme="dark|light"` switch. Dark is the default; the user can switch to light.
- Product name: **whisker**, always lowercase in the UI wordmark. Use the SVGs in `docs/brand/` for the logo and favicon; do not redraw them.
- Sample data in the designs (findings, projects) is illustrative.

## Rules
- Severity is always shown with its text label, never by colour alone.
- Text contrast at least 4.5:1 in both themes; touch targets at least 44 px for primary actions.
- Real `<button>`, `<a>`, `<label>` and form elements; keyboard reachable.
- Fonts: Inter (UI), JetBrains Mono (code, paths, vectors). Self-host the font files (no external font CDN at runtime, CSP).
