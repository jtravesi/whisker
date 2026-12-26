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
| User menu and account | `source/Account.dc.html`, `source/AccountLight.dc.html` | User menu (profile, password, MFA, theme, log out); read-only profile; voluntary password change; MFA off / on (user) / on (admin). Not in the source: after a password change, the success notice ("Password changed.") above the form, in the style of the other success notices |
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
- The project page shows only the tabs whose features exist. Since 0.2 these are **Overview**, **Findings** (the landing tab), **Scans**, **Members** and **Settings**; Generate report arrives with its feature.
- The Dashboard is the home page after sign-in, for every role (since 0.2; before it, the projects list). The projects list's footer reads "N active projects" (or archived, or all), without "Click a project name to open its Findings."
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
- The code panel shows up to 5 lines before and 5 after the matched ones, and highlights only the matched ones. A line around with a secret says "Hidden: this line has a secret" (not drawn), in italics and the colour of the line numbers. Findings of scans made before 0.3 have only the matched lines.
- The uploaded-code bar shows the number of archives, their total size and the retention days, from `GET /projects/{id}/code`, which also gives New scan the archive size limit for its drop zone and its "Refused before sending" check.
- Tool names, versions and rule IDs in the designs are illustrative (e.g. "Opengrep 1.9.2", `js.express.sqli.string-concat`); the app shows what the finding carries.

Implementation notes for the 0.1 scan screens (New scan, Scans, Scan detail, scan dialogs):
- New scan and a scan's detail page have no tabs and no header buttons, as in their 0.1 frames. The header's New scan button shows on the tabs, for Analysts and above on active projects.
- A scan's URL holds its id (`/projects/<name>/scans/<id>`), not its number: the API looks scans up by id. The breadcrumb shows the number ("Scans / #13").
- New scan offers the tools `GET /scan-tools` lists: in 0.1 Opengrep, Trivy dependencies and Trivy secrets, all checked. A tool's line under its name is the design's for that tool. Until the vulnerability database is downloaded (not drawn), Trivy dependencies is disabled and unchecked, with the line "offline database, not downloaded yet"; the page looks again every 10 s and checks it when it is ready.
- Where no kind is shown next to the name, the two Trivy tools are "Trivy (dependencies)" and "Trivy (secrets)", as in the design's notices. The Scans table shows a single "Trivy" tag for both.
- The Trivy secrets card has no file counts, unlike the design: Trivy does not report them (F-006). A dependency scan that read none says "From 0 lockfiles".
- Users are shown by username, with initials from it: scans return a user reference without the display name (as "Created … by", iteration 1c).
- The design draws the Unsafe paths rejection only; the other reasons follow its pattern: "Rejected: Too large. The extracted content is over the size limit. Nothing was kept.", "Too many files … more files than the limit allows", "Unsupported or corrupt archive … corrupt, encrypted, or not a zip or tar.gz file". On the scan page the same reason ends "No tool ran."
- Server refusals of an upload use the "Refused before sending" box with "not uploaded": not an archive, over the limit, the server busy or out of space (these two with Retry upload), archived project, file name not accepted. A refusal without Retry offers "Choose another file" in the file row, as the Rejected state does.
- A job card's skipped-files hint says "over the file size limit" instead of "over 1 MB": the limit is configurable (`OPENGREP_MAX_FILE_KB`).
- The one-tool-failed notice names the tools: "1 of 1 tool failed. Opengrep found nothing because it did not finish." The result notice after deleting code says "in use by a queued or running scan": queued scans keep their code too.
- Running chips, spinners and the job card's indeterminate bar animate; they stay still with `prefers-reduced-motion`.
- Screens poll while something is in progress: the Scans list every 5 s while a listed scan is queued or running, a scan every 3 s until it finishes, an upload every 2 s while it is being extracted.
- The global Scans and Findings pages (sidebar) are not in 0.1: the API has no cross-project lists yet.

Implementation notes for the 0.1 findings screens (Findings tab, Finding detail, projects list):
- The project opens on **Findings** (`/projects/<name>` opens `/projects/<name>/findings`). Creating a project still opens its Members tab, to add the team.
- The Findings tab shows the newest finished scan (done, failed or cancelled) unless `?scan=<id>` names another. The selector lists the finished scans of the newest page of scans (50); a scan reached through a link stays selectable even when it is older or still running. Scan detail has the designed **View findings** button, which opens `findings?scan=<id>`. A link to a scan that does not exist (or cannot be loaded) shows the 1b error notice with "Show the latest scan", never another scan's findings.
- States the design describes but does not draw: a project whose only scans are queued or running shows the neutral notice "Scan #1 is running. Its findings appear here when it finishes. View progress" (or "queued"), and so does a running scan opened through View findings. A cancelled scan gets the neutral notice "Scan #12 was cancelled. Showing findings from the tools that finished."; a rejected upload "Scan #12 failed: the upload was rejected. No tool ran." The failed notice names each failed tool with its reason ("Opengrep timed out", "ran out of memory", "exited with an error", "produced too much output").
- "Done with no findings" counts the files of the tools that finished; the "N files were skipped" sentence is left out when none were. Trivy reports no file counts: when no tool that does has finished, the text is "Trivy found nothing."
- The CVSS column is headed with the project's version ("CVSS 4.0" or "CVSS 3.1"). The "est." tag marks a score only when the version shown is estimated. On the finding's page the CVSS card says "4.0 estimated from 3.1", or "4.0 estimated from severity" when the source published no vector (not drawn); the other version gets the "est." tag when it is the estimated one.
- The dependency panel shows one vulnerability, since each is its own finding until deduplication (0.2). Its label is "CVE", or "Advisory" when the ID is not a CVE. Without a fixed version it says "No fixed version yet".
- The secret panel's match is always the same 16 dots, not the first and last characters the design shows: whisker keeps no part of a secret (SEC-42).
- A finding with several CWE IDs lists them all, comma-separated in the table and one per line in the CWE card. A finding without an OWASP category shows "Not mapped".
- The finding page's title is the page's second heading (the project name is the first), as on Scan detail. Copy path says "Copied" for two seconds; where the browser offers no clipboard (plain HTTP outside localhost) it says "Copy failed".
- The projects list's Last scan cell shows the newest scan's date and mode; Open findings counts the newest finished scan (see F-002), zeros included.

Implementation notes for the 0.2 findings screens, first part: grouping into vulnerabilities (F-011). They replace the 0.1 notes above where they differ:
- The Findings tab lists the project's open vulnerabilities. The scan selector starts at **Any** and keeps the 0.1 labels ("Scan #13 · 19 Dec 2026, 18:02 · Done") instead of the design's short numbers. The Scan details link shows only with a scan selected. A link to a scan that does not exist offers "Show all open findings".
- The table has the designed New chip and Status column, and no longer the 0.1 Confidence column (it stays on the finding's page). Verification arrives in 0.6. The Open chip has the designed icon; the design draws no icon for Fixed.
- The footer says "Showing 1–8 of 8 vulnerabilities · Open · most severe first"; with a scan selected, the scan and its date instead of the status.
- With Any, the notices are about the newest finished scan. When it failed or was cancelled they end "Findings of the tools that did not finish are from earlier scans." A newer scan in progress says "Scan #14 is running. View progress". With nothing open, the empty state is that of the newest finished scan; if that scan did find something, which a tool of a later scan has since found fixed, it says "No open findings. Everything found in this project is fixed." (not drawn).
- The finding's page has the status chip, the "First seen in scan #17 · last seen in scan #21" line and the Occurrences table with one row per scan. Over 100 it shows the newest 100 and says so. Its back link returns to the list it was opened from.
- **Approved difference from the design**: a package with several CVEs is one vulnerability. Its dependency panel shows "Installed" alone and a full-width "CVEs · 3" list ("Advisories" when some ID is not a CVE), highest score first, each with its score and "→ fixed version" or "No fixed version yet". With one CVE the panel is as designed.
- The projects list's Open findings counts open vulnerabilities, and confirmed ones since triage.
- Not in this part: the severity summary, search, filters and the global Findings page (filters item); the triage, report texts and history panels (triage item).

Implementation notes for the 0.2 findings screens, second part: search and filters in the project (F-011):
- The severity summary, search box, filters and "No vulnerabilities match these filters" state are as designed. The Scan filter now uses the design's short numbers (#21); the footer keeps the scan's date. With a scan chosen, the Scan details link of the 0.1 frame shows under the filters.
- The filters offer what exists: Status has Open, All and Fixed until triage; Category and Tool have no DAST, ZAP or Nuclei yet; Tool tells the two Trivy tools apart. The CWE list has those of the project's vulnerabilities.
- Status shows "All" when a scan is chosen, unless the user chose one. The footer names the status: "Open", "Fixed" or "All statuses".
- The search runs 0.3 s after typing stops and does not add steps to the browser's history; the other filters and the pages do. While the next rows load, the previous ones stay.
- The summary shows the counts without the Severity filter; its cards are not buttons.

Implementation notes for the 0.2 findings screens, third part: the global Findings page (F-011):
- The sidebar has the designed Findings entry, after Projects. The table has the designed Project column, whose name opens the project. As in the project's tab, the Status column has no verification yet.
- The Project filter lists the projects by name, then the archived ones as "a-old (archived)" (not drawn). Archived projects are listed only when chosen. The URL has the project's name.
- The Scan filter is disabled until a project is chosen, and starts at Any again when the project changes.
- **Approved difference from the design**: when the listed projects show different CVSS versions, the column is headed "CVSS" and each score has "CVSS 3.1" or "CVSS 4.0" under it. Otherwise the header names the version, as drawn.
- The footer says "Showing 1–50 of 135 vulnerabilities in 3 projects · Open · most severe first", counting the projects with a match.
- With nothing open and no filters it says "No open findings. What scans find in your projects appears here." (not drawn). A project or scan in the URL that does not exist, or is not visible, says so and is never replaced by another list.
- A finding opened from this page is shown in its project, and its back link returns here with the same filters.

Implementation notes for the 0.2 triage screens, first part: statuses (F-012). They replace the notes above where they differ:
- The Status filter offers "Open + Confirmed" (the default), All and the five statuses, and the footer names the one chosen: "Showing 1–8 of 8 vulnerabilities · Open + Confirmed · most severe first".
- The five status chips are as drawn: Open and Confirmed have an icon, the others only their text.
- With nothing open or confirmed, the project's empty state says "No open findings. Everything found in this project is fixed or dismissed." (not drawn).
- The audit log says "Finding status changed in acme-webshop: Open → Confirmed" and "Finding commented in acme-webshop" (not drawn).

Implementation notes for the 0.2 triage screens, second part: the finding's page (F-012):
- The Triage and History panels are as designed, in two columns with Occurrences and Description; under 900 px they stack. The Score and Verification panels arrive with their features (F-013 and 0.6).
- The comment box starts empty: each comment is a new one, and the earlier ones are in History. Its counter shows from 1,800 characters (not drawn).
- States that are not drawn: saving without a change says "Choose another status or write a comment."; when the status changes while the page is open, a warning names the new one, the form selects it and the written comment stays; an error keeps everything as it was; without an answer from the server, it asks to check the history before saving again; someone who can no longer triage sees the read-only panel with the comment they were writing.
- History names the scan that changed a status: "whisker changed status Open → Fixed in scan #21". Times are "Today, 09:40", "Yesterday, 18:02" or the date. Over 100 entries it shows the newest 100 and says so.
- The read-only panel leaves out the comment when the current status has none.

Implementation notes for the 0.2 triage screens, third part: report texts (F-012):
- Report texts replaces Description, with the designed Edit texts, Save, Cancel, "Edited by Jane Doe · Restore original" and restore dialog.
- **Approved difference from the design**: Title is the first text, since it can be edited too.
- States that are not drawn: a text nobody has written says "Not written yet."; the counters show from 180 characters in the title and 9,000 in the others; restoring a text the tool does not give says "Jane Doe's edit is removed: Opengrep gives no text here."
- When someone else has changed the texts, a warning says so, what was written stays, and each text that changed shows the current one under it. Saving again replaces it. Someone who can no longer edit keeps what they wrote, read-only.
- History says "Jane Doe edited Remediation" and "Jane Doe restored the original Remediation"; the audit log, "Finding texts edited in acme-webshop: Title, Impact" (not drawn).

Implementation notes for the 0.2 findings screens, fourth part: several values in one filter (F-011). They replace the notes above where they differ:
- **Approved difference from the design**, which draws native selects: Severity, Status, Category, Tool, CWE and OWASP open a list of checkboxes. The closed filter looks like the other selects, its list like the row menu, and the checkboxes like "New in latest scan". Project, CVSS and Scan are still selects.
- The first checkbox is All: it is checked when no other is, and clears them. The list stays open while the table changes; Escape, a click outside or leaving it with Tab closes it. The arrow keys move between the checkboxes.
- The closed filter names what is chosen, or says "3 selected" when the names do not fit. OWASP names the codes only: "A01, A05". Severity, Category and CWE are a little wider than drawn, so that two names or the count fit.
- Status starts with Open and Confirmed checked, which replaces the "Open + Confirmed" option. The footer names all the chosen ones: "Open + Confirmed + Fixed".
- CWE takes 50 at most; the list then says so and disables the rest.

Implementation notes for the 0.2 scoring screens, first part: CWE names and CAPEC (F-013):
- The four taxonomy cards are laid out as designed; under 1200 px they are in two columns, and under 900 px in one. The CWE card uses MITRE's official names.
- **Approved difference from the design**, which draws one attack pattern: the CAPEC card shows up to three and "Show all 6" for the rest. Its label says "CAPEC · related attacks", because they come from the CWE and prove nothing here; without any it says "MITRE lists none for this weakness" (neither drawn).

Implementation notes for the 0.2 scoring screens, second part: adjusting the CVSS vector (F-013):
- The Score panel, the editor, the "adj." mark and the adjusted CVSS card are as designed. Settings in the panel is a link.
- The editor is drawn for CVSS 4.0. For 3.1 it is the same dialog with its eight metrics. In narrow windows each metric's name goes over its values.
- The line of the original shows only the metrics that change ("CVSS:4.0/…/PR:N/…"), as drawn, or the whole vector when none does.
- **Approved difference from the design**: the CVSS card says who adjusted the score and when, with "Restore original" and a dialog like that of the report texts. The version that is not shown has the "adj." mark too.
- History has both vectors under "Jane Doe adjusted CVSS 4.0 9.3 → 8.7", and the justification (not drawn). The audit log says "Finding score adjusted in acme-webshop: CVSS 4.0 9.3 → 8.7".
- States that are not drawn: "Calculating the score…"; when the score cannot be calculated, a warning says that it can still be saved; saving the vector it already has, or the original, says so. When someone else has changed the score, a warning shows the current one, and what was chosen and written stays. If the project shows another version or the user can no longer adjust, the editor stays read-only so that the justification can be copied.

Implementation notes for the 0.2 scans screens: the global Scans page and the filters (F-011):
- The sidebar has the designed Scans entry, between Projects and Findings. The project's Scans tab has the same filters, but for Project, and shows them once the project has a scan.
- **Approved difference from the design**: Status takes several values, with the list of checkboxes of the Findings filters. The Mode filter, tagged 0.2, came in 0.3 with the second mode, and works in the same way.
- "Launched by" lists usernames, like the column, without the display names drawn.
- As in Findings, the Project filter lists archived projects last, as "a-old (archived)", and their scans show only when chosen. Changing the project clears "Launched by".
- States that are not drawn: with no scans in any project it says "Scans are launched from a project. Those of all your projects appear here."; a project in the URL that does not exist, or is not visible, says so; someone from a link who launched none of the scans is "Unknown user".

Implementation notes for the 0.2 Dashboard and Overview (F-011):
- **Approved difference from the design**: every count is a link to the list of what it counts, which is not drawn. They look as designed, underlined on hover and with the usual focus ring; a whole severity card or bar can be clicked.
- "Open by scan mode", tagged 0.3, came in that version. The place of Generate report (0.8) is empty.
- "Open by tool" has a bar for each part of Trivy, dependencies and secrets, because each opens its own list; the design has one. Its column of names is 150px wide to fit them.
- Bars are scaled to the highest count of their chart. Statuses use the text colour of their chip, the others the accent.
- Recent scans has less room than the Scans page, so its cells have less padding in windows up to 1400px. Under 1100px the charts are in one column.
- "Nothing to show yet" has no charts nor projects; Recent scans is under it if one is queued or running.
- States that are not drawn: a chart without bars says "Nothing open", or "None of the open ones has a category" when vulnerabilities are open but none has an OWASP category; what cannot be loaded says so in its place.

The Opengrep card of a scan (0.5, F-004), not drawn:
- Under its files it says when the analysis between files did not finish, in the style of the hint about files.
- The line of Opengrep in New scan names Express: "rules for Express, and generic ones for" the other languages.

The version in the sidebar (F-016), asked for by the maintainer and not drawn in any source:
- "v0.2.0" to the right of the wordmark, on its baseline, 12px in `muted`. Only in the sidebar: the sign-in and account setup pages keep the logo as drawn.

## Iteration 1e (version 0.3, F-002, F-007)
Targets, their scope and authorisation, private addresses, and black box scans. Reuses the tokens, shell, tables, chips and dialogs of the earlier iterations; there are no new tokens. Each screen comes in dark and light (`*Light.dc.html`). Behaviour: `docs/specs.md`, F-002 and F-007 (0.3).

| Screen | Source (authoritative) | Notes |
|---|---|---|
| Targets tab, target page | `source/Targets.dc.html` | List with authorisation and private address chips, row menu, empty states, loading and errors; the target's page with its scope, authorisation record and recent scans; Viewer and archived project |
| Add and edit target | `source/TargetForm.dc.html` | Full page with a scope preview; scope widened, validation errors, private address |
| Target dialogs | `source/TargetDialogs.dc.html` | Record authorisation, save a wider scope, delete target |
| Private addresses | `source/AdminAddresses.dc.html` | Admin tab next to Users and Audit log; approve, refuse and revoke dialogs; count in the sidebar and the tab, and the notice on the Dashboard |
| New scan, 0.3 | `source/ScanNew03.dc.html` | SAST only and Black box, target, intensity, Full's warning and confirmation, and why launching is disabled, for Managers and Analysts |
| Scan detail, black box | `source/ScanDetail03.dc.html` | Facts, ZAP card with figures, scope used, blocked requests, failures and partial results |
| Finding detail, HTTP | `source/FindingHttp.dc.html` | Affected URLs, no parameter, cut and binary evidence |

Placement choices made by the design:
- The authorisation record is read on the target's page. Recording it is a dialog, opened from the Targets tab, the target's page and New scan.
- Up to 10 affected URLs are shown; with more, there is a filter, Show all and Copy list.

States the design describes instead of drawing them:
- Loading, load errors and saving errors follow the ones drawn in Targets. A saving error keeps what was written.
- New scan on an archived project: the 1d notice "This project is archived".

Where the app differs from the design, because of the specs:
- **Only admins see the address a name resolves to.** The target form, New scan and the scan's "Address not allowed" say "resolves to a private address", without the address. The Private addresses screen shows it.
- A name is resolved when the target is saved, not while it is written, so its private address notice shows on the target's page. An address written as such, like 169.254.169.254, is checked in the form.
- **Revoking an approval cancels the queued and running scans of the target.** The dialog says so. The target then says "Private address · revoked", with "Ask again" for Managers, as after a refusal; it does not go back to waiting on its own.
- Adding the first allowed path narrows the scope and removing the last one widens it, although the dialog's note speaks only of adding.
- Blocked URLs have no query string. The reasons also include "Method not allowed in a passive scan" and "Ambiguous path".
- Limits in the texts (2 h, 64 KB) are illustrative: the app shows the real ones.

States the specs need that are not drawn, to be built from the drawn patterns:
- A host name that does not resolve: a warning on the target's page.
- The scan failure "Certificate not valid", like "Target unreachable".
- Deleting a target that a queued or running scan uses: the dialog says that it cannot be deleted yet.
- An admin saves a target with addresses waiting for approval: the Approve dialog of Private addresses opens after saving, with all of them. Cancel leaves them waiting.
- A host that is this computer (`localhost`): "This computer" where the address would go.
- The scope changed while someone was authorising it: the dialog shows the current scope and asks for the confirmation again.
- The target in the lists of scans: its name under the mode.

Built in the targets part of 0.3, from the drawn patterns:
- "Scans can launch" is only said when nothing about the hosts stops them.
- The target's page for Managers has the row's Edit and ••• menu in its header, and Record authorisation in the Authorisation card. Previous records opens in place.
- The hosts' states are notices under the title: waiting for an admin, refused with its reason, revoked, not resolved, and saved before addresses were checked. Ask again is below them.
- An address that can never be scanned is refused next to its host, without saying which kind it is.
- Someone else changed the target while it was being edited: a notice above Save keeps what was written and offers the current version.
- With more than 200 private addresses, each list gets the pager of the other lists.
- People are shown by their username, which is what the API gives.
- This computer (`localhost`): "This computer" as the address, and "is the computer where whisker runs" in the target's notice. Its port where whisker is published is refused next to the host.
- An admin saves a target with addresses waiting: the Approve dialog opens on the target's page. With several, it lists each address and its host, and approves them all. If one fails, it stays open with that one.

Built in the scans part of 0.3, from the drawn patterns:
- The sentences about private addresses on New scan are those of the target's page, after "Waiting for an admin.", with "Ask again" for Managers once an address was refused or revoked. Hosts that were never checked also say why launching is disabled.
- A link to New scan with a target that no longer exists says so, and does not choose another one.
- Editing the target, like changing the target or the intensity, clears Full's confirmation. If someone edits it while the page is open, launching is refused and the page shows its scope now.
- "Target unreachable" and "Address not allowed" do not name the host, and the time limit is not given in hours: the API does not have them.
- The scope used says whether the target was edited or deleted later only when it was. A deleted target has no link.
- Blocked requests show their total while the scan runs, and the list once it ends, because it is stored then. "Host not in scope" and "Port not in scope" are one reason, "Host or port not in scope"; excluded and not allowed paths are "Path not in scope".
- In the lists of scans, the target's name is under the mode, and Input has its host.
- Recent scans has the 5 newest of the target, and Never scanned when it has none.

Built in the findings part of 0.3, from the drawn patterns:
- **Approved difference from the design**: the parameter is highlighted in the request and the evidence in the response, with the colours of a matched line of code. The panels say so next to their title.
- The request opens by itself when it has the parameter, and the response always. A long one scrolls inside its panel, to what is highlighted.
- Parameter says "None" without a reason, and Evidence is left out when the tool gives none. Path template belongs to 0.5, with the correlation of code and HTTP.
- The affected URLs have no method: only the URL is kept. The list is left out when the only URL is that of the location. With more than 500, it says how many are kept.
- The note of a cut text gives what whisker keeps, 16 KB, not how long it was.
- **Approved, not drawn**: when the start URL only answers with errors, the scan page and the findings lists have the notice of Partial results, with the status code and, on the scan page, what to check.

The user in the sidebar is always an admin in these boards; the role that matters is the one in the project header. The light sources use the off-palette values of iteration 1b; the existing tokens are kept.

## Iteration 1f (version 0.4, F-008)
Test users, sign-in hosts, the login test and gray box scans. Reuses the tokens, shell, tables, chips, notices and dialogs of the earlier iterations; there are no new tokens. Each screen comes in dark and light (`*Light.dc.html`). Behaviour: `docs/specs.md`, F-008 (0.4).

| Screen | Source (authoritative) | Notes |
|---|---|---|
| Test users and sign-in hosts | `source/TargetUsers.dc.html` | Panels of the target's page: none, one and two users, in use by a scan, Analyst, Viewer, archived project; sign-in hosts in the target form and its preview; loading and errors |
| Add and edit test user | `source/TestUserForm.dc.html` | Full page with a summary. Seven sign-in methods, steps, one-time code, client certificate, signed-in check; credentials already set and asked for again; validation errors, login URL outside the target, script refused, delete dialog |
| Login test | `source/LoginTest.dc.html` | Side panel over the target's page or New scan: waiting, running, passed, not confirmed and failed, for Managers and Analysts, with nine reasons |
| New scan, 0.4 | `source/ScanNew04.dc.html` | Gray box with its test user, Full's own confirmation, a token that ends before the scan does, and why launching is disabled |
| Scan detail, gray box | `source/ScanDetail04.dc.html` | Test user and method, the sign-in phase, the session while the scan runs, failures and partial results |
| Lists, finding and chart | `source/GrayBoxExtras.dc.html` | Test user in Scans; Mode and Found as in Findings; who found a finding; hidden credentials; "Open by scan mode" with three modes |

Placement choices made by the design:
- Test users are a panel under the header of the target's page. Sign-in hosts are another one below the scope, with a dashed border and a key icon, so that they are not taken for hosts that are scanned.
- Only the method's section of the form changes between methods. The one-time code, the client certificate and the signed-in check are sections of their own.
- The login test shows its steps as they finish, without a percentage. Each failure says the step, the reason, what to do and, for Managers, a button that fixes it.

States the design describes instead of drawing them:
- Loading, load errors and saving errors follow the earlier iterations. A saving error keeps what was written, but asks for the credentials again.
- Archived project: test users are read-only, and Test login and Launch are hidden.
- OAuth 2.0 with client credentials: the password grant's section without user name and password.
- Recorded script before choosing a file: the drop zone of iteration 1d.

Where the app differs from the design, because of the specs:
- **The one-time code is only for Login page, Login request and Recorded script.** The other methods have nowhere to type it.
- **The current code is only shown while a new seed is being typed**, to compare it with the phone. Once saved, neither the seed nor its codes can be read.
- **Scripts may only drive the browser.** The text of a refused script leaves out "send requests".
- A login test waits for any other one in whisker, not only for those of its project. The panel says "Another login test is running", without saying whose.
- "Requests that signing in needed" lists the ones other than `GET`, `HEAD` and `OPTIONS`, which are those that a passive scan has to allow.
- "Next renewal" shows only when whisker knows when the session ends.
- Only admins see the address a name resolves to, for sign-in hosts too (iteration 1e).
- Limits, versions, path templates such as `/orders/{id}` and the CVSS or tools of the sample data are illustrative.

Built in the sign-in hosts part of 0.4, from the drawn patterns:
- The panel of sign-in hosts is only there when the target has some. The dialog that records an authorisation has it too, below the scope.
- What each sign-in host is for ("Sign-in page and token endpoint") is not shown: it depends on the test users.
- The notice that adding a sign-in host ends the authorisation shows only when it does.
- The state of private addresses next to the target's name counts the sign-in hosts. New scan only does for Gray box, because black box scans do not use them.
- An admin who approves or revokes an address sees "sign-in only" next to a sign-in host.

Built in the test users part of 0.4, from the drawn patterns:
- **A pasted token or cookie goes only to allowed hosts**, so its Sent to leaves out the sign-in hosts. A client certificate can go to both.
- Replace leaves an empty field, which says that leaving it empty keeps the saved credential.
- Type another value has a field for the value next to its selector.
- A login request says that Managers can read its body.
- A recorded script asks for a user name and a password only when it has their marks.
- When new hosts would receive the certificate, its own section says that it has to be uploaded again. Any other change shows the notice above the form.
- The notice about when a token ends does not compare it with the time limit of scans. It warns when less than a day is left.
- Credentials that cannot be read, because the key of whisker changed, have a chip in the panel and a notice above the form.

Built in the login test part of 0.4, from the drawn patterns:
- **The last result opens without testing again**: who ran it and when, below its chip, is a link to the panel for Managers and Analysts. Each test is an attempt to sign in, and too many could lock the account. An open panel has its own address, so an Analyst can send it to a Manager.
- Requests that signing in needed have no status and no body: whisker only keeps their method and URL.
- When the session ends is shown if whisker knows it.
- Reasons that are not drawn: a check that says the same with and without the session, a new private address that waits for an admin, an address that can never be scanned, and a test that whisker could not finish. The last three have no button, because the test user is not the problem.
- Certificate refused also covers an application that asks for a certificate when the test user has none. With other methods than Client certificate, its button is Edit certificate and opens that section.
- Field not found says the number of the step or statement when the person wrote them, and its button is then Edit steps or Replace script.
- "Add as sign-in host" adds it at once and closes the panel. The authorisation has to be recorded again before the next test.
- A panel without a result (the test was cancelled, or something that it tried changed) says so and offers Test login.
- While no test can start, Save is the button that sends the form, and Save and test login is disabled with the reason.

Built in the gray box scans part of 0.4, from the drawn patterns:
- **No login test while a scan uses the test user**, although the design draws Test login enabled: another sign-in could end the session of the scan. New scan can still launch, and that scan waits.
- "Not tested" does not say who changed the test user or when, because a change of the target also deletes the last test. Its text says "since the last change".
- The chip of the last login test opens its result in New scan too.
- New scan has notices that are not drawn: credentials that cannot be read, an expired certificate, a login test that has not ended, a certificate that ends before the scan does, and a test user that was deleted meanwhile.
- **Login page is suggested for single-page apps** in the form of the test user and in New scan, with the methods that sign in without a browser (Login request, OAuth 2.0, Token or cookie). It is a notice that is not drawn: without it, a scan that never saw the pages behind the login looks complete.
- A failed login test only leads to Edit test user when its settings can solve it. Otherwise it says what to do.
- The session of a running scan says how long ago it was checked. With a pasted token it says when it ends instead of its next renewal.
- A scan that lost its session says for how long, not between which times.
- **Found as is only in projects with findings of targets**, as a column and as a filter. The list of all projects does not have it, because names of test users belong to a target.
- The finding page says "while the session was lost in scan #26", without for how long: the page of the scan says it.
- The note about hidden credentials shows only when the stored request or response has some.

States the specs need that are not drawn, to be built from the drawn patterns:
- Test login when the authorisation is not recorded or a private address waits for approval: disabled, with the reasons of New scan.
- A login test that was cancelled: the last result is "Not tested".
- A private sign-in host waiting for approval, refused or revoked: the notices of the target's hosts.
- whisker has no key to encrypt credentials, or it changed: a notice above Save, or next to the credentials that have to be typed again.

The user in the sidebar is always an admin in these boards; the role that matters is the one in the project header. The light sources use the off-palette values of iteration 1b. The greys of the picture of the last page in `LoginTest` belong to the application drawn in it, not to whisker.

## Iteration 1g (version 0.5, F-004, F-009, F-016)
White box scans, correlated findings and the link to the source code. Reuses the tokens, shell, tables, chips, notices and panels of the earlier iterations; there are no new tokens. Each screen comes in dark and light (`*Light.dc.html`). Behaviour: `docs/specs.md`, F-004, F-009 and F-016 (0.5).

| Screen | Source (authoritative) | Notes |
|---|---|---|
| New scan, 0.5 | `source/ScanNew05.dc.html` | White box: Passive and Full, without signing in and as a test user; tools that are always on; launching disabled without source code |
| Scan detail, white box | `source/ScanDetail05.dc.html` | Five cards. Routes in the cards of Opengrep and ZAP, the Correlation card in each state, and the side panel with the list of routes |
| Correlated finding | `source/CorrelatedFinding.dc.html` | Correlated badge, several places, the state of each side, possible relations and history |
| Lists, chart and link | `source/WhiteBoxExtras.dc.html` | Correlated in Findings and its filter; White box in Scans; "Open by scan mode" with four modes; the Source code link |

Placement choices made by the design:
- **Correlated** is an outlined, muted pill with a link icon. **Possible relation** is the same with a dashed border. Neither uses the colours of a severity or a status, nor looks like Exploitable (0.6), a filled red chip with a bolt. The badge explains itself on hover and on keyboard focus (a button with `aria-describedby`).
- In the findings list, the mark goes under the title. A correlated vulnerability has two lines in Location: the code, then the URL, each with its icon. Each is cut from the left, with the full value on hover.
- The Correlation filter comes after Mode: All, Correlated, Possible relation.
- In the scans list, a White box row has the upload and the target in two lines, and "as Customer" when it used a test user.
- With several places, buttons above the location choose one. The pair that whisker matched is shown first. Occurrences lists them all.
- The state of each side is two neutral chips above the location. Neither uses the colours of success or warning, because the vulnerability is still open.
- A possible relation is an info notice under the title of both pages, without actions.
- What whisker writes in the history because of the correlation has a small "Correlation" pill.
- The list of routes is a side panel, like the login test, opened from the Opengrep card. 10 per page.
- A correlation that could not run is "Not run", in grey. It is not a failure.
- The notice about requesting the routes is a warning below the intensity, for Passive too.
- Opengrep and ZAP have a lock and "always on" instead of a disabled checkbox.
- The Source code link goes under the version, on every page with the sidebar. It opens in a new tab with `rel="noopener"`, and says so to screen readers.

States the design describes instead of drawing them:
- Narrow layout: there is none yet. The link will go at the end of the menu, under the version.
- The other reasons to disable launching: those of `ScanNew03` and `ScanNew04`.
- Roles and archived projects: as in the earlier iterations.
- Correlation running: the queued card with the Running chip and its bar.
- Loading and errors, also in the list of routes: the notices of iterations 1b and 1c.

Where the app will differ from the design, because of the specs:
- **Passive says that it can hardly correlate**, with a note below the intensity that is not drawn: "Passive sends no attacks, so ZAP can find almost none of the flaws that are correlated. Choose Full to correlate." The six correlated flaws of the passive scan in `ScanDetail05` are illustrative.
- **Routes that ZAP did not receive** can have two more reasons, which are not drawn: a passive scan only requests `GET` routes, and at most 1,000 are sent. "Used to sign in" only applies to scans with a test user.
- The findings list keeps its other filters and columns, such as Found as, CWE / OWASP and CVSS.
- The page of a white box scan keeps the scope that it used, its sign-in hosts and its blocked requests, as in the other scans of a target (`ScanDetail03`, `ScanDetail04`). They go next to ZAP and below.
- In the scans list, the mode keeps the name of the target below it, as in the other modes.
- The tools that can be left out look as in SAST only, on New scan.
- A correlated finding shows the data flow below its code, as drawn in `FindingDetail`.
- "First seen in" is the oldest scan of the two sides that were joined.
- Scan numbers, limits, versions, files and flaws of the sample data are illustrative.

States the specs need that are not drawn, to be built from the drawn patterns:
- ZAP waiting only for the secrets scan: "Starts when Trivy (secrets) finishes."
- A target without test users, in White box: the list only has "Without signing in", and the text says that the target has none.
- A step of the data flow in a line with a secret: "Hidden: this line has a secret", as in the code. A finding of code with no known path has no "Data flow".
- The parameter of a finding of code is only in the API until the page of a correlated finding shows it.
- A finding with more than one possible relation: one notice, with a link to each.
- The routes of a scan whose code was deleted: the panel says that they were deleted with it. While the scan looks for secrets, it says that they appear later.
- More than 5,000 routes: the panel says how many are not kept.
- A route that is not resolved can have a third reason: "The code does not say where its router is used". A router of a package has the path where it is used before "(router from ...)", and its method is `USE`.
- A path with a secret: "Hidden: this path has a secret".
- Part of the code was not read for its routes: a line in the small text of the Opengrep card.
- Scans of only code have the routes too. Their empty list does not speak of ZAP, nor of the version: "whisker looks for Express routes only. The code findings are kept."
- A cancelled scan: the Correlation card is Cancelled.
- Joined texts or CVSS vectors when both sides had one: the one that is not used is in the history, as an entry with the Correlation pill.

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
