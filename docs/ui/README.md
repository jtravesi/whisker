# UI design handoff

Designed with Claude Design. Claude Code implements the web UI **only** from what is in this folder. If a screen or state is missing, stop and ask for a new design iteration instead of inventing it.

## Iteration 1 (version 0.1)
| Screen | Source (authoritative) | Notes |
|---|---|---|
| Findings list | `source/Main.dc.html` | Severity summary, filters, findings table, pagination |
| Finding detail | `source/FindingDetail.dc.html` | Taxonomy cards (CVSS, CWE, OWASP, CAPEC), data flow + code, editable report texts, triage, CVSS, history |
| Projects | `source/Projects.dc.html` | Projects table with role, new project form (report language, CVSS version). Superseded by iteration 1c (`source/ProjectsStates.dc.html`) |
| New scan and progress | `source/NewScan.dc.html` | Scan mode, archive upload, tools, live job progress, scan history |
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
