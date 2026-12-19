# UI design handoff

Designed with Claude Design. Claude Code implements the web UI **only** from what is in this folder. If a screen or state is missing, stop and ask for a new design iteration instead of inventing it.

Design canvas (owner access): https://claude.ai/artifact/6coyAjYh8aLCLoxGya3SWu

## Iteration 1 (version 0.1)
| Screen | Source (authoritative) | Notes |
|---|---|---|
| Findings list | `source/Main.dc.html` | Severity summary, filters, findings table, pagination |
| Finding detail | `source/FindingDetail.dc.html` | Taxonomy cards (CVSS, CWE, OWASP, CAPEC), data flow + code, editable report texts, triage, CVSS, history |
| Projects | `source/Projects.dc.html` | Projects table with role, new project form (report language, CVSS version) |
| New scan and progress | `source/NewScan.dc.html` | Scan mode, archive upload, tools, live job progress, scan history |
| Login | `source/Login.dc.html` | Username, password, TOTP code, lockout notice |
| Design tokens | `source/Tokens.dc.html`, `tokens.json` | Periwinkle palette: dark (default) and light themes, severity colours, type |
| Brand | `source/BrandFinal.dc.html`, `../brand/` | Logo (sitting kitten), wordmark, app icon, favicon |

Open the design canvas link above to see the screens rendered. The `.dc.html` sources here are the authoritative copy.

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
