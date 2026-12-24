# taxonomy

Versioned mapping data: CWE, CAPEC (via CWE relationships), OWASP Top 10:2025 (via CWE view 1450), default CVSS 3.1 and 4.0 vectors per rule or CWE. Every table has tests.

## owasp-top10-2025.json

Maps each CWE that is a member of MITRE's view 1450, *Weaknesses in the OWASP Top Ten (2025)*, to its OWASP Top 10:2025 category: ten categories, 249 CWEs, each CWE in exactly one category. Source: the MITRE CWE catalogue, version 5.1. The backend embeds a copy (`backend/internal/taxonomy/owasp-top10-2025.gen.json`, refreshed by `make gen`), and the rule generator checks every rule's `owasp` against it.

CWE™ is a trademark of The MITRE Corporation. The CWE content is © The MITRE Corporation and used under the [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html).

To regenerate it from a newer catalogue, download `cwec_latest.xml.zip` from MITRE's CWE downloads page, unzip it into a scratch folder, and run from `backend/`:

```sh
docker compose -f ../docker-compose.check.yml run --rm --no-deps \
  -v /path/to/scratch:/cwe:ro backend-dev \
  go run ./internal/taxonomy/importcwe /cwe/cwec_vX.Y.xml > ../taxonomy/owasp-top10-2025.json
```

Then run `make gen` and `make check`: a CWE that moved to another category makes the rules that use it fail until their `owasp` is updated. Review the diff in the PR.

## cwe-capec.json

The name of every CWE, categories included, and the CAPEC attack patterns that MITRE's CWE catalogue relates to it (F-013), with their names and levels. Deprecated patterns are left out, and an entry does not inherit those of broader or narrower ones. Source: CWE 5.1 and CAPEC 3.9. About a third of the CWEs have any. The backend embeds a copy, refreshed by `make gen`.

CAPEC™ is a trademark of The MITRE Corporation. The CAPEC content is © The MITRE Corporation and used under the [CAPEC Terms of Use](https://capec.mitre.org/about/termsofuse.html); the CWE content, as above.

To regenerate it, download `cwec_latest.xml.zip` and `capec_latest.xml` from MITRE's download pages into a scratch folder, unzip the first, and run from `backend/`:

```sh
docker compose -f ../docker-compose.check.yml run --rm --no-deps -T \
  -v /path/to/scratch:/mitre:ro backend-dev \
  go run ./internal/taxonomy/importcapec /mitre/cwec_vX.Y.xml /mitre/capec_latest.xml > /path/to/scratch/new.json
```

Move the result to `taxonomy/cwe-capec.json`, then run `make gen` and `make check`. It has one entry per line: review the diff in the PR. Use the same CWE version as for `owasp-top10-2025.json`.

## trivy-secrets.json

Maps every built-in secret rule of the pinned Trivy version to the kind of secret shown to users, a CWE, a confidence and an impact level, which gives its default CVSS 3.1 and 4.0 vectors (F-006). The OWASP category is that of the CWE.

- **CWE**: private keys are CWE-321 (A04:2025), every other credential CWE-798 (A07:2025).
- **Confidence**: `high` when the format identifies the provider, `medium` for generic patterns.
- **Impact**: `critical` when the credential usually gives control of an account, code or infrastructure; `high` when it gives access to data; `medium` for limited services; `low` for identifiers that give no access without the secret that goes with them (which has its own rule), such as an AWS access key ID.

Keep one rule per line. The Trivy image build reads the IDs and fails if they differ from the rules of its version (`tools/README.md`). The backend embeds a copy, refreshed by `make gen`.

## zap-rules.json

Every scan rule of the pinned ZAP version (F-007). Those in `passive` and `active` run, and each has the title and description shown to users, a CWE and an impact, which gives its default CVSS 3.1 and 4.0 vectors. The OWASP category is that of the CWE. The confidence is the one that ZAP gives each result.

`helpers` run with the active rules and report nothing. `left_out` never run, for one of these reasons:

- `denial-of-service`: it could stop or slow down the application.
- `external-server`: it needs a server on the internet, or one that receives calls from the target.
- `outside-scope`: it is about something whisker does not scan, or that the scope-gateway answers.
- `informative`: it reports no flaw.

The impacts, from the most to the least serious:

| Impact | What an attacker gets |
|---|---|
| `takeover`, `takeover-conditional` | Control of the application or its server; the second one, only under some conditions |
| `data`, `data-conditional` | Data they should not read |
| `intercept` | What travels between the user and the application, from the same network |
| `browser` | Runs code, or shows content, in the browser of a user who opens a link |
| `action` | Makes a user do something without wanting to |
| `details`, `hint` | Details that help to prepare another attack; the second one may be a coincidence |
| `hardening` | Nothing by itself: a protection is missing |

Keep one rule per line. `make check` compares the IDs with the rules of the image and fails if they differ. The backend embeds a copy, refreshed by `make gen`.

## CVSS estimates

When a vulnerability is published with only one CVSS version, `backend/internal/scoring` estimates the other from the base metrics and flags it (F-013). A 3.0 vector is read as 3.1 and is not an estimate.

| 3.1 → 4.0 | |
|---|---|
| `AV`, `AC`, `PR` | Same value |
| `AT` | `N` |
| `UI` | `N` → `N`, `R` → `P` |
| `C`, `I`, `A` | `VC`, `VI`, `VA` |
| `S:U` | `SC`, `SI`, `SA` are `N` |
| `S:C` | `SC`, `SI`, `SA` are `L` where the matching impact is not `N` |

| 4.0 → 3.1 | |
|---|---|
| `AV`, `PR` | Same value |
| `AC` | `H` if `AC:H` or `AT:P` |
| `UI` | `N` → `N`, `P` and `A` → `R` |
| `S` | `C` if any of `SC`, `SI`, `SA` is not `N` |
| `C`, `I`, `A` | The higher of the vulnerable and subsequent system impacts |

With no vector at all, the 3.1 vector comes from the severity the source reports, medium when it reports none, and the 4.0 one is estimated from it:

| Severity | CVSS 3.1 |
|---|---|
| Critical | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| High | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Medium | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| Low | `AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` |
