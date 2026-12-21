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
