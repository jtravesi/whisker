# rules

Opengrep rule packs maintained by the project (MIT): `generic/` for rules that apply across stacks, then one folder per stack. Third-party rule sets are not vendored (roadmap decision A-04). The rules are baked into the Opengrep image, so the rules version follows the whisker version.

## A rule

One rule per file, `<id>.yaml`, with its test file next to it: same base name, the language's extension (`<id>.py`, `<id>.js`...). The test file marks the lines the rule must match with `# ruleid: <id>` (or `// ruleid: <id>`) and the lines it must not match with `ok: <id>`.

```yaml
rules:
  - id: py-sqli-string-building          # [a-z][a-z0-9-], 3 to 64 characters, unique
    languages: [python]
    severity: ERROR                      # ERROR, WARNING or INFO (not used for scoring)
    message: >-                          # the finding's description: plain text, no $METAVARIABLES
      A SQL query is built with string formatting or concatenation. ...
    metadata:
      title: SQL query built from strings      # at most 120 characters
      cwe: [CWE-89]                            # CWEs of MITRE view 1450
      owasp: "A05:2025"                        # the category view 1450 gives those CWEs
      vuln_class: sqli                         # chooses the F-015 verifier
      sink_type: sql-query
      verifier: sqlmap                         # planned F-015 verifier, or none
      confidence: medium                       # high, medium or low
      cvss_v3_1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
      cvss_v4_0: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    patterns: ...
```

The CVSS vectors are the rule's defaults for a typical exploitable case; analysts adjust them per finding during triage (F-012).

## Checks

- `make gen` turns the rules into the table the worker embeds (`backend/internal/opengrep/rules.gen.json`) and fails on missing or unknown metadata, a CWE outside view 1450 or in another OWASP category, an invalid CVSS vector, a duplicate ID or a rule without a test file. Commit the regenerated table with the rule.
- `make check` (or `make check-rules` alone) runs `opengrep --test` on every rule in the built image, with no network.
- `metavariable-pattern` is refused: Opengrep writes a temporary file for it, and the scan sandbox has a read-only root filesystem. Use `pattern-not` and `metavariable-regex` instead.
- A finding's title, description, CWE, OWASP, confidence and CVSS always come from the rule, never from what Opengrep prints.
