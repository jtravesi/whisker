# rules

Opengrep rule packs maintained by the project (AGPL-3.0): `generic/` for rules that apply across stacks, then one folder per stack: `express/` for Express on Node.js. Third-party rule sets are not vendored (decision A-04 in `docs/architecture.md`). The rules are baked into the Opengrep image, so the rules version follows the whisker version.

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
      title: SQL Injection                     # at most 120 characters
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

The title is the usual name of the flaw, such as "SQL Injection" or "Path Traversal", the same in every rule of its `vuln_class`. How the rule sees it goes in the message. A setting that is wrong says what is wrong: "Cookie without the Secure flag".

The CVSS vectors are the rule's defaults for a typical exploitable case; analysts adjust them per finding during triage (F-012).

### Confidence

`confidence` says how likely a match of the rule is a real vulnerability rather than a false positive. It is a property of the rule's pattern, so every finding of a rule carries the same value; verification (F-015) and triage (F-012) judge individual findings later.

- `high`: a match is almost always a real weakness. Either the pattern is an explicit insecure setting (TLS verification disabled, a weak cipher or ECB mode, an XML parser that resolves external entities), or the dangerous value comes from an unambiguous request source, such as PHP's `$_GET`, `$_POST` or `$_COOKIE`. A rule that follows a value of the request to a call that has no safe use for it, such as the text of a SQL query, is also `high`.
- `medium`: the dangerous call is certain, but the rule cannot be sure the value is attacker-controlled. This covers any non-constant value reaching `eval`, a shell command or a SQL string, and request objects recognised only by their name (`req.query`, `request.args`): the name is a guess, and sinks such as `sendFile` or `redirect` also have safe uses.
- `low`: the weakness depends on context the rule cannot see, or only matters together with another flaw. Examples: a weak hash, which matters for passwords but not for checksums; a cookie without HttpOnly, which only helps an attacker who also has an XSS.

Choose the lowest level that fits. A rule that can only reach `low` should say in its message when the match matters.

### Rules that follow a value

Those in `express/` have `mode: taint`: they say where a value enters (`pattern-sources`), what makes it safe (`pattern-sanitizers`) and where it does harm (`pattern-sinks`).

- They need the options `taint_intrafile: true` and `interfile: true`, to go through functions and files. Without them Opengrep finds less and does not say it, so `make gen` refuses the rule, as it does without the next one. It also refuses rules with `mode: taint` in other folders, because only those of `express/` run between files.
- The sources are the same in all of them, except where a part of the request cannot do harm. When you change them in one rule, change the others.
- They also have `taint_assume_safe_functions: true`: what a function returns is only dangerous if whisker sees its code or it is in `pattern-propagators`. Without it, everything that is looked up in a database with a value of the request would be a flaw. The propagators and the sanitizers of lists are the same in all of them too.
- In a propagator, write the names of the functions, one pattern each. A `metavariable-regex` with the same names makes the analysis between files several times slower.
- A check only makes a value safe where it decides: after `if (!allowed.includes(value)) return`, or inside `if (allowed.includes(value)) { }`. Calling `includes` and not looking at the answer is not a check.
- Point `focus-metavariable` at the argument that does harm, not at the whole call: a value in the bound parameters of a query is safe.
- With the same `vuln_class` as a generic rule, a flaw that both find is one finding, the one of this rule.
- Their test files show the safe ways to write the same code too.
- CWE-943 (NoSQL) and CWE-1336 (templates) are not in view 1450, so they use CWE-74 and CWE-94.

## Checks

- `make gen` turns the rules into the table the worker embeds (`backend/internal/opengrep/rules.gen.json`) and fails on missing or unknown metadata, a CWE outside view 1450 or in another OWASP category, an invalid CVSS vector, a duplicate ID or a rule without a test file. Commit the regenerated table with the rule.
- `make check` (or `make check-rules` alone) runs `opengrep --test` on every rule in the built image, with no network, and scans a small application whose values go from one file to another, and lists its routes.
- `metavariable-pattern` is refused: Opengrep writes a temporary file for it, and the scan sandbox has a read-only root filesystem. Use `pattern-not` and `metavariable-regex` instead.
- A finding's title, description, CWE, OWASP, confidence and CVSS always come from the rule, never from what Opengrep prints.
