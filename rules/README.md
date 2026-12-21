# rules

Opengrep rule packs maintained by the project (MIT): `generic/` for rules that apply across stacks, then one folder per stack. Each rule has tests (code it must match and code it must not match).

Mandatory metadata: `cwe`, `owasp`, `vuln_class`, `sink_type`, `verifier`, `confidence`, and default CVSS 3.1 and 4.0 vectors. See the F-004 acceptance criteria in `docs/specs.md`.

Third-party rule sets are not vendored (roadmap decision A-04).
