# agent-volumes-conformance

An independent conformance report for the Agent Volumes
v0.1.0-rc.1 fixture corpus, published so other implementers can
compare fixture coverage, as the project's conformance page invites
("Publish or share the report so other implementers can compare
fixture coverage").

## What is claimed

One family only: **archive and integrity** — `digest-vectors.json`
(9 golden vectors), `digest-invalid-cases.json` (5 refusals),
`tar-archive-profile-cases.json` (8 cases). 22 of 22 pass, no
differences:

- 9/9 digests reproduced byte-for-byte (the runner first checks its
  constructed canonical byte stream against the canonical input each
  vector itself states, then hashes).
- 5/5 refusals with the exact published failure categories.
- 8/8 archive-profile cases: the valid set accepted, refusals with
  the exact published categories.

Per the project's own words, a conformance report is a statement
about the artifact and vector surface only; it is not a
certification. The corpus's other families (manifest, resolver,
trust, and the rest) were not run and are not claimed.

## The report

`conformance-report.json` — written in the project's published
schema (`schemas/conformance-report.schema.json`) and validated
against it with 0 errors. SHA-256:
`caaa6cb40915507102847975c3f969eaa1871dad5c2247a6bc53dde49d6c3453`.

Run against the spec repository at commit
`171252e88c30b7d72163b8ff8717da93d6f2d87a`, fixtures as pinned in the
build record. Raw runner output: `run-output.txt`.

## The runner

`agent-volumes-runner` 0.1.0 (in `runner/`): a small Rust program
built clean-room from the specification prose — the project's code
was not run. It claims the validator and harness roles for this
family. 5 unit tests pass.

1OF1 Research.
