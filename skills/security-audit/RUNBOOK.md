# Runbook: a complete whitebox run with a final report

This is the full sequence, from an audit of the source to one final report that states every finding in the terms of the standards and, where the owner authorised it, confirms the findings against a running system. Follow it in order. `$SKILL_DIR` is the directory of this skill, `$REPO` the checkout under review, `$OUT` the audit directory (outside the repository).

It is a whitebox run: the audit reads the full source, and active validation runs with that knowledge against the owner's own authorised `local` or `staging` system. Each step is described in its own file; this runbook chains them.

## 0. Before you start

Fill the engagement record. Copy `standards/engagement.example.json` to `$OUT/engagement.json` and set, with the user, the test object, the scope, the period, and who authorised the test. For active validation, also set `active_authorization` (statement `true`, environment `local` or `staging`, who authorised it) and `authorized_targets` (the hosts, ports, and protocols you may test). Never set the environment to anything but `local` or `staging`.

## 1. Audit the source

Run the full audit and its final report ([SKILL.md](SKILL.md) `Choose a workflow`, [UNIT-REVIEW.md](UNIT-REVIEW.md) `Quick start`). This produces `$OUT/final.json` and `$OUT/FINAL-REPORT.md`. Run `advise.cjs` first and show the plan; start the agents only after the user approves.

## 2. Classify against the standards

```sh
node "$SKILL_DIR/standards/standards.cjs" prepare --out "$OUT" --checklist
```

Start one read-only agent for each prompt in `$OUT/standards/prompts/`, in `$REPO`, and save each reply as `$OUT/standards/results/<name>.json` ([STANDARDS.md](STANDARDS.md)). The checklist pass marks which runtime tests of the Web Security Testing Guide are still open; active validation answers them next.

## 3. Active validation against the running system

Only when the engagement record authorises a target ([ACTIVE-VALIDATION.md](ACTIVE-VALIDATION.md)). Bring up the target (a `local` target starts from `$REPO` in the sandbox; a `staging` target the owner runs). For each lead to reproduce and each open runtime test, run the probe for its protocol. Every probe runs the gate itself and refuses an unauthorised target.

```sh
# Web and API
node "$SKILL_DIR/standards/probes/http-probe.cjs"      --engagement "$OUT/engagement.json" --target 127.0.0.1:8080 --action request --path /
# MQTT
node "$SKILL_DIR/standards/probes/mqtt-probe.cjs"      --engagement "$OUT/engagement.json" --target 127.0.0.1:1883 --action connect
# Object storage
node "$SKILL_DIR/standards/probes/s3-probe.cjs"        --engagement "$OUT/engagement.json" --target 127.0.0.1:9000 --action anonymous --bucket tenant-a
# Streaming
node "$SKILL_DIR/standards/probes/streaming-probe.cjs" --engagement "$OUT/engagement.json" --target 127.0.0.1:554  --action describe --path /cam1
```

Collect the results into `$OUT/active/active.json` (the shape is in [ACTIVE-VALIDATION.md](ACTIVE-VALIDATION.md)), naming the environment, the targets, and the status of each test the pass answered. When an active step reproduces a finding, a fresh verifier promotes it to `confirmed` with the observed result.

## 4. The final report

```sh
node "$SKILL_DIR/standards/standards.cjs" report --out "$OUT" --engagement "$OUT/engagement.json" --lang de
```

This writes `$OUT/SECURITY-ASSESSMENT.md`: the test object and conditions, the management summary with the BSI rating of each finding, the technical findings with their CVSS v4.0 vector and score, the active validation section, the coverage against the Web Security Testing Guide, the reference to ISO/IEC 27001 Annex A, and the gaps. Exit status 3 means the report names gaps; read them and close what you can (a missing reply, an unauthorised target left as a lead).

## What a complete run proves, and what it does not

- The findings are claims from reading the source, each checked by a second reviewer, and the ones that active validation reproduced carry an observed result from the running system.
- Active validation covers only the authorised `local` or `staging` system, over the protocols you ran. It never touches production, and it answers only the runtime tests the probes reached.
- A clean report is possible. State that, with the coverage and the gaps, rather than inventing low findings.
