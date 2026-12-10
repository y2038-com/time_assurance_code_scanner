# Deterministic CI scan (workflow pilot)

`.github/workflows/tacs-scan.yml` (**TACS Deterministic Scan**, job
**TACS (informational)**) runs the existing `tacs scan` CLI on a GitHub-hosted
Ubuntu runner with the LLM disabled and publishes the canonical JSON report as a
workflow artifact.

This is an internal pilot of CI integration, not a supported reusable GitHub
Action. SARIF output (issue #30) and a supported GitHub Action (issue #31) are
separate future work; SARIF is still planned to come first.

## Triggers

- Manual: **Actions → TACS Deterministic Scan → Run workflow**
  (`workflow_dispatch`).
- Every pull request (`pull_request`; `pull_request_target` is not used).
- Pushes to `main`.

The job has `contents: read` permission only, checks out without persisted
credentials, references no secrets, and uses SHA-pinned actions.

## What is scanned

```bash
tacs scan \
  --root tests/patterns \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --env-config configs/ci.ilp32_signed_32bit.env_config.json \
  --llm none \
  --min-risk medium \
  --out "$RUNNER_TEMP/tacs-results/findings.json"
```

- **Source:** the bundled C/C++ pattern fixtures under `tests/patterns/`.
- **Rules:** the packaged catalog `src/tacs/rules/y2038_sample_rules.json`.
- **Target:** `configs/ci.ilp32_signed_32bit.env_config.json`, a synthetic
  legacy embedded target: ILP32 with a signed 32-bit `time_t`. Whether time64
  entry points and `_TIME_BITS` are available is recorded as unknown
  (`null` / `"unknown"`), not asserted absent. `mitigation_path: upgrade_env`
  is required by the environment schema for this scenario and is an
  illustrative assumption, not a recommendation. The file is a demonstration
  target and does not describe any deployed product.
- **Threshold:** `--min-risk medium` (the CLI default, set explicitly).

The target is explicit because overflow risk depends on the target ABI and
`time_t` width, not on the machine running the scan. TACS never infers the
target from the runner's architecture (an x86-64 runner says nothing about an
ILP32 device).

## No LLM provider requests

The scan passes `--llm none` and the job sets `TACS_LLM_PROVIDER=none`. An
explicit `--llm` option takes precedence over environment and `.env` defaults,
so no provider credentials are needed. The network is used only to install
dependencies and upload the artifact.

In deterministic mode the scanner still constructs its internal LLM dispatcher
object (`LLMClient` with provider `none`). No provider SDK client or HTTP
session is created, and every analysis pass returns before building a prompt
or sending a request. The dispatcher does read `OLLAMA_API_KEY` /
`OLLAMA_CLOUD_TOKEN` from the environment when it is constructed; the workflow
sets neither.

The pilot tests check this with provider-flavored defaults and fake API keys
present. They replace `LLMClient._make_api_request` (the single path every
provider request takes) and in-process socket connections with functions that
fail, then assert that a `--llm none` scan makes no attempt. A control test
confirms that the same guard does observe attempts when a provider is selected.
The tests do not show that no LLM-related object is constructed. The socket
guard does not reach the separate IR scanner subprocess; a static test checks
that the subprocess script imports no network modules.

## Results

Each successful run uploads the artifact **`tacs-deterministic-results`**
(retained for 14 days). It contains:

| File | Contents |
|------|----------|
| `findings.json` | Unmodified canonical TACS report (schema 1.3); authoritative |
| `env_config.json` | The target environment config used |
| `provenance.json` | See below |

`provenance.json` fields:

| Field | Meaning |
|-------|---------|
| `tacs_version` | Installed package version |
| `report_schema_version` | `schema_version` from the report |
| `source_revision` | The checked-out commit that was scanned (`git rev-parse HEAD`, verified equal to `GITHUB_SHA`). For pull requests this is GitHub's temporary merge commit. |
| `event_name` | GitHub event that started the run (`push`, `pull_request`, `workflow_dispatch`) |
| `pull_request_head_revision` | For pull requests, the PR head commit. Recorded for reference only; it is **not** what was scanned. `null` otherwise. |
| `analysis_mode`, `llm_provider`, `min_risk`, `scan_root` | Scan settings |
| `rules.path`, `rules.sha256` | Rule catalog display path and SHA-256 of the file passed to `--rules` |
| `environment_config.path`, `.sha256`, `.config_id` | Target config path, SHA-256 of the file passed to `--env-config`, and its config ID |
| `report.file`, `report.sha256` | SHA-256 of `findings.json` as uploaded |

These are plain digests for cross-checking, not signatures or attestations.

The job summary shows the scanned revision, the event, the target, the analysis
mode, the minimum risk, files and lines scanned, and candidate and
retained-finding counts, all read from the report or provenance. It does not
include source snippets.

## Source context in the artifact

Running without an LLM keeps code away from model providers, but the artifact
itself contains source information. Anyone with read access to the workflow run
can download it. On the current function-first deterministic path:

- `findings[].source_snippet` holds up to the first 200 characters of each
  function body that contains candidates.
- `candidates[].one_line_snippet` holds bounded source-line context, currently
  capped at 240 characters.
- Other fields can carry source identifiers and locations: file paths, symbol
  and function names, `function_id`, line numbers, I/O function names,
  `findings[].preprocessor_context` (directive text), and
  `candidates[].propagation_paths` (argument and parameter expressions).

## Trust model

The workflow installs and runs code from the checked-out revision: the scanner,
the helper script, and the workflow file itself. A pull request author can
change any of them and therefore control what the run reports and uploads.
Reports from pull request runs are development feedback, not independently
trustworthy assurance evidence.

Runs on reviewed `main` revisions have stronger provenance, because the code
that ran was reviewed. They are still neither certifications nor independently
verified attestations.

## Failures vs. review candidates

| Outcome | Job result |
|---------|------------|
| Scan completed and report passed the checks below, with any number of candidates at any risk | **Success** |
| Revision mismatch, install error, invalid target config, scan error, missing or inconsistent report, upload error, summary publication error | **Failure** |

Before the scan, `scripts/ci_scan_report.py validate-env` checks the target
config against the environment schema, and the workflow confirms that the
checked-out commit equals `GITHUB_SHA`.

Before upload, `scripts/ci_scan_report.py finalize` checks the structure and
internal consistency of the serialized report as a deterministic result:

- `candidates`, `assessments`, and `findings` are present as JSON arrays, and the
  report matches the public result model (`ScanResults`).
- `schema_version` equals the installed scanner's `PUBLIC_RESULT_SCHEMA_VERSION`.
  The helper imports that constant from the scanner installed from the same
  checkout, so a schema bump normally advances both together; the check does
  not by itself force a review of the helper when the schema changes.
- Provider and model are `none`, `reasoning_effort` is null, and
  `analysis_status` is `not_requested`.
- `assessments` is empty.
- `meta.candidate_summary` and `meta.assessment_summary` equal the summaries the
  scanner's own reconciliation functions compute from the arrays. Counts must be
  JSON integers, every model-assessment count is zero, and both summaries' finding
  counts equal the number of findings.
- Every finding is a deterministic compatibility record: `y2038_issue` is
  `abstain`, `confidence` is 0, `y2106_issue` and `issue_type` are null or
  `abstain`, and `issues` is empty. Deterministic I/O-boundary fields are
  allowed.
- `meta.environment_config` matches the target config, including its
  `config_id`.
- The scanned revision (and PR head, when given) is a full lowercase hex commit
  ID.

If a check fails, `finalize` writes no provenance or summary, and no artifact is
uploaded.

The scanner checks serialization completeness itself, relative to its own
result collections. Before writing `findings.json` it checks that every
candidate, assessment, and finding in those collections serialized without
serializer warnings, that row counts and `candidate_id`/`assessment_id`
sequences match, and that the encoded report validates against the public
schema; it then replaces the file in one rename. If any of that fails,
`tacs scan` exits nonzero, the "Run deterministic scan" step fails, and nothing
is uploaded. These checks run before the helper's and do not replace them.

Passing all of these checks does not establish that the report is authentic,
that discovery found every relevant construct, or that the scanned code is free
of time rollover defects.

Any failed step adds this note to the job summary:

> **TACS workflow unsuccessful.** One or more workflow steps failed. See the
> failed step's log for details. A successful time-assurance assessment must
> not be inferred from this workflow run.

The note is the same whichever step failed. If only the final summary step
fails, the artifact may already have been uploaded.

Findings are candidates for human review, not confirmed defects. A clean scan
does not establish that the code is free of time rollover risks.

## Why it is informational

The workflow never fails because of what it found. For it to stay non-blocking,
maintainers must also keep **TACS (informational)** out of the branch ruleset's
required status checks. The workflow does not change rulesets or branch
protection.

## Local equivalent

```bash
python -m pip install .
python scripts/ci_scan_report.py validate-env configs/ci.ilp32_signed_32bit.env_config.json
out="$(mktemp -d)"
tacs scan --root tests/patterns --rules src/tacs/rules/y2038_sample_rules.json \
  --env-config configs/ci.ilp32_signed_32bit.env_config.json \
  --llm none --min-risk medium --out "$out/findings.json"
python scripts/ci_scan_report.py finalize \
  --report "$out/findings.json" \
  --env-config configs/ci.ilp32_signed_32bit.env_config.json \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --source-sha "$(git rev-parse HEAD)" --min-risk medium \
  --artifact-name tacs-deterministic-results \
  --provenance-out "$out/provenance.json" \
  --summary-out "$out/summary.md"
```

A fresh output directory avoids stale files; `--summary-out` appends, so reusing
one would duplicate the summary. As with any `tacs scan`, the scan session
directory is written under `results/scans/` in the working directory. It is not
uploaded.
