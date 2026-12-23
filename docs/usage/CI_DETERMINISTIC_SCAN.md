# Deterministic CI scan (workflow pilot)

`.github/workflows/tacs-scan.yml` (**TACS Deterministic Scan**, job
**TACS (informational)**) runs the existing `tacs scan` CLI on a GitHub-hosted
Ubuntu runner with the LLM disabled and publishes the canonical JSON report as a
workflow artifact.

This is an internal pilot of CI integration, not a supported reusable GitHub
Action. Local SARIF export from a canonical schema 1.3 report is available via
`tacs render --format sarif`. A separate demonstration repository has a
validated GitHub code-scanning upload; see
[GitHub code-scanning example](#github-code-scanning-example). A supported
reusable GitHub Action remains issue #31.

To run TACS from a different repository's workflow, see
[Using TACS from another repository](#using-tacs-from-another-repository).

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
- **Threshold:** `--min-risk medium` (the CLI default, set explicitly). The
  threshold is an inclusive candidate-retention filter: `medium` keeps
  medium- and high-risk candidates. Candidate risk is distinct from finding
  severity and model confidence. Provenance records the requested `min_risk`;
  a standalone canonical report does not necessarily record that threshold.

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

## Using TACS from another repository

The workflow above scans TACS's own fixtures from a TACS checkout. An
independent project can run the same public CLI in its own workflow. The
[TACS CI demonstration](https://github.com/y2038-com/tacs-ci-demo) is a small,
separate C project that does this. Its
[workflow](https://github.com/y2038-com/tacs-ci-demo/blob/main/.github/workflows/tacs-scan.yml)
and [README](https://github.com/y2038-com/tacs-ci-demo/blob/main/README.md)
contain the complete implementation and the commands for reproducing it
locally; this section summarizes the approach.

The artifact workflow is ordinary GitHub Actions integration. It is not a
supported reusable Action, and review candidates do not fail the check. The
same repository also contains a separate SARIF upload workflow, described
below. The artifact workflow:

1. Installs TACS with a normal `pip install` from a pinned full Git commit SHA,
   then checks the installed package's recorded source URL and commit.
2. Locates the rule catalog shipped in the installed package.
3. Declares its own target environment configuration and validates it against
   the environment schema shipped in the installed package.
4. Runs `tacs scan` with explicit deterministic settings from a temporary
   working directory.
5. Checks the canonical report and uploads it, with the configuration and a
   provenance record, as a workflow artifact.
6. Writes an informational job summary of counts read from the report.

### Installing a pinned revision

```bash
python -m pip install "time-assurance-code-scanner @ git+https://github.com/y2038-com/time_assurance_code_scanner.git@9ca6e740eba5a07e1a9ca69678c919790584819a"
```

The demonstration was validated with this commit. That source snapshot reports
package version `0.2.0` but includes development changes made after the 0.2.0
release, so installing the currently published 0.2.0 distribution from PyPI does
not reproduce the validated demonstration. The v0.3.0 release-preparation tree
contains those later scanner changes and is not yet published on PyPI. Pin a
full 40-character commit SHA rather than a branch or tag name. Pinning the TACS
source does not pin its Python dependencies, which are resolved at install
time.

### Rules, configuration, and scan

A consumer checkout has no `src/tacs/rules/` directory. Locate the standard
catalog in the installed package with `importlib.resources`:

```bash
RULES="$(python -c 'import importlib.resources as r; print(r.files("tacs") / "rules" / "y2038_sample_rules.json")')"
```

The environment schema is shipped the same way, as
`envui/schemas/environment.schema.json`. `tacs scan --env-config` validates a
supplied file against that schema and the semantic environment contract before
analysis begins. The demonstration still validates its configuration against the
packaged schema with `jsonschema` before scanning, and stops if validation fails.
That external check is defense in depth, not a substitute for scanner
validation. See [Environment configuration](../env_config.md).

The scan itself uses explicit settings:

```bash
mkdir -p "$RUNNER_TEMP/tacs-work" "$RUNNER_TEMP/tacs-output"
cd "$RUNNER_TEMP/tacs-work"
tacs scan \
  --root "$GITHUB_WORKSPACE/src" \
  --rules "$RULES" \
  --env-config "$GITHUB_WORKSPACE/.tacs/target.env_config.json" \
  --llm none \
  --min-risk medium \
  --out "$RUNNER_TEMP/tacs-output/findings.json"
```

- `tacs scan` writes intermediate session files under `results/scans/` relative
  to the current working directory. Running from a temporary directory keeps
  them out of the checkout and the artifact.
- `**/tests/**` is excluded by default. Supplying any `--exclude` replaces that
  default list rather than adding to it.
- `--llm none` makes no LLM provider requests and needs no provider
  credentials. Whether TACS looks up provider credentials when LLM analysis is
  disabled is a separate question, tracked in
  [issue #67](https://github.com/y2038-com/time_assurance_code_scanner/issues/67).

### Artifact and provenance

| File | Contents |
|------|----------|
| `findings.json` | Canonical TACS report, byte-for-byte as TACS wrote it; authoritative |
| `env_config.json` | Exact copy of the consumer-declared target environment configuration |
| `provenance.json` | Scanner identity, consumer revisions, scan parameters, and SHA-256 digests |

- The scanner is identified by its own pinned commit, and the consumer checkout
  by a separate revision.
- Pull request runs scan GitHub's temporary merge commit by default, not the PR
  head. The demonstration records the scanned commit and, for pull requests,
  the PR head commit.
- SHA-256 digests tie `findings.json` and `env_config.json` to the provenance
  record. The provenance is a consistency record written by the workflow run,
  not an independent attestation.
- The demonstration keeps artifacts for 14 days.

The demonstration's helper script and provenance format belong to that
repository. They are not TACS APIs, and TACS makes no compatibility commitment
for them.

### Validation

The demonstration was validated on GitHub-hosted Ubuntu 24.04 runners with
Python 3.12:

- [Initial implementation pull request](https://github.com/y2038-com/tacs-ci-demo/pull/1)
- [Push to `main`](https://github.com/y2038-com/tacs-ci-demo/actions/runs/48663768381)
- [Manual workflow dispatch](https://github.com/y2038-com/tacs-ci-demo/actions/runs/48666342628)
- [Zero-candidate scan](https://github.com/y2038-com/tacs-ci-demo/pull/2), which
  succeeded and published the normal artifact
- [Invalid target configuration](https://github.com/y2038-com/tacs-ci-demo/pull/3),
  an intentionally failing negative-path test: configuration validation
  rejected the file before scanning, and no artifact was published

Neither test pull request was merged. On the demonstration's 7 source files
(164 lines), the reference scan reports 14 deterministic candidates in 6
functions, 6 compatibility findings, and no model assessments. These counts
describe one small example; they are not a measure of detection coverage or
performance.

### Limitations and trust

- The demonstration's target environment is synthetic, not a characterization
  of a deployed product.
- Review candidates never fail the workflow. Installation, configuration, scan,
  validation, and artifact publication failures do.
- The demonstration workflow runs with `contents: read` permission only and
  uses no secrets. As in the [trust model](#trust-model) above, its workflow,
  configuration, and helper come from the revision under review, so a pull
  request can change what is scanned and reported.
- The canonical report contains source context (see
  [Source context in the artifact](#source-context-in-the-artifact)).
  Workflow artifacts may be accessible to users with repository read
  access, including users outside the project for public repositories.
  Consider source-code sensitivity, repository visibility, access
  permissions, and artifact retention before publishing scan reports.

Findings are candidates for human review, not confirmed defects. A clean scan
does not establish that the code is free of time rollover risks.

## GitHub code-scanning example

[tacs-ci-demo](https://github.com/y2038-com/tacs-ci-demo) also uploads SARIF to
GitHub code scanning. The validated tree is demonstration `main`
[`e8afd5f709ea378bc220251270e8c46d6594cc4e`](https://github.com/y2038-com/tacs-ci-demo/commit/e8afd5f709ea378bc220251270e8c46d6594cc4e).
The current workflow file is
[`.github/workflows/tacs-sarif.yml`](https://github.com/y2038-com/tacs-ci-demo/blob/main/.github/workflows/tacs-sarif.yml);
the copy validated below is
[that file at the merge commit](https://github.com/y2038-com/tacs-ci-demo/blob/e8afd5f709ea378bc220251270e8c46d6594cc4e/.github/workflows/tacs-sarif.yml).

The workflow installs TACS git revision
[`a617ac7bbc8d047f18c2c64c02c9ff744bf75300`](https://github.com/y2038-com/time_assurance_code_scanner/commit/a617ac7bbc8d047f18c2c64c02c9ff744bf75300).
`tacs version` on that revision still reports package `0.2.0`. The currently
published 0.2.0 package on PyPI does not contain this SARIF export. The v0.3.0
release-preparation tree contains SARIF export and is not yet published on
PyPI. The artifact-only workflow in the same repository stays pinned to the
earlier revision `9ca6e740eba5a07e1a9ca69678c919790584819a`.

Rendering uses the public CLI. The canonical JSON report stays authoritative:

```bash
tacs render findings.json --format sarif --sarif-path-prefix src --out findings.sarif
```

`--sarif-path-prefix src` is required here because the scan root is the
repository directory `src`. The renderer does not infer that prefix.

### Jobs and permissions

The scan job has `contents: read`. It installs the pinned revision, runs the
demonstration helper tests, validates `.tacs/target.env_config.json`, scans
with `--llm none`, renders SARIF, and publishes a four-file artifact:

- `findings.json`
- `env_config.json`
- `provenance.json`
- `findings.sarif`

The upload job has `contents: read` and `security-events: write`. It checks
out the scanned revision, verifies the transferred digests, and runs
`github/codeql-action/upload-sarif` with category
`/tacs/deterministic/ilp32_signed_32bit`. The artifact stores the SARIF
document from before upload. The upload action may add
`primaryLocationLineHash` to the submitted payload. That enriched document was
not retrieved.

Splitting the jobs keeps `security-events: write` off the scanner install and
scan steps. The upload job still runs the demonstration's helper from the
checked-out revision, so the split is not a boundary against workflow or
helper code in a trusted same-repository change. No personal access token is
used. Deterministic mode makes no LLM provider request and needs no LLM
credential. Installing TACS and calling GitHub still use the network. The
workflow does not sandbox the scanner off the network. Provider credential
lookup while LLM analysis is disabled remains
[issue #67](https://github.com/y2038-com/time_assurance_code_scanner/issues/67).

The demonstration helper is specific to that repository. It is not a supported
TACS API.

### What GitHub accepted

The merge of demonstration PR #4 pushed `e8afd5f` to `main` and ran
[the SARIF workflow](https://github.com/y2038-com/tacs-ci-demo/actions/runs/49838553878).
The retained SARIF SHA-256 is
`f673c5e3ba9c40dfc869cd59a7e45019f0b02b9080d61b7f363a910c70692c68`.
The report is schema 1.3, provider and model `none`, analysis status
`not_requested`, configuration `ilp32_signed_32bit`: 7 files, 164 lines, 14
candidates (13 high-risk-rule, 1 medium-risk-rule), 6 functions containing
candidates, 6 compatibility findings, 0 assessments, and 14 SARIF results.
GitHub analysis `2416716740` is on `refs/heads/main` at `e8afd5f`, tool `TACS`,
the category above, and `results_count` 14. Alerts 1–14 are open on `main` at
that commit. The arithmetic candidate is alert 7,
`TACS-DISC-arithmetic_scanner` at `src/session.c:14`. The narrowing cast is
alert 8, `TACS-DISC-time_t_cast` at `src/session.c:21`. Both messages include
"Findings are candidates for human review, not confirmed defects." and
"LLM analysis was not requested." API `security_severity_level` is null.
`end_column` is 0.

Results use SARIF level `note`. Catalog candidates keep `TACS-RULE-*`.
Candidates without a catalog rule use `TACS-DISC-<discovery_method>`. The
`tacs/v1` fingerprint is present in the pre-upload file. GitHub's alert
matching on the feature branch did not follow `tacs/v1` alone. Do not treat
`tacs/v1` as GitHub's deduplication key.

### Triggers and trust

The workflow runs on pushes to `main`, on same-repository pull requests
targeting `main` that are not from Dependabot, and on `workflow_dispatch`.
It uses `pull_request`, not `pull_request_target`. Fork pull requests are
skipped. A failed scan does not upload. For pull requests, GitHub checks out
a synthetic merge commit. Provenance records that scanned revision separately
from the pull request head. They are not interchangeable.

A same-repository pull request on the pilot branch uploaded 14 results to
`refs/pull/4/merge`. The pull request diff did not include the reported source
lines, and GitHub produced no inline annotations. Missing annotations on
unchanged lines are not a SARIF defect.

Findings are candidates for human review, not confirmed defects.
A clean scan does not establish that the code is free of time rollover risks.
An alert is not a confirmed time rollover defect. This example does not show
that every TACS result becomes a distinct alert in every repository.

### Behavior observed on the feature branch

These cases ran on `feature-sarif-code-scanning-pilot` before merge. They were
not repeated on `main`.

- An identical second upload created another analysis and did not add a
  duplicate of alerts 1–14.
- Inserting comments that moved later candidates by two lines kept some alert
  numbers and updated their lines. Two results whose own line text did not
  change were marked fixed and replaced by new alert numbers. Restoring the
  file reopened the original numbers. Alert numbers are not stable across
  arbitrary edits. The upload action's rolling line hash is a consistent
  explanation; the enriched fingerprint values were not downloaded.
- Replacing the narrowing-cast expression removed two candidates. The
  corresponding feature-branch alerts were fixed, then reopened with the same
  numbers when the expression returned.
- A real one-file scan with zero candidates uploaded one run and an empty
  `results` array. GitHub reported the earlier feature-branch alerts fixed.
  Restoring the original sources reopened alerts 1–14.
- An invalid `hardware_model` failed configuration validation. The scan,
  SARIF render, artifact, and upload did not run. Existing alerts stayed.

Alerts 15 and 16 are historical fixed identities from the line-movement test
on the feature branch. They are not open default-branch alerts.

The canonical report in the artifact contains source snippets. SARIF export
omits snippets, function bodies, and prompts. Public workflow artifacts are
public. Private repositories should restrict artifact readers.

### Still separate

[Issue #31](https://github.com/y2038-com/time_assurance_code_scanner/issues/31)
is the supported reusable GitHub Action. This demonstration is not that
Action. Batch SARIF rendering, legacy-schema SARIF, configurable severity,
candidate filtering, function grouping, and optional snippet inclusion were
not part of the pilot.
