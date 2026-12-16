# report_renderer

Renders scanner result JSON as terminal text, a standalone HTML report, or
SARIF 2.1.0 (schema 1.3 canonical reports only).

The canonical TACS JSON report remains authoritative. SARIF is a derived
presentation and interoperability format for review candidates. It is not an
independent assessment mechanism, certification, or proof of rollover readiness.

Findings are candidates for human review, not confirmed defects. A clean scan
does not establish that the code is free of time rollover risks.

## Preferred CLI

```bash
tacs render --help

# Single findings file (from tacs scan --out, or a session findings.json):
tacs render path/to/findings.json --format text
tacs render path/to/findings.json --format html --out report.html
tacs render path/to/findings.json --format sarif --out findings.sarif
tacs render path/to/findings.json --format sarif --sarif-path-prefix src --out findings.sarif

# Batch run directory (default tacs repos out-dir is results/batches;
# "latest" is a symlink to the newest run). Text and HTML only:
tacs render results/batches/latest --format text
tacs render results/batches/<run_id> --format html --out-dir results/reports/
```

`tacs render` auto-detects a findings JSON file vs a batch run directory
(with `repos/`). `--batch-run-dir` remains as a deprecated alias for batch input.
SARIF supports single-report rendering only; batch-directory SARIF export is
rejected.

In batch mode each repository's canonical findings document is
`repos/<repo-key>/findings.json`. Runs produced before the per-repo layout was
flattened kept it at `repos/<repo-key>/scan/findings.json`; both still render.

## Result schema (dual path)

**Schema 1.0** documents include `schema_version`, `meta`, `candidates`, and
`findings`:

* `candidates` — deterministic discovery evidence (not confirmed defects).
* `findings` — model-oriented compatibility view (existing filters still apply).

**Schema 1.1+** adds `assessments[]` and run-level analysis status. **Schema 1.2**
may include `meta.llm_provider` and `meta.reasoning_effort` (effective OpenAI
GPT-6 Luna effort). Text and HTML reports show provider/model/reasoning effort
when present; schema **1.1** files render unchanged without those fields.

Old unversioned `{meta, findings}` files remain renderable. When a versioned
file has candidates but no model-retained findings, the report states that
deterministic candidates were recorded rather than implying a zero-candidate
scan. Candidate evidence shows `discovery_method` and a genuine catalog
`rule_id` when the producer emitted one (otherwise `(none)` / null). Legacy
finding display may still show fallback rule labels for older findings-only JSON.

## Source paths

Findings name each source file relative to the scanned repository root, so a
report reads `benchmark/timezone_gmt_time.c` whether the tree was scanned in
place by `tacs scan` or from a clone under the `tacs repos` cache. The absolute
root is recorded once per scan under `meta.root` in `findings.json`. A file
outside the scan root keeps its original path, since it is not part of the
repository.

## Module usage

Run from repository root (with the package installed editable):

```bash
python -m report_renderer <path-to-findings.json> --format text
python -m report_renderer <path-to-findings.json> --format html --out report.html
```

## Common options

- `--only yes|no|abstain`
- `--min-confidence 0.80`
- `--file-glob "src/*.c"` (repeatable; matched against repository-relative paths)
- `--rule TIME_T_TRUNCATION` (repeatable)
- `--sort file|line|risk|confidence`
- `--strict`

## Text mode options

- `--finding 12` (single-file mode)
- `--list`

## HTML mode options

- `--out report.html` (single-file; defaults beside the findings file if omitted)
- `--out-dir DIR` (batch mode)
- `--group-by file|rule|none`
- `--title "Time Assurance Scan Report"`
- `--open` (single-file HTML; best-effort)

## SARIF mode (schema 1.3)

```bash
tacs render findings.json --format sarif --out findings.sarif
tacs render findings.json --format sarif --sarif-path-prefix src --out findings.sarif
```

When `--out` is omitted, SARIF writes `<stem>.sarif` beside the input file
(for `findings.json`, that is `findings.sarif`).

### Mapping and semantics

- Requires canonical report `schema_version` **1.3**. Older schemas remain
  supported for text/HTML only. Batch SARIF is not supported in this MVP.
- Emits **one SARIF result per canonical candidate** (grouped and ungrouped).
  Compatibility findings are not separate results.
- Zero-candidate reports produce a valid SARIF document with an empty
  `results` array.
- Result `level` is always `note`. The MVP omits `kind`, which means SARIF's
  default `fail` kind applies for alert-oriented interoperability. That default
  does **not** mean TACS confirmed a time rollover vulnerability. The export
  does not invent CVSS scores or `security-severity`.
- Catalog `risk` is preserved in result properties (`tacsRisk`) and must not be
  read as confirmed vulnerability severity. Supported export risk labels are
  `high`, `medium`, and `low`.
- All assessments explicitly linked through `candidate_ids` are exported under
  result property `tacsAssessments` (canonical input order). Messages summarize
  associated outcomes without reconciling conflicting verdicts. Analysis not
  requested, missing associations, completed assessments, unsuccessful
  assessments, and mixed outcomes are distinguished. Assessment reasoning,
  prompts, and provider responses are never exported.
- Catalog `rule_id` values are preferred. Candidates without a catalog id use
  stable synthetic ids `TACS-DISC-<discovery_method>` (not the `TACS-RULE-`
  namespace). Collisions with that synthetic namespace fail closed.
- Candidate file paths are scan-root-relative. Optional `--sarif-path-prefix`
  prepends an explicit repository-relative scan-root prefix (for example
  `src`) and is validated even when the report has zero candidates. An omitted
  prefix adds no component; an explicit empty prefix is rejected. Encoded
  traversal-like sequences and absolute/URI paths are rejected. The renderer
  does not infer a repository root from `meta.root` or the working directory.
- Run-level `columnKind` is `unicodeCodePoints`, matching Python string offsets
  used by verified narrowing-cast evidence. Columns are exported only when both
  canonical offsets are present and form a valid 0-based half-open range;
  conversion is to 1-based exclusive-end SARIF columns. Partial or malformed
  pairs are omitted or rejected rather than repaired.
- Fingerprints use property `tacs/v1`: SHA-256 of a UTF-8 JSON array preimage
  `[version, artifactUri, ruleId, discoveryMethod, symbol, line, candidateId]`
  with compact separators. Assessment content is excluded. Line movement
  changes fingerprints. `primaryLocationLineHash` is never emitted by TACS.
  The GitHub upload action may add that property when it submits the file.
  Hosted uploads in the tacs-ci-demo pilot did not follow `tacs/v1` alone:
  some alert numbers stayed while `tacs/v1` changed, and some changed while
  `tacs/v1` stayed the same. Do not treat `tacs/v1` as GitHub's matching key.
  The enriched payload was not retrieved. See
  [the code-scanning example](usage/CI_DETERMINISTIC_SCAN.md#github-code-scanning-example).
- Input validation checks exact raw JSON types before model construction
  (rejecting string/bool/float integers and string/bool confidence), summary
  consistency against raw counts, duplicate assessment references, and safe
  relative paths. A subsequent non-strict pydantic model parse remains for
  canonical enum-string compatibility; export integrity for the fields above
  is the raw-check guarantee, not strict pydantic mode. Identity-bearing
  fields are never silently truncated. Target configuration properties are
  allowlisted scalars only (`config_id` / `hardware_model` strings with length
  limits; exact integer `time_t_size_bits`; string signedness `signed` /
  `unsigned`). Result messages preserve assessment status text and the review
  qualification when bounded. Credential heuristics are narrow markers only,
  not a general secret scanner. Output validation is structural (TACS SARIF
  subset, including candidate-identity coverage at publication) plus the
  vendored OASIS SARIF 2.1.0 schema. Source snippets, function bodies, prompts,
  and unrestricted property bags are prohibited. Publication is atomic and
  rejects symlink/hard-link aliases of the canonical input; destination
  symlinks are rejected through the public CLI. Concurrent filesystem races
  are not fully prevented.

Finding-oriented filters (`--only`, `--min-confidence`, `--file-glob`,
`--rule`, `--sort`, `--list`, `--finding`, `--strict`) and HTML options
(`--group-by`, `--title`, `--open`) are rejected for SARIF. `--sarif-path-prefix`
is rejected for text/HTML. Text/HTML defaults and empty-title behavior remain
compatible with the pre-SARIF renderer.
