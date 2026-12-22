# Running the Full Analysis Pipeline

Current CLI entrypoint: **`tacs scan`**. For a first local run without an LLM, see
[QUICK_START.md](../../QUICK_START.md). List the built-in environment profiles
with `tacs configs`. Select one with `tacs scan --config-id` or
`tacs repos --config-id`. Do not combine local `--config-id` with `--env-config`.
A profile records analysis assumptions; it does not verify the target system.

## Overview

`tacs` supports two analysis approaches:

1. **Function-First Pipeline** (default): Analyzes complete functions with Stage S2 (function-level) Pass P1/P2 and Stage S3 (file-level) Pass P1
2. **Legacy Pipeline with Stage S1**: Single-line triage (Stage S1, Pass P1) followed by widened context (Stage S2, Pass P1) and file-leading context plus extracted definitions (Stage S3, Pass P1)

LLM providers are **opt-in** (`--llm none` by default). Examples below that use
`--llm ollama` assume you have configured `OLLAMA_API_KEY` (and left `OLLAMA_HOST`
unset for Ollama Cloud) or set `OLLAMA_HOST` for a local daemon.

## File selection

By default both `tacs scan` and `tacs repos` include common C and C++ source
and header files:

- `**/*.c`
- `**/*.h`
- `**/*.cc`
- `**/*.cpp`
- `**/*.cxx`
- `**/*.hh`
- `**/*.hpp`
- `**/*.hxx`

Default exclude is `**/tests/**`. Implementation fragments (`.ipp`, `.tpp`,
`.inl`, `.tcc`) and uncommon uppercase extensions are **not** in that default
list.

`--min-risk` is an inclusive candidate-retention threshold (`low`, `medium`,
or `high`; default `medium`). `low` retains every detector-eligible risk,
`medium` retains medium and high, and `high` retains high-risk candidates
only. Detector-specific scoring remains independent of this threshold. The
threshold does not change finding severity or model confidence, and it is
not a guarantee of complete defect coverage. A function is selected for
analysis only when it contains at least one eligible candidate.

`--include` / `--exclude` **replace** those globs rather than extending
them. Repeat the flag to list several patterns. For `tacs repos`, a
repository’s `scan_overrides.include` / `scan_overrides.exclude` replaces the
batch CLI value for that repository (which itself is the shared default when
the CLI flag is omitted). Replacing the globs does not expand the catalog IR
allowlist: catalog matching still uses the common translation-unit extensions
above (`.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx`). An explicit
`--include` of `.ipp` / `.tpp` / `.inl` / `.tcc` or uncommon uppercase
spellings will not produce catalog candidates from those files.

Widening the default scope can increase files and lines scanned, candidate
counts, runtime, and — when an LLM is enabled — request count, token use, and
cost. Narrow with `--include` when you only need a subset.

## Y2106 Detection

The scanner can detect both Y2038 and Y2106 issues when the `--detect-y2106` flag is enabled:

- **Y2038 issues**: 32-bit signed `time_t` overflow on January 19, 2038
- **Y2106 issues**: 32-bit unsigned `time_t` overflow on February 7, 2106

Named Y2038 and Y2106 verdicts apply to established Unix-epoch
representations. Relative-duration narrowing and wrapping monotonic counters
are review concerns, not named epoch rollovers. Bounded semantic evidence
supplied to the model is advisory and does not automatically rewrite a named
verdict. See the theory of operation for the distinction between `no` and
`abstain`, and for retention of those non-epoch review findings.

By default, only Y2038 issues are detected. When `--detect-y2106` is enabled:
- The scanner classifies findings with `issue_type` (y2038, y2106, both, none, abstain)
- Findings include both `y2038_issue` and `y2106_issue` classifications
- Public `assessments[].verdict` and console/batch yes/no/abstain counts are the
  **aggregate** of enabled issue summaries: `yes` if either issue is `yes`, else
  `abstain` if either is `abstain`, else `no`. Issue-specific fields stay exact;
  a Y2038-negative / Y2106-positive result is not counted only as negative
- Summary statistics also show separate Y2106 debug counts when logging is DEBUG

**Example with Y2106 detection:**
```bash
tacs scan \
  --root ~/git/wolfssl \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --llm ollama \
  --detect-y2106 \
  --env-config results/env_config.json \
  --out findings.json
```

**Output when Y2106 detection is enabled:**
```
Scan analysis complete: 31 findings
  Y2038: 1 yes, 28 no, 0 abstain
  Y2106: 5 yes, 24 no, 0 abstain
  Total issues: 6 (1 Y2038, 5 Y2106)
```

**When to use Y2106 detection:**
- When your codebase uses 32-bit unsigned `time_t` (common in embedded systems)
- When you need to identify all time overflow issues, not just Y2038
- When fixing Y2038 by switching to unsigned `time_t` is a viable mitigation strategy
- Note: Enabling Y2106 detection will identify more issues, as unsigned `time_t` usage is common

## Running Function-First Pipeline (Default)

This is the default and recommended approach:

```bash
tacs scan \
  --root ~/git/wolfssl \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --include "**/*.c" \
  --include "**/*.h" \
  --exclude "**/doc/**" \
  --llm ollama \
  --model qwen3-coder:480b-cloud \
  --env-config results/env_config.json \
  --batch-size-func 10 \
  --confidence-floor 0.7 \
  --log-llm \
  --out findings.json
```

**Pipeline stages:**
- Stage 0: Environment Configuration
- Stage 1: Code Metrics
- Stage 2: Typedef / time-type discovery
- Stage 3: IR Candidate Discovery
- Stage 4: Structural Filter
- Functionization (preparation)
- **Stage S2 (function-level), Pass P1**: Initial function analysis
- **Stage S2 (function-level), Pass P2**: Iterative enrichment
- **Stage S3 (file-level), Pass P1**: File-leading context plus extracted definitions

## Running Legacy Pipeline with Pass 1 (Single-Line Triage)

To enable the legacy pipeline with single-line Pass 1 analysis:

```bash
tacs scan \
  --root ~/git/wolfssl \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --include "**/*.c" \
  --include "**/*.h" \
  --exclude "**/doc/**" \
  --llm ollama \
  --model qwen3-coder:480b-cloud \
  --env-config results/env_config.json \
  --batch-size-stage1 100 \
  --confidence-floor 0.7 \
  --no-disable-stage1 \
  --no-function-first \
  --log-llm \
  --out findings.json
```

**Key flags:**
- `--no-disable-stage1`: Enable Stage S1 line-level prefilter on the legacy
  pipeline; requires `--no-function-first`. Stage S1 is off by default because
  it drops candidates before later passes see them. Alone, it does nothing on
  the default function-first path.
- `--no-function-first`: Use the legacy pipeline (required for Stage S1)
- `--batch-size-stage1 100`: Sets batch size to 100 candidates per Stage S1 request (default: 100)

**Pipeline stages:**
- Stage 0: Environment Configuration
- Stage 1: Code Metrics
- Stage 2: Typedef / time-type discovery (on this legacy path, discovered
  `time_t` aliases are passed into the Stage S1 LLM prompt)
- Stage 3: IR Candidate Discovery
- Stage 4: Structural Filter
- **Stage S1 (line-level), Pass P1**: Single-line triage
- **Stage S2 (function-level), Pass P1**: Widened context
- **Stage S3 (file-level), Pass P1**: File-leading context plus extracted definitions

## Stage S1, Pass P1 Features

### Time_t Aliases

On the **legacy** path (`--no-function-first`), Stage S1, Pass P1 receives
discovered `time_t` aliases from Stage 2 (typedef / time-type discovery). Those
aliases are included in the Stage S1 LLM prompt so the model knows which types
are equivalent to `time_t`. The default function-first path does not wire that
alias list into `FunctionLLMClient` prompts the same way.

**Example aliases that will be passed:**
- `wc_time_cb`
- `timestamp_t`
- `my_time_t`
- etc.

### Adaptive Batch Sizing

Stage S1, Pass P1 uses adaptive batch sizing to handle extremely long lines:

- **Default batch size**: 100 candidates
- **Long lines (>500 chars)**: Batch size reduced to 10-50 candidates
- **Very long lines (>1000 chars)**: Processed individually
- **Batch size limit**: Maximum ~50KB of text per batch

This ensures the LLM context window isn't exceeded even with very long lines.

### Batch Size Configuration

You can adjust the batch size:

```bash
--batch-size-stage1 100  # Default: 100 candidates per Stage S1 batch
--batch-size-stage1 50   # Smaller batches (more requests, less context per request)
--batch-size-stage1 150  # Larger batches (fewer requests, more context per request)
```

**Note:** The scanner will automatically reduce batch size if lines are extremely long to avoid context window errors.

## Report output and exit status

The file named by `--out` (default `findings.json`) is the canonical report.
`tacs scan` either publishes it complete or does not publish it:

- Every candidate, model assessment, and compatibility finding in the scan's
  result collections must serialize, without serializer warnings (a field
  holding a value of the wrong type is an error, not something to coerce). Row
  counts and in-report `candidate_id` and `assessment_id` sequences are checked
  against those collections, and a missing `schema_version` is an error rather
  than being filled in. The encoded JSON (NaN and Infinity are rejected) must
  validate against the public result schema before anything is written.
- The report is written to a temporary file in the destination directory
  (`.<name>.<random>.tmp`) and moved over the destination in one rename. If
  any step fails, an existing file at `--out` is left byte-for-byte unchanged
  and no new file appears. Removal of the temporary file is attempted on every
  handled failure; it can fail if the filesystem refuses the deletion.
- A failure makes `tacs scan` exit with a nonzero status (1) and log
  `Scan failed: canonical report serialization failed: ...` or
  `... publication failed: ...`. The message names the collection, record
  index, field or stage, and the exception class, never record contents,
  identifiers, or dictionary keys. `Results saved to:` is printed only after a
  successful publication. `Published review candidates: N` is printed with that
  success line and matches the published `candidates[]` length. Stage 3 reports
  `IR candidate discovery: N candidates` for the intermediate IR population,
  which can be smaller when later I/O-boundary analysis adds candidates.
  `Scan analysis complete:` reports retained findings after analysis and before
  publication. In a `tacs repos` batch, the repository is recorded
  as failed with error category `SCAN_FAILED`. Successful batch publication
  logs `{repo}: Published review candidates: N` for that repository.
  A successful batch scan with zero retained compatibility findings
  logs `{repo}: 0 compatibility findings retained`. Zero findings do
  not imply zero review candidates.

Check the exit status of each invocation. A file left at `--out` after a failed
run is the previous report, not a result of that run. The scan session folder
(`results/scans/<run-id>/`, and `results/scans/latest`) is written while the
scan runs and can show a completed summary even when publication then fails;
analysis completing and the report being published are separate events.

Destination rules:

- A new report gets owner-only permissions (`0600` on POSIX). Replacing an
  existing regular file copies its permission bits where the platform supports
  it; ownership, ACLs, and extended attributes are not carried over.
- A symbolic link (including a dangling one), a directory, or another special
  file at `--out` is rejected; the link and its target are not modified. A
  missing destination directory is an error; it is not created.
- A destination the scanning process cannot write is rejected rather than
  replaced. This is the process's effective access, not the permission bits
  alone: a privileged process (for example root on POSIX) can be allowed to
  replace a file whose bits mark it read-only.
- On Windows, replacement can fail (and the scan exits 1) when another process
  has the destination open without sharing delete access. This is documented,
  not exercised by the Linux test suite.
- A process killed during publication can leave a `.<name>.*.tmp` file beside
  the destination; the destination itself is never partially written. No fsync
  is performed, so durability across power loss is not guaranteed.

A published report is complete relative to the scan's own result collections,
internally consistent, and schema-valid. It is not proof that discovery found
every relevant construct, that the report is authentic, that references
between collections are consistent beyond the checks above, or that the code is
free of time rollover defects.

## Verification

To verify that time_t aliases are being passed to Stage S1, Pass P1 on the
legacy path (`--no-function-first --no-disable-stage1`):

1. **Check discovery output:**
   ```
   [timestamp] Found 125 typedef aliases
   [timestamp] Passed 125 time_t aliases to LLM client for Stage S1, Pass P1
   ```

2. **Check Stage S1, Pass P1 prompt** (with `--debug-llm-raw`):
   ```bash
   --debug-llm-raw
   ```
   Look for "Known time_t aliases" section in the prompt.

3. **Check scan session artifacts:**
   ```bash
   # How many aliases the scan discovered
   jq '.prescan.time_t_aliases' results/scans/latest/stage_stats.json

   # Which ones, and where they were defined
   jq '.typedef_aliases | keys' results/scans/latest/prescan/discovery_report.json
   ```

## Performance Considerations

### Function-First vs Legacy Pipeline

- **Function-First**: Better for codebases with well-structured functions, provides more context
- **Legacy with Pass 1**: Better for quick triage, processes candidates line-by-line first

### Batch Size Trade-offs

- **Larger batches (100-150)**: Fewer LLM requests, faster overall, but higher risk of context window errors
- **Smaller batches (50-75)**: More LLM requests, slower overall, but safer for very long lines

### Recommended Settings

For most codebases:
```bash
--batch-size-stage1 100  # Good balance
```

For codebases with very long lines:
```bash
--batch-size-stage1 50   # More conservative
```

## Example: Full Pipeline with Pass 1

```bash
# Full analysis with Pass 1 enabled
tacs scan \
  --root ~/git/wolfssl \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --include "**/*.c" \
  --include "**/*.h" \
  --exclude "**/doc/**" \
  --llm ollama \
  --model qwen3-coder:480b-cloud \
  --env-config results/env_config.json \
  --batch-size-stage1 100 \
  --confidence-floor 0.7 \
  --no-disable-stage1 \
  --no-function-first \
  --log-llm \
  --out wolfssl_findings.json
```

**Expected output:**
```
[timestamp] Stage 2: Discovering typedefs and macros...
[timestamp] Found 125 typedef aliases
[timestamp] Passed 125 time_t aliases to LLM client for Stage S1, Pass P1
[timestamp] Running Stage S1 (line-level), Pass P1...
[timestamp] Processing batch of 100 candidates with ollama LLM...
[timestamp] LLM results: 5 yes, 90 no, 5 abstain
[timestamp] Stage S1, Pass P1: 10 survivors, 90 dropped
[timestamp] Running Stage S2 (function-level), Pass P1 (widened context)...
```

## Troubleshooting

### Stage S1 Not Running

If Stage S1 doesn't run, check:
1. `--no-disable-stage1` is set (Stage S1 is off by default)
2. `--no-function-first` is set — required in the current implementation; Stage S1
   does not run on the default function-first path
3. `--llm` is not set to `none`

### Time_t Aliases Not Appearing

If aliases aren't being passed:
1. Check that `--no-enable-discovery` is NOT set
2. Check discovery output for "Found X typedef aliases"
3. Look for "Passed X time_t aliases to LLM client for Pass 1" message

### Context Window Errors

If you see "prompt too long" errors:
1. Reduce `--batch-size-stage1` (e.g., to 50)
2. The scanner will automatically reduce batch size for long lines, but you can be more conservative
