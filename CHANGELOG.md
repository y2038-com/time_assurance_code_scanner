# Changelog

All notable changes to the public Time Assurance Code Scanner (`tacs`) are
documented here. Versions follow [PEP 440](https://peps.python.org/pep-0440/).
This preparation cut is package version ``0.3.0`` and is intended for Git tag
``v0.3.0``. That tag is created at publication. Pre-releases used a dotted tag
form (for example ``v0.2.0-rc.3``) with the PEP 440 package form (``0.2.0rc3``).

The public JSON result shape is versioned separately as `schema_version` and is
currently **1.3**.

## 0.3.0 — 2026-12-23

Proposed release date, subject to confirmation at publication. Package version
is **0.3.0**; the public report schema remains **1.3**. This section records
the complete technical changes since **0.2.0**. Findings, SARIF results, and
model assessments remain review candidates, not certification that code is
free of time-related failures.

- Enforce `--min-risk` as an inclusive candidate-retention threshold across
  every deterministic discovery mechanism (issue #83). Catalog and cast
  discovery keep their existing early filters. After I/O, migration, and final
  candidate preparation, a shared filter retains candidates whose established
  risk is at least the requested threshold. Default remains `medium`. `low`
  retains all detector-eligible risks; `high` retains high-risk candidates
  only. Detector-specific scoring and arithmetic low-risk suppression are
  unchanged. Functions are selected for analysis only when they contain at
  least one eligible candidate. Below-threshold-only functions are not given
  placeholder findings. Candidate risk remains distinct from finding severity
  and model confidence. A standalone canonical report still does not record
  the requested threshold; CI provenance and batch effective options continue
  to record it. Public report schema 1.3 is unchanged.
- Distinguish intermediate IR candidate discovery counts from the published
  canonical review-candidate total (issue #68). Console output now reports
  `IR candidate discovery: N candidates` after Stage 3 and
  `Published review candidates: N` only after successful report publication.
  Pre-publication analysis completion is labeled `Scan analysis complete`.
  A successful batch scan with zero retained findings now reports
  `{repo}: 0 compatibility findings retained`.
  Public report schema 1.3 is unchanged.
- Preserve the established function identifier on deterministic compatibility
  findings when LLM analysis is disabled (issue #72). Function-first `--llm none`
  findings now carry the same analysis-unit `function_id` already used for
  grouped candidates. The deterministic finding symbol remains empty. Public
  report schema 1.3 is unchanged.
- Distinguish named Y2038 and Y2106 epoch-rollover findings from
  relative-duration narrowing, unsigned Unix-second narrowing, and wrapping
  monotonic-counter concerns (issue #64). Classification now depends on
  established representation, signedness, epoch, and unit rather than on a
  32-bit store alone. `(uint32_t)` Unix-second narrowing under signed 64-bit
  `time_t` is a potential Y2106 limitation, not a signed Y2038 limitation.
  An unsigned destination does not repair an upstream signed 32-bit `time_t`
  limitation. A `timespec` or `timeval` type, a time-related identifier, or a
  narrowing cast alone does not establish a named epoch rollover. Established
  duration and monotonic concerns remain reviewable as named-rollover `no`
  results with the representation limitation explained; `no` is not a claim
  that the operation is free of every time-related risk. Deterministic
  semantic evidence is bounded and local. Unknown epoch or unit produces
  review evidence without an invented calendar rollover. That evidence is
  advisory: it does not automatically rewrite a named model verdict.
  Public report schema 1.3 is unchanged.
- Analyze registered `ioctl()` calls as external-interface review candidates
  when the interface data argument has established time-bearing evidence
  (issue #45). Recognition is limited to complete single-line calls and
  inspects only the optional data argument. Direct `time_t` declarations,
  visible typedef aliases, known catalog time types, supported function
  parameters, and call-site assignment evidence can establish that review
  context. The candidate asks for interface-contract review and does not
  assert that the interface is defective. Request names are contextual only.
  Ordinary `ioctl()` calls without time-bearing data arguments are not
  flagged. Declaration lists, local shadowing, and `time()` assignment
  provenance are resolved at the call site. Assignment evidence requires a
  complete scalar `time()` value stored in a compatible scalar destination
  and is omitted after a later modification, a Boolean conversion, or when
  unresolved control flow makes that association uncertain. Mixed
  conditional type evidence is qualified rather than treated as
  unconditional. Multiline calls, request decoding, wrapper functions,
  structure-field propagation, general expression evaluation, and general
  control-flow analysis remain unsupported. Device and driver
  representation compatibility still requires engineering review.
- Search the complete decoded contents of each eligible source file during
  I/O file selection (issue #43). The I/O prescan no longer stops at a fixed
  8,192-character prefix, so a recognized I/O call can select a file wherever
  it appears. Existing include and exclude patterns, file-size eligibility,
  root-containment, and symlink protections still decide which files may be
  opened. Detailed I/O analysis remains limited to the supported function
  registry, current analysis capabilities, and the existing score threshold.
  Complete file selection does not guarantee detection of every possible
  time-related I/O vulnerability.
- Select a built-in environment profile with `tacs scan --config-id` and
  `tacs repos --config-id`, and list the eight supported identifiers with
  `tacs configs` (issue #74). Profile selection names analysis assumptions for
  ABI, `time_t` width, and signedness. It does not establish the real
  configuration of a target system. Unspecified platform details remain
  unknown. `--config-id` and `--env-config` are mutually exclusive. An
  invocation-level batch profile skips automatic detection and rejects a
  conflicting `config_override` or an explicitly supplied conflicting
  `--fallback-config`. An explicitly empty `--config-id` is rejected rather
  than treated as omitted. Omitting the new option preserves the previous
  local and batch behavior. Custom JSON configurations remain supported.
  Multiple profiles in one invocation are not part of this change.
- Align `tacs scan --env-config` validation with the published environment
  schema (issue #75). A supplied configuration must include the schema's
  required fields and canonical enumeration values. Integral widths `32.0` and
  `64.0` are stored as integers. Mitigation for ILP32 signed 32-bit `time_t`
  with unavailable or unknown time64 support is required from those facts,
  including when `scenario_hint` is omitted or contradictory. A supplied
  `config_id` must match the identity derived from the ABI fields. Invalid
  configurations fail before analysis and do not write findings. Omitting
  `--env-config` remains valid. Configurations previously accepted with only
  the three ABI fields are no longer accepted. `--config-id` is not part of
  this change. An explicitly supplied empty object is invalid. Hint matching
  requires the complete string. `c_library_other_text` must be nonblank when
  `c_library` is `other`. Non-finite numbers are rejected throughout the
  document. Diagnostics name the field and rule without repeating supplied
  values.
- Add SARIF 2.1.0 export for canonical schema **1.3** reports (issue #30 MVP
  renderer). `tacs render findings.json --format sarif --out findings.sarif`
  derives one SARIF result per deterministic candidate; exports all explicitly
  linked assessments under `tacsAssessments`; uses catalog or synthetic
  `TACS-DISC-*` rule ids; declares run `columnKind: unicodeCodePoints`; uses
  JSON-array `tacs/v1` fingerprints; and supports optional
  `--sarif-path-prefix`. Results use `level: note` without inventing
  `security-severity` or CVSS. Source snippets are omitted. Raw-type input
  validation, structural privacy checks, and OASIS schema validation are
  strict; publication is atomic and rejects input/output path aliases
  including hard links and destination symlinks. Batch-directory SARIF is
  not included. Findings remain review candidates, not confirmed defects; a
  clean scan does not establish rollover readiness. See
  `docs/report_renderer.md`.
- Document a validated GitHub code-scanning example in the independent
  [tacs-ci-demo](https://github.com/y2038-com/tacs-ci-demo) repository.
  Demonstration `main` `e8afd5f709ea378bc220251270e8c46d6594cc4e` installs
  TACS git revision `a617ac7bbc8d047f18c2c64c02c9ff744bf75300`. The package
  version of that revision is still `0.2.0`; it is not a new PyPI release.
  The example keeps canonical JSON authoritative, renders SARIF with
  `tacs render --format sarif --sarif-path-prefix src`, and uploads from a
  separate job under category `/tacs/deterministic/ilp32_signed_32bit`.
  The first default-branch upload produced 14 results and 14 open alerts.
  This is an integration example, not the supported reusable Action tracked
  in issue #31. See `docs/usage/CI_DETERMINISTIC_SCAN.md`.
- Make canonical report publication fail closed (issue #66). `tacs scan` no
  longer drops candidate or assessment rows it cannot serialize, substitutes
  degraded finding rows, treats a missing collection as empty, or falls back to
  a reduced document. Every record in the scan's result collections must
  convert without serializer warnings; counts, in-report
  `candidate_id`/`assessment_id` sequences, and recomputed summaries are
  checked; a missing `schema_version` is an error rather than being filled in;
  the encoded text (NaN/Infinity rejected) must validate as schema **1.3**
  before anything is written. The report is then written to a temporary file
  in the destination directory and moved into place with `os.replace`, so a
  failure leaves an existing report unchanged; temporary-file removal is
  attempted on handled failures. A failure makes `tacs scan` exit nonzero; a
  `tacs repos` batch records the repository as failed under the existing
  `SCAN_FAILED` category and removes the writer's temporary files with the
  staged report. Messages name only the collection, index, field or stage, and
  exception class. New reports are created owner-only; replacing an existing
  file keeps its permission bits where supported (not ownership, ACLs, or
  extended attributes); symbolic links, directories, special files,
  destinations the process cannot write, and missing directories are rejected.
  On Windows, replacement can fail when another process holds the destination
  open. Finding `function_id` normalization and assessment sanitization are
  unchanged, and valid reports are byte-identical to before. A published report
  is not proof of discovery completeness or authenticity. See
  `docs/usage/RUNNING_FULL_PIPELINE.md`.
- Add an informational deterministic GitHub Actions workflow pilot
  (`.github/workflows/tacs-scan.yml`). It scans `tests/patterns` with
  `--llm none` against an explicit synthetic ILP32 / signed 32-bit `time_t`
  target (`configs/ci.ilp32_signed_32bit.env_config.json`), verifies the
  checked-out revision, checks the canonical report's structure and
  deterministic consistency, and uploads it with provenance as a 14-day
  artifact. Findings never fail the job. This is not a supported reusable
  Action and adds no SARIF output; the report schema is unchanged at **1.3**.
  See `docs/usage/CI_DETERMINISTIC_SCAN.md`.
- Document deterministic GitHub Actions integration from another repository
  using the public TACS CLI, validated with the separate
  [TACS CI demonstration](https://github.com/y2038-com/tacs-ci-demo) repository
  (canonical report artifacts with scanner and consumer provenance). See
  `docs/usage/CI_DETERMINISTIC_SCAN.md`. Documentation only; no code, schema,
  or workflow changes.
- Fix Stage 3 ``time_functions`` population so recognized *time-value
  producers* are no longer gated on ``category == "function"`` (issue #62).
  Descriptive packaged categories such as ``Current Time`` and
  ``Format Conversion`` do not block producer recognition. General
  callability (``needs_paren`` / non-callable categories) remains a separate
  IR token-matching policy and does **not** imply a time-bearing return.
  Stage 3 cast detection receives only a bounded reviewed producer set
  (``time``, ``mktime``, ``timegm``, ``timelocal``); status-returning,
  pointer-returning, and unknown APIs fail closed as producers. Schema
  remains **1.3**.
- Add one-hop direct-callee time-argument propagation (issue #57): when a
  caller passes a deterministically time-bearing scalar into a ``resolved``
  project-local callee, TACS seeds that parameter and reuses the issue #52
  local narrowing detector. Only same-file ``static`` definitions and
  unique definitions with a compatible declaration visible through the
  translation-unit / include closure propagate. Cross-file ``static``
  definitions, preprocessor-condition mismatches, function-pointer /
  name shadowing, arity or parameter-type mismatches, and unsupported
  call forms fail closed. Call-site indexing scans only the function body
  after ``{`` so declarators are never treated as calls. Propagation is
  **demand-driven**: call-site parsing and resolution run only for
  functions with deterministic time-bearing evidence; full definition
  indexing is deferred until a time-bearing call argument is observed;
  seeded callee narrowing is cached per semantic identity within a scan.
  Public result schema is **1.3** (package remains **0.2.0**): optional
  ``candidates[].propagation_paths`` carries typed
  caller/call-site/argument/parameter/resolution evidence with bounded
  path counts and expression lengths. Argument and parameter indexes are
  **zero-based**. Discovery method ``direct_callee_time_propagation`` is
  used when the sink exists only via propagation; independent local
  ``time_t_cast`` hits keep that method and attach paths. LLM prompts
  include propagation assessment instructions only when structured paths
  are present. Schema **1.0**–**1.2** continue to load and render without
  invented paths.
- Add function-local detection of time-derived narrowing conversions (explicit
  casts and implicit assignments to narrower fixed-width types). Provenance
  follows recognized time types, Unix-epoch/absolute-time return-value calls
  (exact stdlib names plus bounded ``*SecondsUtc`` / epoch / Unix-time
  identifier fullmatches), and simple local assignment chains. Duration,
  timeout, boot, monotonic, and counter-style names are rejected; identifier
  names alone are not enough for the new scanner. Visible range checks are
  recorded as mitigating evidence. Candidates use
  ``discovery_method=time_t_cast`` with null rule IDs (same policy as other
  dynamic cast detections).
- When ``--detect-y2106`` is enabled, public ``assessments[].verdict`` and
  console/batch yes/no/abstain summaries aggregate Y2038 and Y2106 issue
  flags. A Y2038-negative / Y2106-positive result is counted as ``yes`` and
  retained; issue-specific finding fields are unchanged. Schema remains **1.2**.
- Fix typedef declaration-boundary detection so a function-pointer typedef
  cannot consume later C or C++ declarations. ``bool _configured`` is no
  longer misidentified as a ``time_t`` alias. TACS still uses bounded lexical
  analysis and is not a complete C or C++ parser.

## 0.2.0 — 2026-10-21

First stable ``0.2.0`` after RC1–RC3. Package version is **0.2.0**; the public
report schema remains **1.2**. Default LLM remains ``--llm none``; the default
model identifier remains ``gpt-oss:120b-cloud`` (used when an LLM is opted in).
Findings and model assessments are **review candidates**, not certification;
human review remains required.

### Summary

Capabilities delivered through the RC lineage and included in this stable cut:

- Deterministic C and C++ source scanning with catalog-symbol, type, cast,
  arithmetic, define, and I/O-boundary candidate discovery.
- Stable candidate and function attribution (report-local candidate IDs;
  exact ``function_id`` binding for model results).
- Translation-unit-scoped typedef discovery and project include closures,
  including preservation of legitimate local typedef aliases that collide with
  catalog symbols.
- Default scan scope of common C and C++ translation-unit extensions:
  ``**/*.c``, ``**/*.h``, ``**/*.cc``, ``**/*.cpp``, ``**/*.cxx``, ``**/*.hh``,
  ``**/*.hpp``, ``**/*.hxx``. Default exclude remains ``**/tests/**``. Explicit
  ``--include`` and per-repository ``scan_overrides.include`` **replace** those
  defaults rather than extending them. Fragment and uncommon extensions
  (``.ipp``, ``.tpp``, ``.inl``, ``.tcc``, uppercase variants, module
  extensions) stay outside the default globs and the catalog IR allowlist.
- Optional LLM-assisted assessment (Ollama, OpenAI, Anthropic, Gemini).
- Opt-in OpenAI GPT-6 Luna (``gpt-6-luna``) with ``--reasoning-effort none|low``.
- Public result schema **1.2** provider and reasoning-effort provenance
  (``meta.llm_provider``, ``meta.reasoning_effort``). Schema **1.0** / **1.1**
  reports still load and render.
- Hardened OpenAI Chat Completions handling (fail-closed on refusal,
  truncation, ``content_filter``, tool calls, and unrecognized
  ``finish_reason`` on the official API).
- Shared canonical F1/F2/F3 staged-analysis response contract.
- Clear distinction between completed model abstentions and
  ``analysis_error`` (text/HTML reports label analysis errors separately).
- Text and HTML report rendering via ``tacs render``.

### Notes

- This release does not add a complete C++ parser, claim proven detection
  accuracy, or certify that scanned code is free of Y2038/Y2106 defects.
- Function recognition remains a bounded lexical recognizer.
- Luna is opt-in; live model results remain provider- and model-dependent.
- TACS has no USD cost estimator.

## 0.2.0rc3 — 2026-10-20

Third release candidate. Focus since RC2: the default scan scope for
``tacs scan`` and ``tacs repos`` now includes common C and C++ source and
header extensions. Package version is **0.2.0rc3**; the public report schema
remains **1.2**.

### Changed

- Default include patterns are ``**/*.c``, ``**/*.h``, ``**/*.cc``,
  ``**/*.cpp``, ``**/*.cxx``, ``**/*.hh``, ``**/*.hpp``, and ``**/*.hxx``.
  Default exclude remains ``**/tests/**``. Explicit ``--include`` and
  per-repository ``scan_overrides.include`` still **replace** those defaults
  rather than extending them.
- Implementation fragments (``.ipp``, ``.tpp``, ``.inl``, ``.tcc``), uncommon
  uppercase spellings, and module extensions stay out of the default globs and
  out of the catalog IR allowlist. Explicit ``--include`` of those names does
  not catalog-scan them.
- Broader defaults can increase files and lines scanned, candidate counts,
  runtime, and — when an LLM is enabled — request count, token use, and cost.

### Notes

- This RC does not add a complete C++ parser, change detection rules, or claim
  improved accuracy, certification, or coverage beyond the tested common
  translation-unit extensions.
- Default LLM behavior is unchanged: provider ``none``, model id
  ``gpt-oss:120b-cloud`` (used when an LLM is opted in).

## 0.2.0rc2 — 2026-10-18

Second release candidate. Focus since RC1: translation-unit-aware typedef
scoping, opt-in OpenAI GPT-6 Luna, public schema **1.2** provenance fields, and
stricter staged LLM analysis / provider-response handling. Package version is
**0.2.0rc2**; the public report schema remains **1.2**.

### Added

- Translation-unit-aware **typedef alias scoping**: discovered aliases are
  scoped to their defining source file and that file’s project include
  closure. Catalog-colliding local aliases remain usable as type aliases while
  call sites continue to use the catalog function rule. I/O-boundary,
  migration, and LLM alias consumers use the scoped alias set.
- Opt-in OpenAI **GPT-6 Luna** (`gpt-6-luna`) via `--model gpt-6-luna` with
  `--reasoning-effort none|low` on `tacs scan` and `tacs repos`. Unset Luna
  effort defaults to effective `none` (temperature retained). Explicit `low`
  omits incompatible sampling fields. Unsupported models or providers reject an
  explicit effort **before any HTTP request**. Non-Luna OpenAI models and other
  providers keep their prior request shape.
- Public result **schema 1.2** optional provenance: `meta.llm_provider` and
  `meta.reasoning_effort`. Optional provider-reported `reasoning_tokens` usage
  is recorded when present and is not double-counted into completion totals.
  Schema **1.0** / **1.1** reports still load and render; loading does not
  invent provider or reasoning provenance.
- Narrow OpenAI model-policy layer (`tacs.llm.openai_models`) for reasoning
  effort. OpenAI completion-token budgets remain unset (same as pre-Luna OpenAI
  in TACS; Anthropic/Ollama still use their own caps). No provider-native
  structured output was added. TACS has no USD cost estimator.

### Changed

- OpenAI Chat Completions responses are fail-closed on refusal, truncation
  (`finish_reason=length`), `content_filter`, tool/function calls, non-string
  content, and unrecognized or missing/null `finish_reason` on the **official**
  API. Custom `OPENAI_BASE_URL` endpoints may omit `finish_reason` (compat path
  only). Deterministic shape/decode errors are non-retryable (one provider
  call); transport/HTTP retryables still use the existing three-attempt batch
  loop. Malformed JSON and `function_id` alignment failures remain local parse
  fallbacks (no HTTP retry).
- Pass F1/F2/F3 share one canonical model-response wire-contract prompt
  fragment (`canonical_wire_contract_prompt`) so F2/F3 no longer drift to
  incomplete “same schema as F1” instructions. Fail-closed validation and
  `extra=forbid` are unchanged; schema-invalid items still become
  `analysis_error` without an HTTP retry.
- Progress and final classification counters count completed yes/no/abstain
  from assessment `execution_status`, separately from `analysis_error`
  (compatibility findings may still carry abstain-shaped `y2038_issue`).
- Text and HTML reports label findings linked to `analysis_error` assessments
  as analysis errors rather than genuine model abstentions; legacy reports
  without assessments still render as before. Empty-result reports retain LLM
  provenance when present in meta.

### Notes

- Luna is opt-in; the default provider remains `--llm none` and the default
  model id remains `gpt-oss:120b-cloud` (for Ollama when LLM is enabled).
- `low` may increase latency and completion usage (reasoning tokens count
  toward the provider’s completion budget when the API enforces one). No claim
  is made that Luna improves TACS accuracy, that providers agree, or that a
  scan certifies time safety.
- Bounded offline smoke tests with Luna (`none` and `low`) completed
  successfully with zero analysis errors after the shared wire-contract
  correction. Live results remain model-dependent.

### Compatibility / upgrade notes

- Public schema remains **1.2** (introduced with the Luna / provenance work on
  this RC lineage). Older **1.0** / **1.1** documents continue to load.
- Canonical F1/F2/F3 wire validation remains strict; undocumented aliases and
  extra fields are still rejected.

### Known limitations

- Function recognition remains a bounded lexical recognizer, not a complete
  C++ parser.
- Findings and assessments remain **decision-support** output, not proof that
  code is time-safe or free of Y2038/Y2106 defects.
- This release does not claim coverage of all C/C++ syntax, all security risks,
  or all time-related defects.

## 0.2.0rc1 — 2026-09-29

First release candidate after the v0.1.0 public cut. Focus: public result
structure, attribution integrity, prompt and provider-error hardening, and
packaging/CI validation.

### Added

- Public result **schema 1.1** with deterministic `candidates[]` evidence and
  separate `assessments[]` (execution status distinct from model verdict).
- Stable packaged-catalog **rule IDs** (`TACS-RULE-NNNN`) plus a retired-ID
  deny-list shipped in the wheel.
- Structured per-match **candidate attribution** (`matches[]`) for catalog
  discoveries.
- Improved bounded C/C++ **function recognition** and function linkage for
  candidate-bearing regions.
- Trusted-instruction versus untrusted-source **prompt channel separation**.
- Strict model-response parsing and **exact `function_id`** binding for model
  results (no aliases or positional inference).
- Provider-error and diagnostic-logging hardening (allowlisted transport errors;
  gated raw LLM artifacts).
- Expanded CI packaging checks (build, twine, clean-environment wheel smoke).

### Changed

- Compatibility findings and assessments use controlled operational reasons for
  protocol/transport failures; validated model issue text is unchanged.
- Generic config-detector `--debug` prints safe diagnostics only; raw dumps
  require `--debug-llm-raw`.
- Default session `*_output.json` stores safe summaries; full model-output
  persistence requires `--log-llm` and `--allow-raw-code-logging`.

### Compatibility / upgrade notes

- Noncanonical model-result aliases and positional function-ID inference are
  **no longer accepted**.
- Protocol and provider failures become `execution_status=analysis_error`, not
  genuine abstentions or negative verdicts.
- External legacy rule catalogs without IDs remain supported with **null**
  attribution; supplied IDs must meet validation rules.
- Candidate IDs remain **report-local** foreign keys and are not stable across
  source edits.
- Public schema remains **1.1** (unchanged in this RC relative to the merged
  feature work on `main`).

### Known limitations

- A fatal provider failure can still abort before a partial public report is
  written.
- Function recognition is a bounded lexical recognizer, not a complete C++
  parser.
- Stage 7 remains optional and has known architectural limitations.
- Findings and assessments remain **decision-support** output, not proof that
  code is time-safe or free of Y2038/Y2106 defects.
- This release does not claim coverage of all C/C++ syntax, all security risks,
  or all time-related defects.

## 0.1.0 — 2026-09

Initial public CLI-first release of the core scanning pipeline (`tacs scan`,
`tacs repos`, `tacs render`, experimental `tacs detect`).
