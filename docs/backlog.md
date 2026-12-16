# TACS Backlog

This file tracks **known non-blocking work intentionally deferred beyond the
current release**. It is not a ship commitment and not a multi-year roadmap.

Release blockers, visibility-flip steps, and the quality bar for flipping the
repo public live in [release_checklist.md](release_checklist.md). Prefer that
checklist for “must be true before we call this cut done.” Prefer this backlog
for deferred polish and analysis depth.

When you pick up an item, remove or rewrite it here so the list stays accurate.

## Near-term

- [ ] Build a small manually reviewed ground-truth benchmark set for regression testing
- [ ] Improve distinction between absolute timestamps and relative durations in LLM classification
- [ ] Improve handling of guarded narrowing/casts and boundary-test/reference implementations
- [ ] Expand LLM/provider compatibility testing and compare model quality on a fixed fixture set
- [ ] Improve Windows hard-timeout cleanup for descendant processes (`tacs repos` scan child)
- [ ] Consider richer skipped-file metrics beyond the current oversized-file and external-symlink fields (e.g. extension or byte totals)
- [ ] Give candidates a stable rule/source identifier for identity and provenance (today `risk` is only severity; same-site/same-symbol/same-risk detector variants intentionally collapse — fine for the current ruleset, but insufficient if distinct rules must remain distinct)

## Analysis improvements

- [ ] Add AST/tree-sitter-based analysis (the `.[full]` extra installs tree-sitter, but structural filtering is still a no-op)
- [ ] Improve dataflow and type propagation for time-bearing values
- [ ] Improve macro and typedef resolution beyond the current prescan heuristics
- [ ] Improve cross-function tracking of time-bearing values
- [ ] Expand Y2106-specific analysis (optional `--detect-y2106` path)
- [ ] Improve automatic environment/libc/RTOS capability inference (`tacs detect` remains experimental)
- [ ] Better model mixed 32/64-bit ABI boundaries in classification and env-config guidance

## LLM and model support

- [ ] Support/evaluate additional LLM providers and models (beyond the current Ollama / OpenAI / Anthropic / Gemini adapters)
- [ ] Improve provider-specific structured-output reliability
- [ ] Improve retry/error handling where model responses are malformed or truncated
- [ ] Benchmark classification quality across supported models on a shared fixture set
- [ ] Add optional token/cost budgets or clearer cost reporting for large batch runs (per-run token counts already appear in `stage_stats.json`)
- [ ] Consider a clearly test-only mock LLM provider for CI/integration (not a public default; `--llm none` stays the offline path)
- [ ] **Future / exploratory (non-blocking):** Consider a dry-estimation capability (command name TBD; e.g. `tacs plan`) that predicts approximate LLM request/token/cost usage for a proposed scan before execution. Especially useful for large repository or batch runs. Prefer deterministic scan/candidate/function sizing where practical rather than sending code to an LLM merely to estimate cost. No commitment to ship or to the exact command name.

## Reporting and integrations

- [x] Initial single-report SARIF 2.1.0 renderer for canonical schema 1.3
  reports (`tacs render --format sarif`). Candidate-oriented export, uniform
  `note` severity, offline OASIS schema validation, and atomic publication
  shipped with the merged SARIF renderer.
- [x] Hosted GitHub code-scanning pilot on
  [tacs-ci-demo](https://github.com/y2038-com/tacs-ci-demo) `main`
  `e8afd5f709ea378bc220251270e8c46d6594cc4e`, using TACS git revision
  `a617ac7bbc8d047f18c2c64c02c9ff744bf75300` (package version still `0.2.0`).
  Default-branch ingestion of the 14-candidate demonstration succeeded.
  Feature-branch tests covered repeated upload, line movement, candidate
  removal and restoration, a genuine zero-candidate upload, and a failed
  configuration that did not publish an empty SARIF file. Those lifecycle
  cases were not repeated on the default branch. Issue **#30** stays open
  until its documentation PR is merged and the issue is closed. Optional
  SARIF work that this pilot did not deliver remains open: batch-directory
  export, legacy-schema SARIF, configurable severity mapping, candidate
  filtering and function grouping, optional source snippets, and extra tool
  version metadata.
- [ ] Supported reusable GitHub Action under issue #31
- [ ] Improve machine-readable finding taxonomy
- [ ] Improve HTML report filtering/grouping
- [ ] Clarify reporting distinctions among confirmed issue, candidate, abstain, and contextual concern

## Performance and batch operation

- [ ] Profile large repositories
- [ ] Consider parallel repository scanning in `tacs repos`
- [ ] Cache deterministic scan stages where safe
- [ ] Add resume/retry support for large batch runs
- [ ] Improve deterministic/byte-stable artifacts where practical

## Engineering / release hygiene

- [ ] Reduce existing Ruff debt incrementally (CI currently gates only on the breakage subset; see release checklist “Known gaps”)
- [ ] Tighten CI lint coverage as lint debt is reduced
- [ ] Modernize package metadata to current PEP 639 license conventions
- [ ] Expand typing coverage and consider shipping `py.typed` only when the public surface is ready
- [ ] Continue pruning obsolete manual/debug tooling under `tests/manual/` as it becomes unnecessary
- [ ] Improve default exclude patterns for common harness directories (`t/`, `test/`, `*_test.c`, etc.) without hiding real product code
- [ ] Fix remaining Stage 8/9 console grammar (`N functions` / `function(s)` → singular when N is 1)
- [ ] **Low priority / non-blocking (clarity only):** Make Stage S1 (Stage 7) legacy-only gating explicit in control flow. Today Stage S1 correctly runs only on the legacy (`--no-function-first`) path because the gate includes `enable_pass1`, `llm_type != "none"`, and `hasattr(self, "llm_client")`, and the function-first path builds `FunctionLLMClient` without creating `llm_client`. Refactor so the architectural rule is stated directly (e.g. “Stage S1 runs only on the legacy/non-function-first pipeline”) rather than depending partly on object shape. **No intended behavior change** — preserve current legacy-only Stage S1 semantics; update focused tests if/when implemented.

## Longer-term

- [ ] Support additional source languages beyond C/C++
