# Environment configuration (`--env-config` and `--config-id`)

This document explains the environment configuration fields used by **TACS**
(`tacs scan --env-config …` or `tacs scan --config-id …`) and how they influence
time-assurance analysis (Y2038 / Y2106 class risks).

## Overview

Scans are only as meaningful as the assumed ABI/`time_t` model. The environment configuration determines:

- **Scenario-specific rule application**: Different architectures and time_t configurations require different detection rules
- **LLM prompt context**: The scanner provides environment details to LLM models for better context
- **Mitigation path requirements**: Some configurations require explicit mitigation strategies

## Configuration Fields

### Required Fields

#### `hardware_model`
- **Type**: `enum("ILP32", "LP64")`
- **Description**: Hardware architecture model
- **Examples**: 
  - `"ILP32"`: 32-bit int, long, pointer (common in embedded systems)
  - `"LP64"`: 32-bit int, 64-bit long, pointer (common in 64-bit Unix systems)

#### `time_t_size_bits`
- **Type**: `enum(32, 64)`
- **Description**: Size of time_t in bits
- **Examples**:
  - `32`: Standard 32-bit time_t (vulnerable to Y2038)
  - `64`: 64-bit time_t (Y2038-safe)

#### `time_t_signed`
- **Type**: `enum("signed", "unsigned")`
- **Description**: Whether time_t is signed or unsigned
- **Examples**:
  - `"signed"`: Most common, wraps around in 2038
  - `"unsigned"`: Less common, wraps around in 2106

#### `time64_functions_available`
- **Type**: `boolean | null`
- **Description**: Whether time64 functions (like `time64_t`, `clock_gettime64`) are available
- **Examples**:
  - `true`: Modern glibc with time64 support
  - `false`: Known to be absent, e.g. an embedded library you have inspected
  - `null`: Unknown — nothing in the available evidence settles it

#### `d_time_bits_supported`
- **Type**: `boolean | null`
- **Description**: Whether `_TIME_BITS` macro is supported
- **Examples**:
  - `true`: glibc 2.34+ supports `_TIME_BITS=64`
  - `false`: Known to be absent, e.g. an older glibc or a C library you have inspected
  - `null`: Unknown — nothing in the available evidence settles it

#### `d_time_bits_setting`
- **Type**: `enum("unknown", "not_available", "not_set", "32", "64")`
- **Description**: Current `_TIME_BITS` setting
- **Examples**:
  - `"unknown"`: Not established; use this when `d_time_bits_supported` is `null`
  - `"not_available"`: When `d_time_bits_supported=false`
  - `"not_set"`: `_TIME_BITS` not defined
  - `"64"`: `_TIME_BITS=64` defined

##### Unknown vs. unavailable

The two capability fields are tri-state, because an ABI does not imply what a C
library ships. A 64-bit `time_t` does not put time64 entry points in the library,
and no `time_t` width implies `_TIME_BITS` support. `false` and `"not_available"`
are claims that a feature is absent; write them only when you know. When you do
not, write `null` and `"unknown"` — a scan reasons differently about a feature
that is missing than about one nobody checked, and the LLM prompt says which it
is. A supplied configuration must include both capability fields. Write `null`
for `time64_functions_available` or `d_time_bits_supported`, and `"unknown"` for
`d_time_bits_setting`, when the evidence does not establish the capability.
Omitting those required keys makes the supplied file invalid. A `null` capability
is an unknown, not an assertion that the feature is absent.

#### `c_library`
- **Type**: `enum("glibc", "newlib", "picolibc", "musl", "minimal", "libstdc++", "other")`
- **Description**: C library implementation
- **Examples**:
  - `"glibc"`: GNU C Library (Linux)
  - `"picolibc"`: Lightweight C library (embedded)
  - `"musl"`: Musl libc (Alpine Linux)

### Optional Fields

#### `os_or_rtos`
- **Type**: `string`
- **Description**: Operating system or RTOS name and version
- **Examples**: `"Zephyr 3.7"`, `"Linux 5.4"`, `"FreeRTOS 10.0"`

#### `c_library_other_text`
- **Type**: `string`. When `c_library` is `other`, the value must contain at least one non-whitespace character.
- **Description**: Description when `c_library="other"`. Whitespace-only text is not a description.
- **Examples**: `"Custom embedded C library"`

#### `toolchain_flags`
- **Type**: `string[]`
- **Description**: Toolchain compilation flags
- **Examples**: `["-D_FILE_OFFSET_BITS=64", "-D_TIME_BITS=64"]`

#### `notes`
- **Type**: `string`
- **Description**: Additional notes about the environment
- **Examples**: `"board XYZ"`, `"specific configuration notes"`

### Derived Fields

#### `scenario_hint`
- **Type**: `string` matching
  `^(ILP32|LP64)-(32|64)bit(-(signed|unsigned))?(-time64_(yes|no|unknown))?(-(N/A|_TIME_BITS_(32|64|not_set|unknown)))?(?![\s\S])`
- **Description**: Automatically derived scenario identifier, composed left to
  right from the dimensions the config already carries:
  `<hardware_model>-<time_t bits>bit[-<signedness>][-time64_<yes|no|unknown>][-<N/A|_TIME_BITS_<setting>>]`.
  The schema constrains the shape with a pattern rather than listing the
  products, because the hint is assembled by several generators and a
  hand-maintained list drifts from them.
- **Examples**:
  - `"LP64-64bit-N/A"`: LP64 with 64-bit time_t
  - `"ILP32-64bit-N/A"`: ILP32 with 64-bit time_t
  - `"ILP32-32bit-unsigned-time64_yes"`: ILP32, 32-bit unsigned time_t, time64 available
  - `"ILP32-32bit-signed-time64_no"`: ILP32, 32-bit signed time_t, no time64
  - `"ILP32-32bit-signed-time64_unknown"`: ILP32, 32-bit signed time_t, time64 availability not established
  - `"LP64-64bit-signed-time64_yes-_TIME_BITS_64"`: with the optional `_TIME_BITS` tail

The hint is a label. Scan logic reads the structured ABI fields
(`hardware_model`, `time_t_size_bits`, `time_t_signed`,
`time64_functions_available`) rather than parsing this string.

#### `mitigation_path`
- **Type**: `enum("upgrade_env", "stay_and_patch") | null`
- **Description**: Required mitigation strategy for risky scenarios
- **Values**:
  - `"upgrade_env"`: Upgrade to 64-bit time_t environment
  - `"stay_and_patch"`: Stay with 32-bit time_t but patch code
  - `null`: No mitigation required

## Built-in profiles

`tacs configs` lists the eight supported profile identifiers. Each identifier
names an ABI, a `time_t` width, and a signedness. Those are analysis
assumptions, not a verified configuration of a particular operating system,
processor, compiler, or deployed platform.

```bash
tacs configs

tacs scan \
  --root tests/patterns \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --config-id ilp32_signed_32bit \
  --llm none \
  --out findings_32bit.json

tacs scan \
  --root tests/patterns \
  --rules src/tacs/rules/y2038_sample_rules.json \
  --config-id ilp32_signed_64bit \
  --llm none \
  --out findings_64bit.json
```

The two scan examples keep the same ABI and signedness and change only the
explicit `time_t` width assumption. Use distinct output paths so the second
scan does not overwrite the first. Candidate counts can differ because the
width changes which expressions are treated as 32-bit `time_t` values.
`--rules` remains required. Other generated fields, including the 32-bit
`mitigation_path` default, are derived configuration values rather than
verified target facts.

| Configuration ID | ABI | `time_t` width | Signedness |
| --- | --- | ---: | --- |
| `ilp32_signed_32bit` | ILP32 | 32 | signed |
| `ilp32_signed_64bit` | ILP32 | 64 | signed |
| `ilp32_unsigned_32bit` | ILP32 | 32 | unsigned |
| `ilp32_unsigned_64bit` | ILP32 | 64 | unsigned |
| `lp64_signed_32bit` | LP64 | 32 | signed |
| `lp64_signed_64bit` | LP64 | 64 | signed |
| `lp64_unsigned_32bit` | LP64 | 32 | unsigned |
| `lp64_unsigned_64bit` | LP64 | 64 | unsigned |

A generated profile leaves platform details unknown:

- `time64_functions_available`: `null`
- `d_time_bits_supported`: `null`
- `d_time_bits_setting`: `unknown`
- `c_library`: `other`
- `c_library_other_text`: `unspecified (derived from config id)`
- `os_or_rtos`: `unspecified`

The generated 32-bit profiles also set `mitigation_path` to `upgrade_env`. That
value is the existing generated batch default. It is not an explicit width
assumption and not a verified mitigation recommendation for a particular
platform.

`--config-id` and `--env-config` cannot be used together, even when they would
describe the same ABI or when one supplied value is empty. An unknown,
empty, whitespace-only, or noncanonical identifier is rejected and the
diagnostic lists the accepted ids or points to `tacs configs`. Omitting
both options preserves a scan with no declared environment.

`tacs repos --config-id ID` selects one invocation-level profile and skips
automatic detection. A per-repository `config_override` may repeat the same
id. A different, empty, null, or otherwise invalid override is rejected
before repository preparation. An explicitly supplied `--fallback-config`
must name the same profile or be omitted; detection is not performed when
`--config-id` is set. The implicit fallback default does not conflict with
`--config-id`. When `--config-id` is omitted, batch scans keep the previous
override, detection, and fallback behavior, including manifests that select
different per-repository overrides.

The canonical report records the effective configuration after the same
Issue #75 validation used for a custom JSON file. Custom JSON remains the way
to declare platform details that a profile identifier does not establish.
One invocation selects one profile. Scanning several profiles in one command
is not supported.

## Validation contract

A supplied `--env-config` file must be a complete environment configuration.
It must contain every field required by the published schema
`envui/schemas/environment.schema.json`:

- `hardware_model`: exactly `ILP32` or `LP64`
- `time_t_size_bits`: `32` or `64`. The integral JSON numbers `32.0` and `64.0`
  are accepted and stored as integers. Strings, booleans, and fractional widths
  are rejected.
- `time_t_signed`: exactly `signed` or `unsigned`
- `time64_functions_available`, `d_time_bits_supported`, `d_time_bits_setting`
- `c_library`

`tacs scan` applies that schema and the semantic checks below before source
analysis or any provider client is created. Schema-only validation does not
replace those semantic checks. An external consumer may still validate the
packaged schema before invoking the scanner; that remains defense in depth.

Omitting `--env-config` is different from supplying an invalid file. Omission
scans with no declared environment. An explicitly supplied file is validated
even when it contains an empty object, JSON `null`, or another non-object
document. An invalid supplied file fails the scan, writes no findings, and does
not fall back to a default target. Non-finite numbers are rejected anywhere in
the document, including additional properties.

Enumeration values are not case-normalized. `ilp32` and `Unsigned` are rejected.
Analysis therefore never receives a noncanonical ABI or signedness spelling.

`config_id` is derived from the validated ABI fields. A caller may omit it. If a
caller supplies a `config_id`, it must be the matching derived identity. Null,
an empty string, a non-string, an unsupported id, and a conflicting profile id
are rejected. Additional properties remain allowed and do not change the
interpretation of recognized fields. Finite additional numeric values are kept.
The canonical report records the effective configuration, including the derived
`config_id` and an integer width. Validation diagnostics name the field and the
rule. They do not repeat arbitrary supplied values.

Files that `tacs scan` previously accepted with only the three ABI fields, or
with schema violations such as a null `mitigation_path` on the risky ILP32
signed 32-bit scenario, are no longer accepted. Update those files to the
published contract.

## Validation Rules

The configuration must satisfy these business rules:

1. **`_TIME_BITS` consistency**: If `d_time_bits_supported=false`, then `d_time_bits_setting` must be `"not_available"`
2. **`_TIME_BITS` availability**: If `d_time_bits_supported=true`, then `d_time_bits_setting` cannot be `"not_available"` (`"unknown"` is allowed: support can be known while the build's setting is not)
3. **`_TIME_BITS` unknown**: If `d_time_bits_supported` is `null`, then `d_time_bits_setting` cannot be `"not_available"`; use `"unknown"`. A supplied configuration must include `d_time_bits_supported`.
4. **C library other**: If `c_library="other"`, then `c_library_other_text` must be a string containing at least one non-whitespace character
5. **Mitigation requirement**: If the effective configuration is ILP32 with a signed 32-bit `time_t`, and `time64_functions_available` is `false` or `null`, then `mitigation_path` must be `upgrade_env` or `stay_and_patch`. This requirement follows those facts. Omitting `scenario_hint`, or supplying a hint that describes a different scenario, does not waive it. The requirement is not applied to every 32-bit configuration. A mitigation path records a declared response; it does not confirm that a rollover risk is resolved.
6. **Scenario hint consistency**: `scenario_hint` is descriptive. It cannot override the ABI fields. A supplied hint is rejected when it names a different hardware model, `time_t` width, signedness, time64 state, or `_TIME_BITS` setting than the configuration records. Equivalent historical forms remain valid when they do not contradict those facts, including `LP64-64bit-N/A` for LP64 with a 64-bit `time_t` and hints with a trailing `-N/A`. The hint must match that grammar as a complete string: a trailing newline, carriage return, or other suffix is rejected. If the hint is omitted, the scanner derives one from the effective fields.
7. **Toolchain flags format**: Must match pattern `^(-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(=.+)?|-[DU][A-Za-z0-9_]+(=.+)?)$`

## How the Scanner Uses Configuration

### LLM Prompt Context

The scanner includes environment details in LLM prompts to provide context:

```
- time64 functions: not available
- _TIME_BITS: supported (setting: 64)
```

Each capability reaches the model in its own state, and the prompt tells the
model that an unknown is undetermined rather than absent:

```
- time64 functions: unknown (not established by the environment evidence)
- _TIME_BITS: support unknown (not established by the environment evidence) (setting: unknown)
```

### Deterministic Rule Application

Different scenarios trigger different detection rules:

- **LP64-64bit-N/A**: Focus on legacy code patterns, less strict about time_t usage
- **ILP32-32bit-signed-time64_no** and **ILP32-32bit-signed-time64_unknown**: Most strict, requires mitigation path
- **ILP32-32bit-unsigned-time64_***: Moderate strictness, unsigned time_t extends range

### Mitigation Path Enforcement

For ILP32 with a signed 32-bit `time_t` when time64 availability is false or
unknown, the scanner:

1. Requires explicit `mitigation_path` configuration from those ABI facts,
   whether or not `scenario_hint` is present
2. Applies stricter detection rules
3. Flags findings that require immediate attention
4. Provides mitigation-specific recommendations

## CLI Usage

### Interactive Mode

```bash
python envui/cli/env_wizard.py --out results/env_config.json --print-summary
```

This walks through prompts for each field and writes a validated configuration.

### Non-Interactive Mode

```bash
python envui/cli/env_wizard.py --non-interactive envui/examples/env_config.sample.json --out results/env_config.json --print-summary --log-cli
```

This validates and normalizes an existing JSON configuration.

### Example Output

```
Summary: ILP32, time_t=32 signed, time64=no, _TIME_BITS=supported:64, c_lib=picolibc
```

## Integration with Scanner

The scanner reads the environment configuration and:

1. **Stage 0**: Validates scenario and applies mitigation requirements
2. **Stage 1-3**: Uses environment context for candidate discovery
3. **Stage 4**: Applies scenario-specific structural filtering
4. **Stage 5-7**: Includes environment details in LLM prompts
5. **Stage 8-11**: Uses scenario context for final assessment

This keeps Y2038 detection grounded in the declared target environment so
results are more actionable for that ABI / `time_t` model.

## Failure behavior

`--env-config` is optional to supply, but not optional to get right. A config that
cannot be read, is not valid JSON, fails the published environment schema, or
fails the semantic checks in this document fails the scan with a message naming
the file and the field or rule. No findings are written, and analysis does not
start.

The alternative would be worse: since `time_t` width and signedness decide whether an
expression overflows at all, continuing without the requested environment would report
findings for a different target than the one asked for. Omitting `--env-config`
entirely remains valid and scans with no declared environment.

`tacs repos` resolves a config per repository and records it in the run's
`env_config.json`, so the same contract applies there.
