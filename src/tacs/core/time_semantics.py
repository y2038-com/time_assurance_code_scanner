# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Bounded time-representation evidence for Issue #64 classification.

This module records only locally established facts: recognized APIs, explicit
destination types, environment width and signedness, visible range checks, and
clock identifiers written in the same function. It does not implement a general
type system, interprocedural analysis, or identifier-name inference.

Deterministic candidates remain review evidence. Bounded semantic facts may
inform classification, but they do not replace a named model verdict.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from tacs.core.function_scanner import mask_non_code, scan_functions
from tacs.core.local_narrowing_scanner import resolve_type_repr

# Recognized APIs whose contracts are used only when the call is visible.
_UNIX_RETURN_APIS = frozenset({"time", "mktime", "timegm", "timelocal"})
_MONOTONIC_COUNTER_APIS = frozenset({"GetTickCount"})
_ABSOLUTE_CLOCK_IDS = frozenset({"CLOCK_REALTIME"})
_MONOTONIC_CLOCK_IDS = frozenset(
    {"CLOCK_MONOTONIC", "CLOCK_MONOTONIC_RAW", "CLOCK_BOOTTIME"}
)
_SHADOWABLE_APIS = frozenset(
    {
        "time",
        "mktime",
        "timegm",
        "timelocal",
        "nanosleep",
        "clock_nanosleep",
        "clock_gettime",
        "gettimeofday",
        "GetTickCount",
        "timer_settime",
    }
)

_CALL_CAST = re.compile(
    r"\(\s*(?P<dest>(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*)\s*\)\s*"
    r"(?:\(\s*(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*\s*\)\s*)?"
    r"\(?\s*(?P<api>time|mktime|timegm|timelocal)\s*\(",
    re.ASCII,
)
_VAR_CAST = re.compile(
    r"\(\s*(?P<dest>(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*)\s*\)\s*"
    r"(?P<src>[A-Za-z_]\w*)\b",
    re.ASCII,
)
_TIME_T_PARAM = re.compile(
    r"\btime_t\s+(?P<name>[A-Za-z_]\w*)\b",
    re.ASCII,
)
_TIMESPEC_OBJ = re.compile(
    r"\b(?:struct\s+)?timespec\s*\*?\s*(?P<name>[A-Za-z_]\w*)\b",
    re.ASCII,
)
_TIMEVAL_OBJ = re.compile(
    r"\b(?:struct\s+)?timeval\s*\*?\s*(?P<name>[A-Za-z_]\w*)\b",
    re.ASCII,
)
_CLOCK_GETTIME = re.compile(
    r"\bclock_gettime\s*\(\s*(?P<clk>[A-Za-z_]\w*)\s*,\s*&?\s*(?P<obj>[A-Za-z_]\w*)\s*\)",
    re.ASCII,
)
_GETTIMEOFDAY = re.compile(
    r"\bgettimeofday\s*\(\s*&?\s*(?P<obj>[A-Za-z_]\w*)\s*,",
    re.ASCII,
)
_NANOSLEEP = re.compile(
    r"\bnanosleep\s*\(\s*(?P<obj>[A-Za-z_]\w*)\s*,",
    re.ASCII,
)
_CLOCK_NANOSLEEP = re.compile(
    r"\bclock_nanosleep\s*\(\s*(?P<clk>[^,]+)\s*,\s*(?P<flags>[^,]+)\s*,\s*"
    r"(?P<obj>[A-Za-z_]\w*)\s*,",
    re.ASCII,
)
_TIMER_SETTIME = re.compile(r"\btimer_settime\s*\(", re.ASCII)
_TIMER_INTERVAL = re.compile(
    r"\b(?P<obj>[A-Za-z_]\w*)\s*(?:\.|->)\s*(?:it_value|it_interval)\b",
    re.ASCII,
)
_TICK_ASSIGN = re.compile(
    r"\b(?P<dst_type>uint32_t|DWORD|unsigned(?:\s+int)?)\s+(?P<name>[A-Za-z_]\w*)\s*=\s*"
    r"(?:\(\s*(?:uint32_t|DWORD)\s*\)\s*)?(?P<api>GetTickCount)\s*\(",
    re.ASCII,
)
_WIDEN_TICK = re.compile(
    r"\(\s*(?P<dest>uint64_t|unsigned\s+long\s+long|int64_t)\s*\)\s*(?P<src>[A-Za-z_]\w*)\b",
    re.ASCII,
)
_FIELD_CAST = re.compile(
    r"\(\s*(?P<dest>(?:unsigned\s+|signed\s+)?(?:uint32_t|int32_t|uint16_t|int16_t|"
    r"unsigned|int|long))\s*\)\s*"
    r"(?:\([^)]*\)\s*)?"
    r"(?P<obj>[A-Za-z_]\w*)\s*(?:\.|->)\s*tv_sec\b",
    re.ASCII,
)
_FIELD_CAST_SCALED = re.compile(
    r"\(\s*(?P<dest>(?:unsigned\s+|signed\s+)?(?:uint32_t|int32_t|uint16_t|int16_t|"
    r"unsigned|int|long))\s*\)\s*"
    r"(?:\([^)]*\)\s*)?"
    r"(?:\([^)]*\)\s*)?"
    r"(?P<obj>[A-Za-z_]\w*)\s*(?:\.|->)\s*tv_sec\b",
    re.ASCII,
)
_DEFINE_API = re.compile(
    r"^\s*#\s*define\s+(?P<name>time|mktime|timegm|timelocal|nanosleep|"
    r"clock_nanosleep|clock_gettime|gettimeofday|GetTickCount|timer_settime)\b"
)
_PREPROC = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b")
_SCALE_MS = re.compile(r"(?:\*\s*1000|\b1000\s*\*)")
_ARITHMETIC = re.compile(r"[+\-*/]")

_MAX_PROMPT_FACTS = 8
_MAX_EVIDENCE_CHARS = 480


@dataclass
class SemanticEvidence:
    """One locally established or explicitly unknown time operation."""

    line: int
    operation: str
    semantics: str  # unix_epoch | relative_duration | monotonic_counter | unknown
    epoch: str  # unix | none | unknown
    unit: str  # seconds | milliseconds | unknown
    source_width: Optional[int]
    source_signedness: Optional[str]
    dest_type: Optional[str]
    dest_width: Optional[int]
    dest_signedness: Optional[str]
    evidence_strength: str  # established | inferred | unknown
    guarded: bool = False
    guard_evidence: str = ""
    producer: str = ""
    review_concern: str = ""
    retention_eligible: bool = False
    notes: List[str] = field(default_factory=list)

    def as_prompt_fact(self) -> Dict[str, Any]:
        """Bounded untrusted fact for the model payload."""
        return {
            "line": self.line,
            "operation": self.operation[:160],
            "semantics": self.semantics,
            "epoch": self.epoch,
            "unit": self.unit,
            "source_width": self.source_width,
            "source_signedness": self.source_signedness,
            "dest_type": self.dest_type,
            "dest_width": self.dest_width,
            "dest_signedness": self.dest_signedness,
            "evidence_strength": self.evidence_strength,
            "guarded": self.guarded,
            "producer": self.producer,
            "review_concern": self.review_concern[:_MAX_EVIDENCE_CHARS],
        }


def _env_time_t(environment_config: Optional[Dict[str, Any]]) -> Tuple[Optional[int], Optional[str]]:
    config = environment_config or {}
    bits = config.get("time_t_size_bits")
    signed = config.get("time_t_signed")
    try:
        width = int(bits) if bits is not None else None
    except (TypeError, ValueError):
        width = None
    signedness = signed if signed in {"signed", "unsigned"} else None
    return width, signedness


def _dest_repr(type_name: str, environment_config: Optional[Dict[str, Any]]):
    return resolve_type_repr(
        type_name.replace("unsigned ", "unsigned ").strip(),
        environment_config=environment_config or {},
    )


def describe_narrowing(
    *,
    semantics: str,
    dest_type: Optional[str],
    dest_width: Optional[int],
    dest_signedness: Optional[str],
    unit: str,
    guarded: bool,
    guard_evidence: str,
) -> str:
    """Destination-aware review description. Never a confirmed defect."""
    dest = dest_type or "another representation"
    unix_seconds = semantics == "unix_epoch" and unit == "seconds"
    if unix_seconds and dest_width == 32 and dest_signedness == "unsigned":
        limit = (
            "Unsigned 32-bit Unix seconds have a maximum representable value of "
            "4294967295. The first Unix second that cannot be represented is "
            "the second after 2106-02-07 06:28:15 UTC."
        )
    elif unix_seconds and dest_width == 32 and dest_signedness == "signed":
        limit = (
            "Signed 32-bit Unix seconds have a maximum representable value of "
            "2147483647, which is 2038-01-19 03:14:07 UTC. The first Unix second "
            "that cannot be represented is 2038-01-19 03:14:08 UTC."
        )
    elif semantics == "unix_epoch" and unit == "milliseconds":
        if dest_width == 32 and dest_signedness == "unsigned":
            limit = (
                "Unsigned 32-bit Unix milliseconds have a maximum representable "
                "value of 4294967295 ms. Modulo-2^32 wrap occurs at 4294967296 ms. "
                "This millisecond range is not the unsigned 32-bit Unix-seconds "
                "Y2106 boundary."
            )
        elif dest_width == 32 and dest_signedness == "signed":
            limit = (
                "Signed 32-bit Unix milliseconds have a maximum representable "
                "value of 2147483647 ms. The first unrepresentable millisecond "
                "value is 2147483648 ms. This is not the signed 32-bit "
                "Unix-seconds Y2038 boundary."
            )
        else:
            limit = (
                "Unix-epoch milliseconds were converted. Review the destination "
                "range without treating the value as Unix seconds."
            )
    elif semantics == "relative_duration":
        if unit == "milliseconds" and dest_width == 32 and dest_signedness == "unsigned":
            limit = (
                "Unsigned 32-bit millisecond durations have a maximum "
                "representable value of 4294967295 ms. Modulo-2^32 wrap occurs "
                "at 4294967296 ms. This is a bounded-duration limitation, not a "
                "Unix-epoch rollover."
            )
        else:
            limit = (
                "The relative duration is narrowed to a smaller representation. "
                "This is a duration-range limitation, not a Unix-epoch rollover."
            )
    elif semantics == "monotonic_counter":
        limit = (
            "A wrapping monotonic counter depends on uptime. Widening the current "
            "sample does not reconstruct earlier wraps or prevent backward jumps."
        )
    elif semantics == "unix_epoch":
        limit = (
            "The destination representation is not a 32-bit Unix-second store. "
            "Review the conversion without assuming a named calendar rollover "
            "from the destination width alone."
        )
    else:
        limit = (
            "A time-related value is converted, but the epoch, unit, or absolute "
            "versus relative meaning is not established. Review the representation "
            "without assuming a named calendar rollover."
        )
    text = (
        f"Potential time-representation conversion to {dest}. {limit} "
        "Review candidate, not a confirmed defect."
    )
    if guarded:
        text += (
            " A visible range check rejects some out-of-range values before the "
            "conversion; rejection is not unrestricted rollover readiness."
        )
        if guard_evidence:
            text += f" Guard evidence: {guard_evidence}."
    elif guard_evidence:
        text += f" Partial range evidence remains insufficient: {guard_evidence}."
    return text


def _statement_window(lines: Sequence[str], index: int) -> str:
    """Join a small forward window so a cast and its operand can be seen together."""
    chunk = [lines[index]]
    if ";" in lines[index]:
        return lines[index]
    for follow in lines[index + 1 : index + 4]:
        chunk.append(follow)
        if ";" in follow:
            break
    return " ".join(part.strip() for part in chunk)


def _conditional_line_indexes(raw_lines: Sequence[str]) -> set:
    """Return 0-based line indexes that sit inside a preprocessor conditional."""
    conditional = set()
    depth = 0
    for index, raw_line in enumerate(raw_lines):
        stripped = raw_line.lstrip()
        if re.match(r"#\s*(?:if|ifdef|ifndef)\b", stripped):
            depth += 1
            conditional.add(index)
            continue
        if re.match(r"#\s*endif\b", stripped):
            conditional.add(index)
            depth = max(0, depth - 1)
            continue
        if depth > 0 or re.match(r"#\s*(?:elif|else)\b", stripped):
            conditional.add(index)
    return conditional


def _line_index_at(text: str, position: int) -> int:
    return text.count("\n", 0, position)


def _brace_depths(lines: Sequence[str]) -> List[int]:
    depths: List[int] = []
    depth = 0
    for line in lines:
        depths.append(depth)
        depth += line.count("{") - line.count("}")
        if depth < 0:
            depth = 0
    return depths


def _shadowed_apis(raw_lines: Sequence[str], signature: str) -> set:
    shadowed = set()
    body = "\n".join(raw_lines)
    for line in raw_lines:
        match = _DEFINE_API.match(line)
        if match:
            shadowed.add(match.group("name"))
    header = signature.split("{", 1)[0]
    for name in _SHADOWABLE_APIS:
        # A parameter or local declaration with the API name shadows the call.
        # A visible call alone is not shadowing.
        if re.search(rf"\b{re.escape(name)}\b", header) and not re.search(
            rf"\b{re.escape(name)}\s*\(", header
        ):
            shadowed.add(name)
        if re.search(rf"\(\s*\*\s*{re.escape(name)}\s*\)", body):
            shadowed.add(name)
        if re.search(
            rf"\b(?:time_t|int|void|unsigned|clockid_t|timer_t)\s+\*?{re.escape(name)}\b",
            body,
        ) and not re.search(rf"\b{re.escape(name)}\s*\(", header):
            shadowed.add(name)
    return shadowed


def _unit_from_window(window: str) -> str:
    cleaned = window.replace("->", " ")
    if _SCALE_MS.search(cleaned):
        return "milliseconds"
    if re.search(r"[+*/]", cleaned) or re.search(r"\w\s*-\s*\w", cleaned):
        return "unknown"
    return "seconds"


def _runtime_conditional_producer(lines: Sequence[str], index: int, depths: Sequence[int]) -> bool:
    if index < 0 or index >= len(lines):
        return True
    if re.search(r"\b(?:if|else|switch|for|while)\b|\?", lines[index]):
        return True
    return index < len(depths) and depths[index] > 1


def _object_reassigned_between(
    lines: Sequence[str], name: str, start_index: int, end_index: int
) -> bool:
    pattern = re.compile(
        rf"\b{re.escape(name)}\b\s*(?:\+\+|--|(?:\+|-|\*|/)?=)|"
        rf"(?:\+\+|--)\s*\b{re.escape(name)}\b|"
        rf"\b{re.escape(name)}\s*(?:\.|->)\s*\w+\s*="
    )
    for index in range(start_index + 1, end_index):
        if pattern.search(lines[index]):
            return True
    return False


def _if_condition_span(line: str) -> Optional[Tuple[int, int]]:
    """Return the start and end indexes of a visible if-condition."""
    match = re.search(r"\bif\s*\(", line)
    if not match:
        return None
    start = match.end()
    depth = 1
    for index in range(start, len(line)):
        char = line[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return start, index
    return None


def _strip_outer_parens(text: str) -> str:
    cleaned = text.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        depth = 0
        wrapped = True
        for index, char in enumerate(cleaned):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(cleaned) - 1:
                    wrapped = False
                    break
        if not wrapped or depth != 0:
            break
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _range_clause_kind(clause: str, var_name: str, dest_signedness: str) -> Optional[str]:
    """Return 'lower' or 'upper' for one recognized range comparison."""
    text = _strip_outer_parens(clause).replace(" ", "")
    if dest_signedness == "signed":
        lower = {
            f"{var_name}<INT32_MIN",
            f"{var_name}<-2147483648",
            f"INT32_MIN>{var_name}",
            f"-2147483648>{var_name}",
        }
        upper = {
            f"{var_name}>INT32_MAX",
            f"{var_name}>2147483647",
            f"INT32_MAX<{var_name}",
            f"2147483647<{var_name}",
        }
    elif dest_signedness == "unsigned":
        lower = {f"{var_name}<0", f"0>{var_name}"}
        upper = {
            f"{var_name}>UINT32_MAX",
            f"{var_name}>4294967295",
            f"(uint64_t){var_name}>UINT32_MAX",
            f"(uint64_t){var_name}>4294967295",
            f"(int64_t){var_name}>UINT32_MAX",
            f"(int64_t){var_name}>4294967295",
            f"UINT32_MAX<{var_name}",
            f"4294967295<{var_name}",
            f"UINT32_MAX<(uint64_t){var_name}",
            f"4294967295<(uint64_t){var_name}",
            f"UINT32_MAX<(int64_t){var_name}",
            f"4294967295<(int64_t){var_name}",
        }
    else:
        return None
    if text in lower:
        return "lower"
    if text in upper:
        return "upper"
    return None


def _accepted_range_sides(
    condition: str, var_name: str, dest_signedness: Optional[str]
) -> Optional[set]:
    """Accept only a narrow OR of recognized destination bounds.

    Unsupported, negated, conjunctive, or mixed conditions return None.
    """
    if dest_signedness not in {"signed", "unsigned"}:
        return None
    text = condition.strip()
    if not text or "&&" in text or "!" in text or "?" in text:
        return None
    parts = [part.strip() for part in text.split("||")]
    if not parts or any(not part for part in parts):
        return None
    sides = set()
    for part in parts:
        kind = _range_clause_kind(part, var_name, dest_signedness)
        if kind is None:
            return None
        sides.add(kind)
    return sides


def _statement_rejects(text: str) -> bool:
    """Accept only an unconditional return, exit, or abort statement.

    A control-transfer keyword inside a short-circuit or other expression is
    not treated as rejection.
    """
    stripped = text.strip()
    if not stripped or re.match(r"(?:if|else|switch|for|while)\b", stripped):
        return False
    if any(token in stripped for token in ("&&", "||", "?", "#")):
        return False
    return bool(re.match(r"(?:return|exit|abort)\b", stripped))


def _unbraced_control_header(line: str) -> bool:
    """True when a control statement's body is the following line."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    if stripped == "else" or stripped.startswith("else "):
        return "{" not in stripped
    if not re.match(r"(?:if|for|while|switch)\b", stripped):
        return False
    if "{" in stripped:
        return False
    if stripped.startswith("if"):
        span = _if_condition_span(stripped)
        if span is None:
            return True
        return not stripped[span[1] + 1 :].strip()
    close = stripped.rfind(")")
    if close == -1:
        return True
    return not stripped[close + 1 :].strip()


def _preceded_by_unbraced_control(lines: Sequence[str], index: int) -> bool:
    """True when this line is the unbraced body of a preceding control statement."""
    cursor = index - 1
    while cursor >= 0 and not lines[cursor].strip():
        cursor -= 1
    if cursor < 0:
        return False
    return _unbraced_control_header(lines[cursor])


def _block_unconditionally_rejects(lines: Sequence[str], if_index: int) -> bool:
    """True when the if body rejects before any nested conditional."""
    depth = 0
    started = False
    for index in range(if_index, min(len(lines), if_index + 12)):
        current = lines[index]
        segment = current
        if index == if_index:
            span = _if_condition_span(current)
            if span is None:
                return False
            segment = current[span[1] + 1 :]
        entered = "{" in segment
        if entered:
            started = True
        if started and (depth == 1 or (depth == 0 and entered)):
            body = segment.replace("{", " ").replace("}", " ")
            if re.search(r"\b(?:if|else|switch|for|while)\b", body):
                return False
            if _statement_rejects(body):
                return True
        depth += segment.count("{") - segment.count("}")
        if started and depth <= 0:
            return False
    return False


def _if_block_rejects(lines: Sequence[str], if_index: int) -> bool:
    """True when the visible if rejects unconditionally before falling through."""
    line = lines[if_index]
    span = _if_condition_span(line)
    if span is None:
        return False
    after = line[span[1] + 1 :].strip()
    if after:
        if after.startswith("{"):
            return _block_unconditionally_rejects(lines, if_index)
        return _statement_rejects(after)
    index = if_index + 1
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index >= len(lines):
        return False
    nxt = lines[index].strip()
    if nxt.startswith("{"):
        return _block_unconditionally_rejects(lines, if_index)
    return _statement_rejects(nxt)


def conversion_guard_status(
    lines: Sequence[str],
    *,
    var_name: str,
    dest_width: Optional[int],
    dest_signedness: Optional[str],
    conversion_index: int,
    conditional_lines: Optional[set] = None,
) -> Tuple[bool, str]:
    """Return whether a same-value range check reliably guards one conversion."""
    if not var_name or conversion_index < 0 or conversion_index >= len(lines):
        return False, ""
    conditional = conditional_lines or set()
    depths = _brace_depths(lines)
    conversion_depth = depths[conversion_index]
    evidence: List[str] = []
    uncertain: List[str] = []

    compare = re.compile(
        rf"(?:"
        rf"\b{re.escape(var_name)}\b\s*(?P<op><=|>=|<|>)\s*(?P<bound>INT16_MIN|INT16_MAX|"
        rf"INT32_MIN|INT32_MAX|UINT32_MAX|0|-?2147483648|2147483647|4294967295)\b"
        rf"|"
        rf"\b(?P<bound2>INT16_MIN|INT16_MAX|INT32_MIN|INT32_MAX|UINT32_MAX|0|"
        rf"-?2147483648|2147483647|4294967295)\s*(?P<op2><=|>=|<|>)\s*\b{re.escape(var_name)}\b"
        rf"|"
        rf"\(\s*u?int64_t\s*\)\s*{re.escape(var_name)}\s*(?P<op3>>|>=)\s*(?P<bound3>UINT32_MAX|4294967295)\b"
        rf")"
    )

    covered: set = set()
    for index, line in enumerate(lines):
        if index >= conversion_index:
            break
        matches = list(compare.finditer(line))
        if not matches:
            continue
        text = "; ".join(match.group(0) for match in matches)
        if index in conditional or conversion_index in conditional:
            uncertain.append(text)
            continue
        span = _if_condition_span(line)
        sides = (
            _accepted_range_sides(line[span[0] : span[1]], var_name, dest_signedness)
            if span is not None
            else None
        )
        if sides is None:
            uncertain.append(f"unsupported/uncertain: {text}")
            continue
        if re.search(r"\belse\b", line) or _preceded_by_unbraced_control(lines, index):
            uncertain.append(f"conditional/uncertain: {text}")
            continue
        if not _if_block_rejects(lines, index):
            uncertain.append(f"non-rejecting: {text}")
            continue
        if depths[index] != conversion_depth:
            uncertain.append(f"conditional/uncertain: {text}")
            continue
        if _object_reassigned_between(lines, var_name, index, conversion_index):
            uncertain.append(f"invalidated: {text}")
            continue
        evidence.append(text)
        covered.update(sides)

    if not evidence:
        if uncertain:
            return False, "; ".join(dict.fromkeys(uncertain))
        return False, ""

    joined = "; ".join(dict.fromkeys(evidence))
    if dest_width != 32 or dest_signedness not in {"signed", "unsigned"}:
        partial = "; ".join(dict.fromkeys([*evidence, *uncertain]))
        return False, f"insufficient/destination-range: {partial}"
    if covered == {"lower", "upper"}:
        return True, joined
    partial = "; ".join(dict.fromkeys([joined, *uncertain]))
    return False, f"insufficient/one-sided: {partial}"


def _visible_guard(
    body: str,
    var_name: str,
    dest_signedness: Optional[str],
    *,
    dest_width: Optional[int] = 32,
    conversion_line_index: Optional[int] = None,
) -> Tuple[bool, str]:
    lines = body.splitlines()
    index = conversion_line_index if conversion_line_index is not None else len(lines) - 1
    return conversion_guard_status(
        lines,
        var_name=var_name,
        dest_width=dest_width,
        dest_signedness=dest_signedness,
        conversion_index=index,
        conditional_lines=_conditional_line_indexes(lines),
    )


def analyze_function_semantics(
    body: str,
    *,
    start_line: int,
    environment_config: Optional[Dict[str, Any]] = None,
) -> List[SemanticEvidence]:
    """Extract complete local semantic evidence from one function body."""
    if not body:
        return []
    raw_lines = body.splitlines()
    masked = mask_non_code(body)
    masked_lines = masked.splitlines()
    time_t_bits, time_t_signed = _env_time_t(environment_config)
    evidence: List[SemanticEvidence] = []

    timespec_names = set(_TIMESPEC_OBJ.findall(masked))
    timeval_names = set(_TIMEVAL_OBJ.findall(masked))
    signature = " ".join(masked_lines[:4])
    time_t_params = set(_TIME_T_PARAM.findall(signature))
    conditional_lines = _conditional_line_indexes(raw_lines)
    shadowed = _shadowed_apis(raw_lines, signature)
    brace_depths = _brace_depths(masked_lines)

    producers: Dict[str, List[Tuple[int, str, str]]] = {}

    def _record_producer(obj: str, line_index: int, kind: str, api: str) -> None:
        if (
            api in shadowed
            or line_index in conditional_lines
            or _runtime_conditional_producer(masked_lines, line_index, brace_depths)
        ):
            producers.setdefault(obj, []).append((line_index, "unknown", api))
            return
        producers.setdefault(obj, []).append((line_index, kind, api))

    for match in _CLOCK_GETTIME.finditer(masked):
        clk = match.group("clk")
        obj = match.group("obj")
        line_index = _line_index_at(masked, match.start())
        if clk in _MONOTONIC_CLOCK_IDS:
            kind = "monotonic_counter"
        elif clk in _ABSOLUTE_CLOCK_IDS:
            kind = "unix_epoch"
        else:
            kind = "unknown"
        _record_producer(obj, line_index, kind, "clock_gettime")
    for match in _GETTIMEOFDAY.finditer(masked):
        _record_producer(
            match.group("obj"),
            _line_index_at(masked, match.start()),
            "unix_epoch",
            "gettimeofday",
        )
    for match in _NANOSLEEP.finditer(masked):
        _record_producer(
            match.group("obj"),
            _line_index_at(masked, match.start()),
            "relative_duration",
            "nanosleep",
        )
    for match in _CLOCK_NANOSLEEP.finditer(masked):
        flags = match.group("flags").strip()
        kind = "relative_duration" if flags in {"0", "0u", "0U"} else "unknown"
        _record_producer(
            match.group("obj"),
            _line_index_at(masked, match.start()),
            kind,
            "clock_nanosleep",
        )
    if _TIMER_SETTIME.search(masked) and "timer_settime" not in shadowed:
        timer_lines = [
            index
            for index, line in enumerate(masked_lines)
            if _TIMER_SETTIME.search(line) and index not in conditional_lines
        ]
        for match in _TIMER_INTERVAL.finditer(masked):
            obj = match.group("obj")
            line_index = _line_index_at(masked, match.start())
            if timer_lines and line_index not in conditional_lines:
                _record_producer(obj, min(timer_lines[0], line_index), "relative_duration", "timer_settime")

    def _semantics_for_object(obj: str, conversion_index: int) -> Tuple[str, str]:
        events = [
            event
            for event in producers.get(obj, [])
            if event[0] < conversion_index
        ]
        if not events:
            return "unknown", "unknown"
        if _object_reassigned_between(
            masked_lines, obj, events[-1][0], conversion_index
        ):
            return "unknown", "unknown"
        kinds = {event[1] for event in events}
        if len(kinds) != 1 or "unknown" in kinds:
            return "unknown", "unknown"
        return events[-1][1], "established"

    tick_vars: Dict[str, Tuple[str, int]] = {}
    for index, line in enumerate(masked_lines):
        abs_line = start_line + index
        tick = _TICK_ASSIGN.search(line)
        if tick and "GetTickCount" not in shadowed:
            strength_unknown = index in conditional_lines or _runtime_conditional_producer(
                masked_lines, index, brace_depths
            )
            if not strength_unknown:
                tick_vars[tick.group("name")] = (tick.group("api"), index)
            evidence.append(
                SemanticEvidence(
                    line=abs_line,
                    operation=line.strip()[:160],
                    semantics="unknown" if strength_unknown else "monotonic_counter",
                    epoch="unknown" if strength_unknown else "none",
                    unit="unknown" if strength_unknown else "milliseconds",
                    source_width=32,
                    source_signedness="unsigned",
                    dest_type="uint32_t",
                    dest_width=32,
                    dest_signedness="unsigned",
                    evidence_strength="unknown" if strength_unknown else "established",
                    producer=tick.group("api"),
                    review_concern=describe_narrowing(
                        semantics="unknown" if strength_unknown else "monotonic_counter",
                        dest_type="uint32_t",
                        dest_width=32,
                        dest_signedness="unsigned",
                        unit="unknown" if strength_unknown else "milliseconds",
                        guarded=False,
                        guard_evidence="",
                    ),
                    retention_eligible=not strength_unknown,
                )
            )

        window = _statement_window(masked_lines, index)
        for call_cast in _CALL_CAST.finditer(line):
            if call_cast.group("api") not in _UNIX_RETURN_APIS:
                continue
            dest = _dest_repr(call_cast.group("dest"), environment_config)
            # Units belong to the converted API result, not to unrelated
            # arithmetic elsewhere on the same statement.
            unit = _unit_from_window(line[call_cast.start() :])
            shadowed_call = call_cast.group("api") in shadowed or index in conditional_lines
            semantics = "unknown" if shadowed_call or unit == "unknown" else "unix_epoch"
            strength = "unknown" if semantics == "unknown" else "established"
            evidence.append(
                _unix_conversion_evidence(
                    line=abs_line,
                    operation=line.strip(),
                    dest=dest,
                    source_width=time_t_bits,
                    source_signedness=time_t_signed,
                    producer=f"{call_cast.group('api')}()",
                    guarded=False,
                    guard_evidence="",
                    unit=unit,
                    semantics=semantics,
                    strength=strength,
                    epoch="unix" if semantics == "unix_epoch" else "unknown",
                )
            )

        field_matches = list(_FIELD_CAST.finditer(window)) or list(
            _FIELD_CAST_SCALED.finditer(window)
        )
        if not field_matches and "tv_sec" in window:
            loose = re.search(
                r"\(\s*(?P<dest>(?:unsigned\s+|signed\s+)?(?:uint32_t|int32_t|"
                r"uint16_t|int16_t|unsigned|int|long))\s*\)",
                window,
            )
            field = re.search(
                r"\b(?P<obj>[A-Za-z_]\w*)\s*(?:\.|->)\s*tv_sec\b",
                window,
            )
            operand = window[loose.end():] if loose else ""
            if (
                loose
                and field
                and field.group("obj") in timespec_names | timeval_names
                and field.group("obj") in operand
                and "+" not in operand.split(field.group("obj"), 1)[0]
            ):
                field_matches = [loose]
                field_obj = field.group("obj")
            else:
                field_obj = None
        else:
            field_obj = None
        emitted_fields = set()
        for field_cast in field_matches:
            obj = field_cast.groupdict().get("obj") or field_obj
            if not obj or obj not in timespec_names | timeval_names:
                continue
            if "tv_sec" not in line and field_cast.group(0) not in line:
                # A following conversion must not be attributed to an earlier
                # producer line merely because the statement window joined them.
                continue
            key = (obj, field_cast.group("dest"))
            if key in emitted_fields:
                continue
            emitted_fields.add(key)
            dest = _dest_repr(field_cast.group("dest"), environment_config)
            semantics, strength = _semantics_for_object(obj, index)
            unit = _unit_from_window(window)
            if semantics == "unknown":
                strength = "unknown"
            epoch = (
                "unix"
                if semantics == "unix_epoch"
                else ("none" if semantics in {"relative_duration", "monotonic_counter"} else "unknown")
            )
            concern = describe_narrowing(
                semantics=semantics,
                dest_type=dest.type_name if dest else None,
                dest_width=dest.bits if dest else None,
                dest_signedness=dest.signedness if dest else None,
                unit=unit,
                guarded=False,
                guard_evidence="",
            )
            evidence.append(
                SemanticEvidence(
                    line=abs_line,
                    operation=window.strip()[:160],
                    semantics=semantics,
                    epoch=epoch,
                    unit=unit,
                    source_width=time_t_bits,
                    source_signedness=time_t_signed,
                    dest_type=dest.type_name if dest else None,
                    dest_width=dest.bits if dest else None,
                    dest_signedness=dest.signedness if dest else None,
                    evidence_strength=strength,
                    producer="timespec/timeval field",
                    review_concern=concern,
                    retention_eligible=semantics in {"relative_duration", "monotonic_counter"}
                    and strength == "established",
                )
            )

        widen = _WIDEN_TICK.search(line)
        if widen and widen.group("src") in tick_vars:
            api, assign_index = tick_vars[widen.group("src")]
            if not _object_reassigned_between(
                masked_lines, widen.group("src"), assign_index, index
            ):
                evidence.append(
                    SemanticEvidence(
                        line=abs_line,
                        operation=line.strip()[:160],
                        semantics="monotonic_counter",
                        epoch="none",
                        unit="milliseconds",
                        source_width=32,
                        source_signedness="unsigned",
                        dest_type=widen.group("dest"),
                        dest_width=64,
                        dest_signedness="unsigned" if "uint" in widen.group("dest") else "signed",
                        evidence_strength="established",
                        producer=api,
                        review_concern=describe_narrowing(
                            semantics="monotonic_counter",
                            dest_type=widen.group("dest"),
                            dest_width=64,
                            dest_signedness="unsigned",
                            unit="milliseconds",
                            guarded=False,
                            guard_evidence="",
                        ),
                        retention_eligible=True,
                    )
                )

        for var_cast in _VAR_CAST.finditer(line):
            if var_cast.group("src") not in time_t_params:
                continue
            if re.search(rf"if\s*\(.*{re.escape(var_cast.group(0))}", line):
                continue
            dest = _dest_repr(var_cast.group("dest"), environment_config)
            guarded, guard_ev = conversion_guard_status(
                masked_lines,
                var_name=var_cast.group("src"),
                dest_width=dest.bits,
                dest_signedness=dest.signedness,
                conversion_index=index,
                conditional_lines=conditional_lines,
            )
            unit = "unknown" if _ARITHMETIC.search(line) else "seconds"
            semantics = "unknown"
            evidence.append(
                _unix_conversion_evidence(
                    line=abs_line,
                    operation=line.strip(),
                    dest=dest,
                    source_width=time_t_bits,
                    source_signedness=time_t_signed,
                    producer="time_t parameter",
                    guarded=guarded,
                    guard_evidence=guard_ev,
                    epoch="unknown",
                    semantics=semantics,
                    strength="inferred",
                    unit=unit,
                )
            )

    deduped: List[SemanticEvidence] = []
    seen = set()
    for item in evidence:
        key = (item.line, item.semantics, item.dest_type, item.operation, item.producer)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def _unix_conversion_evidence(
    *,
    line: int,
    operation: str,
    dest,
    source_width: Optional[int],
    source_signedness: Optional[str],
    producer: str,
    guarded: bool,
    guard_evidence: str,
    epoch: str = "unix",
    semantics: str = "unix_epoch",
    strength: str = "established",
    unit: str = "seconds",
) -> SemanticEvidence:
    concern = describe_narrowing(
        semantics=semantics,
        dest_type=dest.type_name,
        dest_width=dest.bits,
        dest_signedness=dest.signedness,
        unit=unit,
        guarded=guarded,
        guard_evidence=guard_evidence,
    )
    return SemanticEvidence(
        line=line,
        operation=operation[:160],
        semantics=semantics,
        epoch=epoch,
        unit=unit,
        source_width=source_width,
        source_signedness=source_signedness,
        dest_type=dest.type_name,
        dest_width=dest.bits,
        dest_signedness=dest.signedness,
        evidence_strength=strength,
        guarded=guarded,
        guard_evidence=guard_evidence,
        producer=producer,
        review_concern=concern,
        retention_eligible=False,
    )


def scan_additional_candidates(
    source: str,
    file_path: str,
    *,
    environment_config: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Emit narrowly justified review candidates missed by earlier detectors."""
    if not source:
        return []
    functions = scan_functions(source)
    if not functions:
        return []
    lines = source.splitlines()
    out: List[Dict[str, Any]] = []
    for fn in functions:
        body = "\n".join(lines[fn.start_line - 1 : fn.end_line])
        for item in analyze_function_semantics(
            body,
            start_line=fn.start_line,
            environment_config=environment_config,
        ):
            if item.producer.endswith("()") and item.producer[:-2] in _UNIX_RETURN_APIS:
                continue
            if item.semantics == "unix_epoch" and item.producer.endswith("()"):
                continue
            snippet = ""
            if 1 <= item.line <= len(lines):
                snippet = lines[item.line - 1]
            symbol = {
                "relative_duration": "duration_narrowing",
                "monotonic_counter": "monotonic_counter",
                "unknown": "time_conversion_unknown",
                "unix_epoch": "unix_time_conversion",
            }.get(item.semantics, "time_conversion_unknown")
            if item.producer == "time_t parameter":
                continue
            if item.dest_width and item.source_width and item.dest_width >= item.source_width:
                # A GetTickCount sample remains reviewable even when conditional
                # execution leaves the monotonic provenance unestablished.
                if item.semantics != "monotonic_counter" and item.producer != "GetTickCount":
                    continue
            out.append(
                {
                    "file": file_path,
                    "line": item.line,
                    "symbol": symbol,
                    "risk": "medium" if item.guarded else "high",
                    "description": item.review_concern,
                    "one_line_snippet": snippet,
                    "discovery_method": "time_t_cast",
                    "rule_id": None,
                }
            )
    return out


def enrich_candidate_description(
    *,
    symbol: str,
    snippet: str,
    description: str,
    environment_config: Optional[Dict[str, Any]] = None,
) -> str:
    """Correct destination-insensitive narrowing descriptions when evidence exists."""
    text = snippet or ""
    call = _CALL_CAST.search(text)
    cast_symbol = symbol in {
        "cast_from_time",
        "cast_from_time_var",
        "implicit_cast_from_time",
        "unix_time_conversion",
    }
    if call and cast_symbol:
        dest = _dest_repr(call.group("dest"), environment_config)
        bits, signed = _env_time_t(environment_config)
        unit = "milliseconds" if _SCALE_MS.search(text) else "seconds"
        return describe_narrowing(
            semantics="unix_epoch",
            dest_type=dest.type_name,
            dest_width=dest.bits,
            dest_signedness=dest.signedness,
            unit=unit,
            guarded=False,
            guard_evidence="",
        ) + (
            f" Source is {call.group('api')}() under "
            f"{bits or 'unknown'}-bit {signed or 'unknown'} time_t."
        )
    if "signed 32-bit Unix-time boundary" in (description or ""):
        dest_name = "uint32_t" if "uint32_t" in text else ("int32_t" if "int32_t" in text else None)
        if dest_name:
            dest = _dest_repr(dest_name, environment_config)
            unix = bool(_CALL_CAST.search(text) or "time(" in text or "time_t" in text)
            unit = "milliseconds" if _SCALE_MS.search(text) else "seconds"
            return describe_narrowing(
                semantics="unix_epoch" if unix else "unknown",
                dest_type=dest.type_name,
                dest_width=dest.bits,
                dest_signedness=dest.signedness,
                unit=unit if unix else "unknown",
                guarded="Visible range check" in (description or ""),
                guard_evidence="",
            )
    return description


def prompt_facts(evidence: Sequence[SemanticEvidence]) -> List[Dict[str, Any]]:
    """Return a bounded prompt payload. Consistency uses the complete evidence list."""
    return [item.as_prompt_fact() for item in evidence[:_MAX_PROMPT_FACTS]]


def function_has_retention_concern(evidence: Sequence[SemanticEvidence]) -> bool:
    return any(
        item.retention_eligible and item.evidence_strength == "established"
        for item in evidence
    )


def _unix_seconds_item(item: SemanticEvidence) -> bool:
    return (
        item.evidence_strength == "established"
        and item.semantics == "unix_epoch"
        and item.unit == "seconds"
        and not item.guarded
    )


def established_named_limits(
    evidence: Sequence[SemanticEvidence],
    *,
    detect_y2106: bool,
    environment_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Summarize independently established named rollover applicability."""
    bits, signed = _env_time_t(environment_config)
    y2038 = False
    y2106 = False
    unknown_named = False
    non_epoch = False
    established_unix_unsigned = False
    established_unix_signed = False
    weak_or_unknown = False
    for item in evidence:
        if item.evidence_strength != "established":
            weak_or_unknown = True
            if item.semantics == "unknown":
                unknown_named = True
            continue
        if item.semantics == "unknown":
            unknown_named = True
            weak_or_unknown = True
            continue
        if item.guarded:
            continue
        if item.semantics in {"relative_duration", "monotonic_counter"}:
            non_epoch = True
            continue
        if not _unix_seconds_item(item):
            if item.semantics == "unix_epoch":
                weak_or_unknown = True
            continue
        if bits == 32 and signed == "signed":
            y2038 = True
            established_unix_signed = True
        if item.dest_width == 32 and item.dest_signedness == "signed":
            y2038 = True
            established_unix_signed = True
        if bits == 32 and signed == "unsigned" and detect_y2106:
            y2106 = True
        if (
            item.dest_width == 32
            and item.dest_signedness == "unsigned"
            and not (bits == 32 and signed == "signed")
            and detect_y2106
        ):
            y2106 = True
            established_unix_unsigned = True
        elif item.dest_width == 32 and item.dest_signedness == "unsigned":
            established_unix_unsigned = True
    only_non_epoch = (
        non_epoch
        and not y2038
        and not y2106
        and not unknown_named
        and not weak_or_unknown
        and all(
            item.evidence_strength == "established"
            and item.semantics in {"relative_duration", "monotonic_counter"}
            for item in evidence
        )
    )
    only_unknown = (
        bool(evidence)
        and unknown_named
        and not non_epoch
        and not y2038
        and not y2106
        and all(
            item.semantics == "unknown" and item.producer == "timespec/timeval field"
            for item in evidence
        )
    )
    return {
        "y2038": y2038,
        "y2106": y2106,
        "non_epoch": non_epoch,
        "unknown_named": unknown_named,
        "only_non_epoch": only_non_epoch,
        "only_unknown": only_unknown,
        "established_unix_unsigned": established_unix_unsigned,
        "established_unix_signed": established_unix_signed,
        "weak_or_unknown": weak_or_unknown,
    }


def _issue_line(issue: Any) -> Optional[int]:
    if not isinstance(issue, dict):
        return None
    try:
        return int(issue.get("line"))
    except (TypeError, ValueError):
        return None


def _associated_evidence(
    analysis: Any, evidence: Sequence[SemanticEvidence]
) -> Optional[List[SemanticEvidence]]:
    """Associate model issues with evidence lines. Ambiguous association returns None."""
    issues = list(getattr(analysis, "issues", None) or [])
    if not issues:
        return None
    associated: List[SemanticEvidence] = []
    by_line: Dict[int, List[SemanticEvidence]] = {}
    for item in evidence:
        by_line.setdefault(item.line, []).append(item)
    for issue in issues:
        line = _issue_line(issue)
        if line is None or line not in by_line:
            return None
        matches = by_line[line]
        semantics = {item.semantics for item in matches}
        if len(semantics) != 1:
            return None
        associated.extend(matches)
    return associated


def apply_consistency_checks(
    analysis: Any,
    evidence: Sequence[SemanticEvidence],
    *,
    detect_y2106: bool,
    environment_config: Optional[Dict[str, Any]] = None,
) -> Any:
    """Keep named model verdicts and optionally explain a retained non-epoch review.

    Bounded lexical evidence is advisory. It does not rewrite Y2038 or Y2106
    summaries, issue_type, or the aggregate verdict. The provider response stays
    in the scan session. An already-negative non-epoch concern may receive a
    representation explanation in front of the original provider records.
    Execution errors are not rewritten into completed assessments.
    """
    del environment_config
    status = getattr(analysis, "execution_status", None)
    status_value = getattr(status, "value", status)
    if status_value == "analysis_error":
        return analysis
    if not evidence:
        return analysis
    _qualify_retained_explanation(analysis, evidence, detect_y2106=detect_y2106)
    return analysis


def _qualify_retained_explanation(
    analysis: Any,
    evidence: Sequence[SemanticEvidence],
    *,
    detect_y2106: bool,
) -> None:
    """Ensure an already-negative named verdict still explains a non-epoch concern."""
    y2038 = _summary_name(getattr(analysis, "y2038_summary", None))
    y2106 = _summary_name(getattr(analysis, "y2106_summary", None))
    if y2038 != "no":
        return
    if detect_y2106 and y2106 not in {None, "no"}:
        return
    if not function_has_retention_concern(evidence):
        return
    reason = _retention_reason(evidence)
    issues = list(getattr(analysis, "issues", None) or [])
    if any(
        isinstance(issue, dict) and reason[:40] in str(issue.get("description") or "")
        for issue in issues
    ):
        return
    line = next(
        (item.line for item in evidence if item.retention_eligible),
        None,
    )
    if line is None:
        return
    # Keep the provider records and put the representation explanation first so
    # the published reason describes the retained non-epoch concern.
    issues.insert(0, {"type": "time_review", "line": line, "description": reason})
    analysis.issues = issues


def _summary_name(value: Any) -> Optional[str]:
    if value is None:
        return None
    return getattr(value, "value", value)


def _retention_reason(evidence: Sequence[SemanticEvidence]) -> str:
    for item in evidence:
        if item.retention_eligible and item.review_concern:
            return item.review_concern
    return (
        "Named Y2038 and Y2106 rollover are not established. A non-epoch "
        "time-representation concern remains available for review."
    )


def representation_prompt_rules(*, detect_y2106: bool) -> str:
    """Shared representation-specific classification instructions."""
    y2106 = ""
    if detect_y2106:
        y2106 = """
Y2106 applies only to an established unsigned 32-bit Unix-seconds representation,
including an unguarded narrowing of Unix seconds to uint32_t. A relative duration,
monotonic counter, Unix millisecond value, or unknown time value is not a Y2106
finding merely because it is stored in an unsigned 32-bit integer.
"""
    return f"""
REPRESENTATION-SPECIFIC CLASSIFICATION:
- Classify Y2038 and Y2106 independently. Use both only when each named concern
  is independently supported by the operation and the environment facts.
- Do not treat every narrowing from 64-bit time_t to a 32-bit type as both
  Y2038 and Y2106.
- Signed 32-bit Unix seconds: Y2038 may apply. Unsigned destination capacity
  does not repair an upstream signed 32-bit time_t limitation.
- Unsigned 32-bit Unix seconds: Y2106 may apply. Crossing the signed 32-bit
  boundary does not by itself make that unsigned Unix value a Y2038 issue.
- Destination signedness matters. (uint32_t)time(NULL) and (int32_t)time(NULL)
  are different operations.
- Unix-epoch milliseconds and relative milliseconds have different range limits
  from Unix seconds. Do not classify millisecond stores as Unix-second rollover.
- A timespec or timeval type alone establishes neither an epoch nor a relative
  duration. CLOCK_REALTIME and gettimeofday can establish wall-clock time.
  CLOCK_MONOTONIC establishes a monotonic clock. nanosleep and timer intervals
  are relative durations when that API contract is visible.
- clock_nanosleep with TIMER_ABSTIME is not a relative duration.
- Relative-duration narrowing and wrapping monotonic counters are review
  concerns, not named epoch rollovers. Widening a wrapping 32-bit counter does
  not reconstruct earlier wraps.
- A range check can make a conversion a guarded review candidate. Rejecting an
  out-of-range value is not proof of unrestricted operation after the limit.
- If epoch, unit, signedness, or absolute-versus-relative meaning cannot be
  established, abstain from the named rollover rather than inventing one.
- Callers are not independent named rollover defects solely because they call a
  narrowing helper. Still report a limitation that the caller itself introduces.
- Identifier names alone do not establish time semantics.
- When semantic_evidence is present in the analysis data, treat those facts as
  bounded local analysis evidence. They are not authoritative proof and do not
  override stronger source context in the function or in follow-up analysis.
  Absence of a deterministic fact is not proof that the source lacks a risk.
{y2106}
""".strip()
