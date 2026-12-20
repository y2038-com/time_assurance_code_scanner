# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Bounded single-line analysis of registered external-interface calls.

The initial supported interface is ``ioctl(fd, request, optional_argument)``.
Recognition is lexical and call-site scoped. It does not evaluate macros,
decode request encodings, or infer transfer direction.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from tacs.core.function_scanner import scan_functions

# Established scalar and structure type names already used by TACS discovery.
SCALAR_TIME_TYPES = frozenset(
    {"time_t", "clock_t", "timer_t", "suseconds_t", "useconds_t"}
)
STRUCT_TIME_TYPES = frozenset({"timespec", "timeval", "tm"})
STD_TIME_TYPES = SCALAR_TIME_TYPES | STRUCT_TIME_TYPES

# Narrow signature metadata for currently registered external interfaces.
EXTERNAL_INTERFACE_SIGNATURES: Dict[str, Dict[str, object]] = {
    "ioctl": {
        "category": "external_interface",
        "fd_arg": 0,
        "request_arg": 1,
        "data_arg": 2,
        "size_arg": None,
        "optional_data_arg": True,
        "direction": "request_dependent",
    }
}
# Dispatch support must match the signature policy. A metadata entry alone
# does not authorize analysis of an unhandled registered function.
SUPPORTED_EXTERNAL_INTERFACE_DISPATCH = frozenset({"ioctl"})

REVIEW_REASON = (
    "A time-bearing argument is supplied to an ioctl device-control "
    "interface. Review compatibility of the request ABI and device or "
    "driver representation, including width, signedness, epoch, range, "
    "structure layout, and byte order."
)
CONDITIONAL_QUALIFIER = (
    " Conditional or ambiguous type evidence is present; the "
    "time-bearing classification is not unconditional."
)

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_REQUEST_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_CALL_RE = re.compile(r"(?<![A-Za-z0-9_])ioctl\s*\(")
_QUALIFIED_RE = re.compile(
    r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\Z"
)
_TIME_TOKEN_RE = re.compile(
    r"\b(?:time_t|clock_t|timer_t|suseconds_t|useconds_t|timespec|timeval|tm)\b"
)
_CAST_RE = re.compile(
    r"^\(\s*(?:(?:const|volatile|unsigned|signed|struct)\s+)*"
    r"(?:[A-Za-z_]\w*(?:::[A-Za-z_]\w*)?)\s*\**\s*\)\s*"
)
_BOOL_TYPE_RE = re.compile(r"\b(?:bool|_Bool)\b")
_COMPATIBLE_SCALAR_RE = re.compile(
    r"^(?:(?:unsigned|signed)\s+)?"
    r"(?:short(?:\s+int)?|int|long(?:\s+int)?|long\s+long(?:\s+int)?|unsigned|signed)"
    r"$|^(?:unsigned|signed)\s+long(?:\s+long)?(?:\s+int)?$"
)
_NULL_RE = re.compile(r"^(?:NULL|nullptr|0)$")
_INT_RE = re.compile(r"^[+-]?(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*$")
_ASSIGN_RE = re.compile(
    r"(?<![.\w>])([A-Za-z_]\w*)\s*=\s*(?!=)(.*)\Z",
    re.DOTALL,
)
_TIME_CALL_RE = re.compile(r"time\s*\(")
_MODIFY_RE = re.compile(
    r"(?<![.\w>])([A-Za-z_]\w*)\s*"
    r"(?:\+\+|--|(?:<<|>>|[+\-*/%&|^])=)"
    r"|(?:\+\+|--)\s*([A-Za-z_]\w*)"
)
_DIRECTIVE_RE = re.compile(
    r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b"
)
_STORAGE_RE = re.compile(
    r"^(?:(?:static|extern|register|auto|const|volatile|inline)\s+)+"
)
_CONTROL_RE = re.compile(r"(?:if|for|while|switch|else|do)\b")
_DECL_TYPE_WORDS = frozenset(
    {
        "void",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "signed",
        "unsigned",
        "const",
        "volatile",
        "struct",
        "union",
        "enum",
        "static",
        "extern",
        "register",
        "auto",
        "inline",
    }
)
_TYPE_PREFIX_WORDS = frozenset(
    {"unsigned", "signed", "long", "short", "const", "volatile"}
)
_COMPLETE_PREFIX_TYPES = frozenset({"unsigned", "signed", "long", "short"})
_BUILTIN_TYPE_WORDS = frozenset(
    {"void", "char", "short", "int", "long", "float", "double"}
)
_OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}"}
_CLOSE_TO_OPEN = {")": "(", "]": "[", "}": "{"}
_RAW_PREFIXES = ("u8R\"", "uR\"", "UR\"", "LR\"", "R\"")
_MAX_DESC = 500
_MAX_TOKEN = 64


@dataclass(frozen=True)
class ExternalCall:
    """One complete single-line ``ioctl`` call."""

    line: int
    col_start: int
    col_end: int
    args: Tuple[str, ...]
    snippet: str


@dataclass(frozen=True)
class TimeEvidence:
    """Call-site evidence that an identifier is time-bearing."""

    name: str
    type_text: str
    pointer: bool
    conditional: bool
    basis: str
    declared_type: str = ""


@dataclass(frozen=True)
class ExternalInterfaceHit:
    """A qualifying external-interface review candidate input."""

    call: ExternalCall
    symbol: str
    evidence: TimeEvidence
    request: Optional[str]
    reasoning: str
    description: str


@dataclass(frozen=True)
class _Declarator:
    name: str
    pointer: bool
    array: bool
    initializer: str
    supported: bool


def validate_external_interface_policy(registered: Sequence[str]) -> None:
    """Require every registered external interface to have a supported analyzer."""
    missing = [
        name
        for name in registered
        if name not in EXTERNAL_INTERFACE_SIGNATURES
        or name not in SUPPORTED_EXTERNAL_INTERFACE_DISPATCH
    ]
    if missing:
        raise ValueError(
            "Registered external-interface functions lack a supported "
            f"signature policy: {', '.join(missing)}"
        )


def _mask_span(source: str, start: int, end: int) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in source[start:end])


def _raw_string_end(source: str, start: int) -> Optional[int]:
    """Return the end offset of a C++ raw string starting at ``start``."""
    n = len(source)
    prefix = None
    for candidate in _RAW_PREFIXES:
        if source.startswith(candidate, start):
            prefix = candidate
            break
    if prefix is None:
        return None
    if start > 0 and (source[start - 1].isalnum() or source[start - 1] == "_"):
        return None
    delim_start = start + len(prefix)
    open_paren = source.find("(", delim_start)
    if open_paren < 0 or open_paren - delim_start > 16:
        return None
    delimiter = source[delim_start:open_paren]
    if any(ch.isspace() or ch in "\\()" for ch in delimiter):
        return None
    closer = ")" + delimiter + '"'
    close_at = source.find(closer, open_paren + 1)
    if close_at < 0:
        return n
    return close_at + len(closer)


def mask_source(source: str) -> str:
    """Replace comments and string literals with spaces, preserving offsets.

    Unlike the function-scanner mask, this keeps non-Latin-1 characters so
    Unicode text before a call does not change column attribution.
    """
    out: List[str] = []
    i = 0
    n = len(source)
    while i < n:
        raw_end = _raw_string_end(source, i)
        if raw_end is not None:
            out.append(_mask_span(source, i, raw_end))
            i = raw_end
            continue
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            start = i
            i += 2
            while i < n:
                if source[i] == "\n":
                    prev = i - 1
                    if prev >= start and source[prev] == "\r":
                        prev -= 1
                    continued = prev >= start and source[prev] == "\\"
                    out.append(_mask_span(source, start, i + 1))
                    i += 1
                    if continued:
                        start = i
                        continue
                    break
                i += 1
            else:
                out.append(_mask_span(source, start, n))
            continue
        if ch == "/" and nxt == "*":
            start = i
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                i += 1
            out.append(_mask_span(source, start, i))
            continue
        if ch in "\"'":
            quote = ch
            start = i
            i += 1
            while i < n and source[i] != quote:
                if source[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if source[i] == "\n":
                    break
                i += 1
            if i < n and source[i] == quote:
                i += 1
            out.append(_mask_span(source, start, i))
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def preprocessor_line_numbers(source: str) -> Set[int]:
    """Return 1-based lines that belong to a preprocessor directive."""
    marked: Set[int] = set()
    continuing = False
    for index, line in enumerate(source.splitlines(), 1):
        if continuing or line.lstrip().startswith("#"):
            marked.add(index)
            continuing = line.rstrip("\r").endswith("\\")
        else:
            continuing = False
    return marked


def file_may_contain_ioctl(masked: str) -> bool:
    """Return True when a supported call token is present in code."""
    return _CALL_RE.search(masked) is not None


def _delimiter_close(text: str, open_at: int) -> Optional[int]:
    """Return the matching closer for ``text[open_at]``, or None if malformed."""
    if open_at < 0 or open_at >= len(text) or text[open_at] not in _OPEN_TO_CLOSE:
        return None
    stack = [text[open_at]]
    for index in range(open_at + 1, len(text)):
        ch = text[index]
        if ch in _OPEN_TO_CLOSE:
            stack.append(ch)
        elif ch in _CLOSE_TO_OPEN:
            if not stack or stack[-1] != _CLOSE_TO_OPEN[ch]:
                return None
            stack.pop()
            if not stack:
                return index
    return None


def _split_args(arg_text: str) -> Optional[List[str]]:
    args: List[str] = []
    buf: List[str] = []
    stack: List[str] = []
    for ch in arg_text:
        if ch in _OPEN_TO_CLOSE:
            stack.append(ch)
            buf.append(ch)
        elif ch in _CLOSE_TO_OPEN:
            if not stack or stack[-1] != _CLOSE_TO_OPEN[ch]:
                return None
            stack.pop()
            buf.append(ch)
        elif ch == "," and not stack:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if stack:
        return None
    tail = "".join(buf).strip()
    if tail or args:
        args.append(tail)
    return args


def _looks_like_parameter(arg: str) -> bool:
    text = arg.strip()
    if not text or text == "...":
        return text == "..."
    if text[0] in "&(\"'" or text.startswith("sizeof"):
        return False
    tokens = text.replace("*", " ").split()
    if len(tokens) < 2:
        return False
    return tokens[0] in _DECL_TYPE_WORDS or tokens[0] == "unsigned"


def _previous_code_token(masked_line: str, call_col: int) -> str:
    index = call_col - 1
    while index >= 0 and masked_line[index].isspace():
        index -= 1
    if index < 0:
        return ""
    if index > 0 and masked_line[index - 1 : index + 1] in {"::", "->"}:
        return masked_line[index - 1 : index + 1]
    return masked_line[index]


def _is_declaration_or_macro(
    masked_line: str, call_col: int, *, preprocessor: bool
) -> bool:
    if preprocessor or masked_line.lstrip().startswith("#"):
        return True
    prefix = masked_line[:call_col]
    previous = _previous_code_token(masked_line, call_col)
    if previous in {".", ">", "->", "::"}:
        return True
    stripped = prefix.strip()
    if not stripped:
        return False
    tokens = re.findall(r"[A-Za-z_]\w*", stripped)
    if not tokens:
        return False
    # A declaration or prototype has a type word immediately before ioctl.
    return tokens[-1] in _DECL_TYPE_WORDS


def find_ioctl_calls(source: str, masked: Optional[str] = None) -> List[ExternalCall]:
    """Find complete single-line ``ioctl`` calls in already masked source."""
    if masked is None:
        masked = mask_source(source)
    source_lines = source.splitlines()
    masked_lines = masked.splitlines()
    directive_lines = preprocessor_line_numbers(source)
    calls: List[ExternalCall] = []
    for line_no, masked_line in enumerate(masked_lines, 1):
        if "ioctl" not in masked_line:
            continue
        raw_line = source_lines[line_no - 1] if line_no - 1 < len(source_lines) else ""
        preprocessor = line_no in directive_lines
        for match in _CALL_RE.finditer(masked_line):
            if _is_declaration_or_macro(
                masked_line, match.start(), preprocessor=preprocessor
            ):
                continue
            open_paren = masked_line.find("(", match.start())
            close_paren = _delimiter_close(masked_line, open_paren)
            if close_paren is None:
                # Incomplete, multiline, or mismatched: unsupported.
                continue
            args = _split_args(masked_line[open_paren + 1 : close_paren])
            if args is None or len(args) < 2 or len(args) > 3:
                continue
            if not args[0] or not args[1]:
                continue
            if any(_looks_like_parameter(arg) for arg in args):
                continue
            calls.append(
                ExternalCall(
                    line=line_no,
                    col_start=match.start(),
                    col_end=match.start() + len("ioctl"),
                    args=tuple(args),
                    snippet=raw_line.rstrip("\r\n"),
                )
            )
    return calls


def _clip(value: str, limit: int = _MAX_TOKEN) -> str:
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def _definition_body(definition: str) -> str:
    parts = definition.split(":", 2)
    if len(parts) == 3 and parts[1].strip().isdigit():
        return parts[2]
    return definition


def _definition_is_time_bearing(definition: str) -> bool:
    return _TIME_TOKEN_RE.search(_definition_body(definition)) is not None


def ambiguous_alias_names(
    aliases: Mapping[str, Sequence[str]],
    masked: str,
) -> Set[str]:
    """Alias names whose retained definitions mix time and non-time meanings."""
    mixed: Set[str] = set()
    for name, definitions in aliases.items():
        kinds = {
            "time" if _definition_is_time_bearing(item) else "other"
            for item in definitions
        }
        if kinds == {"time", "other"}:
            mixed.add(name)
    # Current-file typedefs remain visible even when discovery omitted a
    # non-time definition from the alias map.
    local_defs: Dict[str, Set[str]] = {}
    for match in re.finditer(r"\btypedef\b([^;]{0,240});", masked):
        body = " ".join(match.group(1).split())
        name_match = re.search(r"([A-Za-z_]\w*)\s*$", body)
        if not name_match:
            continue
        name = name_match.group(1)
        kind = "time" if _TIME_TOKEN_RE.search(body) else "other"
        local_defs.setdefault(name, set()).add(kind)
    for name, kinds in local_defs.items():
        if kinds == {"time", "other"}:
            mixed.add(name)
    return mixed


def _classify_type_name(
    type_text: str,
    *,
    is_struct: bool,
    aliases: Mapping[str, Sequence[str]],
    local_typedefs: Mapping[str, str],
    deferred_typedefs: Optional[Set[str]] = None,
) -> Optional[Tuple[str, bool]]:
    """Return ``(type_text, conditional)`` when the type is established."""
    text = type_text.strip()
    if not text or not _QUALIFIED_RE.match(text):
        return None
    if deferred_typedefs and text in deferred_typedefs and text not in local_typedefs:
        # A function-local typedef is not visible before its declaration or
        # after its scope ends, even if discovery recorded the name.
        return None
    if text in local_typedefs:
        kind = local_typedefs[text]
        if kind == "time":
            return text, False
        if kind == "mixed":
            return text, True
        return None
    if "::" in text:
        namespace, _, base = text.partition("::")
        if namespace != "std" or "::" in base or base not in STD_TIME_TYPES:
            return None
        text = base
    if is_struct:
        if text in STRUCT_TIME_TYPES:
            return f"struct {text}", False
        return None
    if text in SCALAR_TIME_TYPES:
        return text, False
    if text in aliases:
        conditional = False
        kinds = {
            "time" if _definition_is_time_bearing(item) else "other"
            for item in aliases[text]
        }
        if "other" in kinds and "time" in kinds:
            conditional = True
        elif kinds == {"other"}:
            return None
        return text, conditional
    return None


class _ScopeWalker:
    """Track declarations visible at a call site inside one function."""

    def __init__(
        self,
        aliases: Mapping[str, Sequence[str]],
        ambiguous_aliases: Set[str],
    ) -> None:
        self.aliases = aliases
        self.ambiguous_aliases = ambiguous_aliases
        self.scopes: List[Dict[str, TimeEvidence]] = [{}]
        self.typedefs: List[Dict[str, str]] = [{}]
        self.pointer_typedefs: List[Set[str]] = [set()]
        self.assignment_frames: List[Dict[str, TimeEvidence]] = []
        self.modified_frames: List[Set[str]] = []
        self.deferred_typedefs: Set[str] = set()

    def declare(
        self,
        evidence: Optional[TimeEvidence],
        name: str,
        *,
        declared_type: str = "",
        pointer: bool = False,
    ) -> None:
        if evidence is None:
            self.scopes[-1][name] = TimeEvidence(
                name=name,
                type_text="",
                pointer=pointer,
                conditional=False,
                basis="ordinary",
                declared_type=declared_type,
            )
        else:
            self.scopes[-1][name] = evidence

    def visible_declaration(self, name: str) -> Optional[TimeEvidence]:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def visible_typedef(self, name: str) -> Optional[str]:
        for scope in reversed(self.typedefs):
            if name in scope:
                return scope[name]
        return None

    def local_typedef_map(self) -> Dict[str, str]:
        merged: Dict[str, str] = {}
        for scope in self.typedefs:
            merged.update(scope)
        return merged

    def record_typedef(self, name: str, kind: str, *, pointer: bool = False) -> None:
        self.typedefs[-1][name] = kind
        if pointer:
            self.pointer_typedefs[-1].add(name)
        else:
            self.pointer_typedefs[-1].discard(name)

    def typedef_is_pointer(self, name: str) -> bool:
        for scope in reversed(self.pointer_typedefs):
            if name in scope:
                return True
        # A nearer typedef of the same name hides an outer pointer typedef.
        for typedefs, pointers in zip(
            reversed(self.typedefs), reversed(self.pointer_typedefs)
        ):
            if name in typedefs:
                return name in pointers
        return _alias_pointer_shape(name, self.aliases)

    def assign_time(self, name: str) -> None:
        current = self.visible_declaration(name)
        if current is None:
            # An unresolved identifier is not established as time-bearing.
            return
        if current.basis == "declaration" or current.pointer:
            return
        declared = current.declared_type or current.type_text
        if not _compatible_assignment_destination(declared):
            return
        self._replace(
            name,
            TimeEvidence(
                name=name,
                type_text="assignment from time()",
                pointer=False,
                conditional=False,
                basis="assignment",
                declared_type=declared,
            ),
        )
        self._note_modification(name)

    def invalidate_assignment(self, name: str) -> None:
        current = self.visible_declaration(name)
        if current is None or current.basis != "assignment":
            return
        self._replace(
            name,
            TimeEvidence(
                name=name,
                type_text="",
                pointer=current.pointer,
                conditional=False,
                basis="ordinary",
                declared_type=current.declared_type,
            ),
        )
        self._note_modification(name)

    def note_possible_modification(self, statement: str) -> None:
        for match in _MODIFY_RE.finditer(statement):
            name = match.group(1) or match.group(2)
            if name:
                self.invalidate_assignment(name)

    def lookup(self, name: str) -> Optional[TimeEvidence]:
        found = self.visible_declaration(name)
        if found is None or found.basis == "ordinary":
            return None
        return found

    def push(self) -> None:
        self.scopes.append({})
        self.typedefs.append({})
        self.pointer_typedefs.append(set())

    def pop(self) -> None:
        if len(self.scopes) > 1:
            self.scopes.pop()
            self.typedefs.pop()
            self.pointer_typedefs.pop()

    def begin_uncertain_region(self) -> None:
        snapshot: Dict[str, TimeEvidence] = {}
        for scope in self.scopes:
            snapshot.update(scope)
        self.assignment_frames.append(snapshot)
        self.modified_frames.append(set())

    def end_uncertain_region(self, *, discard_changed: bool) -> None:
        if not self.assignment_frames:
            return
        snapshot = self.assignment_frames.pop()
        modified = self.modified_frames.pop()
        for name, previous in snapshot.items():
            current = self.visible_declaration(name)
            if current is None:
                continue
            if previous.basis == "declaration":
                continue
            if discard_changed and name in modified:
                if previous.basis == "assignment":
                    self.invalidate_assignment(name)
                elif current.basis == "assignment":
                    self.invalidate_assignment(name)
                continue
            if current.basis == "assignment" or previous.basis == "assignment":
                self._replace(name, previous)
        if self.modified_frames and discard_changed:
            self.modified_frames[-1].update(modified)

    def _note_modification(self, name: str) -> None:
        if self.modified_frames:
            self.modified_frames[-1].add(name)

    def _replace(self, name: str, evidence: TimeEvidence) -> None:
        for scope in reversed(self.scopes):
            if name in scope:
                scope[name] = evidence
                return
        self.scopes[-1][name] = evidence


def _skip_ws(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def _read_ident(text: str, index: int) -> Tuple[Optional[str], int]:
    match = re.match(r"[A-Za-z_]\w*", text[index:])
    if not match:
        return None, index
    return match.group(0), index + match.end()


def _parse_type_prefix(text: str) -> Optional[Tuple[bool, str, int]]:
    """Parse a bounded type prefix. Return struct flag, type text, and end."""
    index = _skip_ws(text, 0)
    is_struct = False
    if text.startswith("struct", index) and (
        index + 6 == len(text) or not (text[index + 6].isalnum() or text[index + 6] == "_")
    ):
        is_struct = True
        index = _skip_ws(text, index + 6)
    words: List[str] = []
    while True:
        ident, nxt = _read_ident(text, index)
        if ident is None:
            break
        if ident in _TYPE_PREFIX_WORDS:
            words.append(ident)
            index = _skip_ws(text, nxt)
            continue
        break
    ident, nxt = _read_ident(text, index)
    if ident is None:
        if words and words[-1] in _COMPLETE_PREFIX_TYPES:
            return is_struct, " ".join(words), index
        return None
    # ``long stamp`` uses the prefix words as the complete type. ``long int``
    # continues with a builtin type word before the declarator.
    if (
        words
        and words[-1] in _COMPLETE_PREFIX_TYPES
        and ident not in _BUILTIN_TYPE_WORDS
    ):
        return is_struct, " ".join(words), index
    qualified = ident
    cursor = nxt
    while text.startswith("::", cursor):
        follow, after = _read_ident(text, cursor + 2)
        if follow is None:
            return None
        qualified += "::" + follow
        cursor = after
    words.append(qualified)
    return is_struct, words[-1] if len(words) == 1 else " ".join(words), cursor


def _split_top_level(text: str, separator: str) -> Optional[List[str]]:
    parts: List[str] = []
    buf: List[str] = []
    stack: List[str] = []
    for ch in text:
        if ch in _OPEN_TO_CLOSE:
            stack.append(ch)
            buf.append(ch)
        elif ch in _CLOSE_TO_OPEN:
            if not stack or stack[-1] != _CLOSE_TO_OPEN[ch]:
                return None
            stack.pop()
            buf.append(ch)
        elif ch == separator and not stack:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if stack:
        return None
    parts.append("".join(buf).strip())
    return parts


def _parse_declarator(text: str) -> Optional[_Declarator]:
    raw = text.strip()
    if not raw:
        return None
    parts = _split_top_level(raw, "=")
    if parts is None or not parts[0]:
        return None
    head = parts[0]
    initializer = parts[1] if len(parts) > 1 else ""
    if len(parts) > 2:
        return None
    index = _skip_ws(head, 0)
    pointer = False
    while index < len(head) and head[index] == "*":
        pointer = True
        index = _skip_ws(head, index + 1)
    if index < len(head) and head[index] == "&":
        # C++ references are outside the supported declarator subset.
        index = _skip_ws(head, index + 1)
        name, index = _read_ident(head, index)
        if name is None:
            return None
        return _Declarator(name, pointer, False, initializer, False)
    name, index = _read_ident(head, index)
    if name is None:
        return None
    index = _skip_ws(head, index)
    array = False
    supported = True
    if index < len(head) and head[index] == "[":
        array = True
        close = _delimiter_close(head, index)
        if close is None:
            return None
        index = close + 1
        index = _skip_ws(head, index)
    if index != len(head):
        # Function declarators and other trailing forms are unsupported.
        supported = False
    return _Declarator(name, pointer, array, initializer, supported)


def _parse_declaration_list(
    text: str,
) -> Optional[Tuple[bool, str, List[_Declarator]]]:
    parsed = _parse_type_prefix(text)
    if parsed is None:
        return None
    is_struct, type_text, end = parsed
    rest = text[end:].strip()
    if not rest:
        return None
    pieces = _split_top_level(rest, ",")
    if pieces is None:
        return None
    declarators: List[_Declarator] = []
    for piece in pieces:
        declarator = _parse_declarator(piece)
        if declarator is None:
            return None
        declarators.append(declarator)
    if not declarators:
        return None
    return is_struct, type_text, declarators


def _typedef_kind(
    statement: str,
    walker: _ScopeWalker,
) -> Optional[Tuple[str, str, bool]]:
    text = statement.strip()
    if not text.startswith("typedef "):
        return None
    body = text[len("typedef ") :].strip()
    if "{" in body or "}" in body:
        return None
    parsed = _parse_declaration_list(body)
    if parsed is None:
        # typedef time_t alias;
        name_match = re.search(r"([A-Za-z_]\w*)\s*$", body)
        if not name_match:
            return None
        name = name_match.group(1)
        underlying = body[: name_match.start()]
        kind = "other"
        if _TIME_TOKEN_RE.search(underlying):
            kind = "time"
        else:
            for token in re.findall(r"[A-Za-z_]\w*", underlying):
                local = walker.visible_typedef(token)
                if local == "time" or token in walker.aliases or token in SCALAR_TIME_TYPES:
                    kind = "time" if local != "other" else "other"
                    break
                if local == "mixed":
                    kind = "mixed"
                    break
        pointer = "*" in underlying
        return name, kind, pointer
    _is_struct, type_text, declarators = parsed
    if len(declarators) != 1 or not declarators[0].supported:
        return None
    classified = _classify_type_name(
        type_text,
        is_struct=_is_struct,
        aliases=walker.aliases,
        local_typedefs=walker.local_typedef_map(),
        deferred_typedefs=walker.deferred_typedefs,
    )
    kind = "other"
    if classified is not None:
        kind = "mixed" if classified[1] or type_text in walker.ambiguous_aliases else "time"
    pointer = declarators[0].pointer or walker.typedef_is_pointer(type_text)
    return declarators[0].name, kind, pointer


def _record_declaration(
    walker: _ScopeWalker,
    statement: str,
) -> None:
    text = statement.strip()
    if not text or text.startswith("#"):
        return
    if text.startswith("return "):
        return
    typedef = _typedef_kind(text, walker)
    if typedef is not None:
        name, kind, pointer = typedef
        walker.record_typedef(name, kind, pointer=pointer)
        return
    text = _STORAGE_RE.sub("", text)
    control = _CONTROL_RE.match(text)
    if control and not text.startswith("for"):
        _record_control_declaration(walker, text)
        return
    if text.startswith("for"):
        return
    parsed = _parse_declaration_list(text)
    if parsed is None:
        prefix = _parse_type_prefix(text)
        if prefix is not None:
            rest = text[prefix[2] :].lstrip()
            # A call or parenthesized expression is not a declaration.
            if rest.startswith("("):
                return
        _shadow_unsupported_declaration(walker, text)
        return
    is_struct, type_text, declarators = parsed
    classified = _classify_type_name(
        type_text,
        is_struct=is_struct,
        aliases=walker.aliases,
        local_typedefs=walker.local_typedef_map(),
        deferred_typedefs=walker.deferred_typedefs,
    )
    local_kind = walker.visible_typedef(type_text)
    for declarator in declarators:
        if (
            classified is None
            or declarator.array
            or not declarator.supported
            or local_kind == "other"
        ):
            walker.declare(
                None,
                declarator.name,
                declared_type=type_text,
                pointer=declarator.pointer,
            )
            declared_ordinary = True
        else:
            declared_ordinary = False
            conditional = classified[1] or type_text in walker.ambiguous_aliases
            walker.declare(
                TimeEvidence(
                    name=declarator.name,
                    type_text=classified[0],
                    pointer=declarator.pointer
                    or walker.typedef_is_pointer(type_text),
                    conditional=conditional,
                    basis="declaration",
                    declared_type=classified[0],
                ),
                declarator.name,
            )
        if declarator.initializer:
            _apply_assignment(
                walker,
                f"{declarator.name} = {declarator.initializer}",
                declared_ordinary=declared_ordinary,
            )


def _shadow_unsupported_declaration(walker: _ScopeWalker, text: str) -> None:
    """Shadow names in a declaration-like statement that cannot be parsed."""
    parsed = _parse_type_prefix(text)
    if parsed is None:
        return
    _is_struct, _type_text, end = parsed
    rest = text[end:]
    if not rest.strip():
        return
    for match in re.finditer(r"\b([A-Za-z_]\w*)\b", rest):
        name = match.group(1)
        if name in _DECL_TYPE_WORDS or name in {"sizeof"}:
            continue
        walker.declare(None, name)
        break


def _compatible_assignment_destination(type_text: str) -> bool:
    """Return True for scalar destinations that can retain a ``time()`` value."""
    text = " ".join(type_text.split())
    if not text or _BOOL_TYPE_RE.search(text):
        return False
    if text in SCALAR_TIME_TYPES or text in {f"std::{name}" for name in SCALAR_TIME_TYPES}:
        return True
    return _COMPATIBLE_SCALAR_RE.match(text) is not None


def _compatible_scalar_cast(cast_text: str) -> bool:
    """Return True when a cast preserves a scalar time value."""
    inner = cast_text.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    inner = " ".join(inner.split())
    if not inner or "*" in inner or _BOOL_TYPE_RE.search(inner):
        return False
    inner = re.sub(r"\b(?:const|volatile)\b", " ", inner)
    inner = " ".join(inner.split())
    return _compatible_assignment_destination(inner)


def _alias_pointer_shape(name: str, aliases: Mapping[str, Sequence[str]]) -> bool:
    """Return True when retained alias definitions establish a pointer shape."""
    definitions = aliases.get(name) or ()
    if not definitions:
        return False
    shapes = {"pointer" if "*" in _definition_body(item) else "scalar" for item in definitions}
    # Mixed pointer evidence is not reliable enough to accept an address form.
    return "pointer" in shapes


def _complete_time_expression(rhs: str) -> bool:
    """Return True only when the whole RHS is a scalar ``time()`` value."""
    text = _strip_parens(rhs.strip())
    while True:
        cast = _CAST_RE.match(text)
        if not cast:
            break
        if not _compatible_scalar_cast(text[: cast.end()]):
            return False
        text = _strip_parens(text[cast.end() :])
    if _TIME_CALL_RE.match(text) is None:
        return False
    open_at = text.find("(")
    close = _delimiter_close(text, open_at)
    if close is None:
        return False
    return text[close + 1 :].strip() == ""


def _record_control_declaration(walker: _ScopeWalker, text: str) -> None:
    open_paren = text.find("(")
    if open_paren < 0:
        return
    close = _delimiter_close(text, open_paren)
    if close is None:
        return
    header = text[open_paren + 1 : close].strip()
    if header:
        _record_declaration(walker, header)


def _apply_assignment(
    walker: _ScopeWalker,
    statement: str,
    *,
    declared_ordinary: bool = False,
) -> None:
    text = statement.strip()
    match = _ASSIGN_RE.match(text)
    if not match:
        return
    name, rhs = match.group(1), match.group(2).strip()
    if _complete_time_expression(rhs):
        walker.assign_time(name)
        return
    if declared_ordinary or walker.visible_declaration(name) is not None:
        walker.invalidate_assignment(name)
    walker.note_possible_modification(text)


def _apply_statement(walker: _ScopeWalker, statement: str) -> Optional[str]:
    """Apply one statement. Return ``for`` when a loop scope was pushed."""
    text = statement.strip()
    if not text:
        return None
    if text.startswith("for"):
        open_paren = text.find("(")
        close = _delimiter_close(text, open_paren) if open_paren >= 0 else None
        walker.push()
        if close is not None:
            header = text[open_paren + 1 : close]
            init = _split_top_level(header, ";")
            if init:
                _record_declaration(walker, init[0])
                _apply_assignment(walker, init[0])
        return "for"
    _record_declaration(walker, text)
    _apply_assignment(walker, text)
    walker.note_possible_modification(text)
    return None


def _functions_for_line(
    functions: Sequence[object], line: int
) -> List[object]:
    found = []
    for func in functions:
        start = int(getattr(func, "start_line"))
        end = int(getattr(func, "end_line"))
        if start <= line <= end:
            found.append(func)
    return found


def _signature_text(masked_lines: Sequence[str], start_line: int) -> str:
    chunk: List[str] = []
    for line in masked_lines[start_line - 1 : start_line + 8]:
        chunk.append(line)
        if "{" in line:
            break
    text = " ".join(chunk)
    open_paren = text.find("(")
    close_paren = text.rfind(")", 0, text.find("{") if "{" in text else len(text))
    if open_paren < 0 or close_paren < open_paren:
        return ""
    return text[open_paren + 1 : close_paren]


def _branch_snapshot(walker: _ScopeWalker) -> Dict[str, object]:
    return {
        "decls": dict(walker.scopes[-1]),
        "typedefs": dict(walker.typedefs[-1]),
        "pointers": set(walker.pointer_typedefs[-1]),
    }


def _merge_conditional_declarations(
    walker: _ScopeWalker,
    branches: Sequence[Mapping[str, object]],
    *,
    complete: bool,
) -> None:
    """Restore only declaration evidence that every complete branch agrees on."""
    if not complete or len(branches) < 2:
        return
    names = set()
    typedef_names = set()
    for branch in branches:
        names.update(branch["decls"])  # type: ignore[arg-type]
        typedef_names.update(branch["typedefs"])  # type: ignore[arg-type]
    for name in names:
        evidences = [branch["decls"].get(name) for branch in branches]  # type: ignore[union-attr]
        if any(item is None for item in evidences):
            walker.declare(None, name)
            continue
        first = evidences[0]
        assert first is not None
        agreed = all(
            item is not None
            and item.basis == "declaration"
            and item.pointer == first.pointer
            and item.type_text == first.type_text
            and item.conditional == first.conditional
            for item in evidences
        )
        if agreed and first.basis == "declaration":
            walker.declare(first, name)
        else:
            walker.declare(
                None,
                name,
                declared_type=first.declared_type,
                pointer=first.pointer,
            )
    for name in typedef_names:
        kinds = [branch["typedefs"].get(name) for branch in branches]  # type: ignore[union-attr]
        pointers = [name in branch["pointers"] for branch in branches]  # type: ignore[operator]
        if any(kind is None for kind in kinds) or len(set(kinds)) != 1 or len(set(pointers)) != 1:
            walker.record_typedef(name, "other", pointer=False)
            continue
        walker.record_typedef(name, str(kinds[0]), pointer=bool(pointers[0]))


def _walk_function_calls(
    *,
    masked: str,
    source: str,
    functions: Sequence[object],
    calls: Sequence[ExternalCall],
    aliases: Mapping[str, Sequence[str]],
    ambiguous_aliases: Set[str],
) -> Dict[Tuple[int, int, str], Optional[TimeEvidence]]:
    """Resolve evidence for call-site names with one walk per function."""
    resolved: Dict[Tuple[int, int, str], Optional[TimeEvidence]] = {}
    calls_by_function: Dict[int, List[ExternalCall]] = {}
    function_by_id: Dict[int, object] = {}
    for call in calls:
        owners = _functions_for_line(functions, call.line)
        if len(owners) != 1:
            continue
        func = owners[0]
        key = id(func)
        function_by_id[key] = func
        calls_by_function.setdefault(key, []).append(call)

    walk_source = masked
    directive_lines = preprocessor_line_numbers(source)
    source_lines = source.splitlines()
    for key, func_calls in calls_by_function.items():
        func = function_by_id[key]
        start = int(getattr(func, "start_line"))
        end = int(getattr(func, "end_line"))
        walker = _ScopeWalker(aliases, ambiguous_aliases)
        function_text = "\n".join(masked.splitlines()[start - 1 : end])
        walker.deferred_typedefs = {
            match.group(1)
            for match in re.finditer(
                r"\btypedef\b[^;]{0,240}?\b([A-Za-z_]\w*)\s*;",
                function_text,
            )
        }
        signature = _signature_text(masked.splitlines(), start)
        if signature.strip() and signature.strip() != "void":
            params = _split_top_level(signature, ",")
            if params:
                for param in params:
                    _record_declaration(walker, param)

        ordered = sorted(func_calls, key=lambda item: (item.line, item.col_start))
        needed: Dict[Tuple[int, int], List[str]] = {}
        for call in ordered:
            classified = None
            if len(call.args) >= 3:
                classified = classify_data_argument(call.args[2])
            if classified is not None:
                needed.setdefault((call.line, call.col_start), []).append(classified[0])

        lines = walk_source.splitlines()
        # Include the prefix of the function through its end, but resolve
        # each call from the text that precedes that call.
        body_lines = lines[start - 1 : end]
        statement: List[str] = []
        paren_depth = 0
        init_depth = 0
        brace_depth = 0
        seen_func_brace = False
        pending_for = False
        text = "\n".join(body_lines)
        # Map absolute offsets in the joined body back to line/column.
        line_starts = [0]
        for body_line in body_lines[:-1]:
            line_starts.append(line_starts[-1] + len(body_line) + 1)

        snapshots_done: Set[Tuple[int, int]] = set()
        call_offsets: Dict[int, List[ExternalCall]] = {}
        for call in ordered:
            line_index = call.line - start
            if 0 <= line_index < len(line_starts):
                call_offsets.setdefault(
                    line_starts[line_index] + call.col_start, []
                ).append(call)

        def snapshot_at(offset: int) -> None:
            for call in call_offsets.get(offset, []):
                marker = (call.line, call.col_start)
                if marker in snapshots_done:
                    continue
                for name in needed.get(marker, []):
                    resolved[(call.line, call.col_start, name)] = walker.lookup(name)
                snapshots_done.add(marker)

        offset = 0
        line_index = 0
        conditional_modified: List[Set[str]] = []
        conditional_branches: List[Dict[str, object]] = []
        brace_regions: List[bool] = []
        pending_control = False
        while offset < len(text):
            snapshot_at(offset)
            while (
                line_index + 1 < len(line_starts)
                and line_starts[line_index + 1] <= offset
            ):
                line_index += 1
            line_no = start + line_index
            at_line_start = offset == 0 or text[offset - 1] == "\n"
            if at_line_start and line_no in directive_lines:
                raw = source_lines[line_no - 1] if line_no - 1 < len(source_lines) else ""
                directive = _DIRECTIVE_RE.match(raw)
                if directive:
                    kind = directive.group(1)
                    if kind in {"if", "ifdef", "ifndef"}:
                        walker.begin_uncertain_region()
                        walker.push()
                        conditional_modified.append(set())
                        conditional_branches.append(
                            {"branches": [], "complete": False}
                        )
                    elif kind in {"else", "elif"} and conditional_modified:
                        conditional_branches[-1]["branches"].append(  # type: ignore[union-attr]
                            _branch_snapshot(walker)
                        )
                        if kind == "else":
                            conditional_branches[-1]["complete"] = True
                        walker.pop()
                        conditional_modified[-1].update(
                            walker.modified_frames[-1] if walker.modified_frames else set()
                        )
                        walker.end_uncertain_region(discard_changed=False)
                        walker.begin_uncertain_region()
                        walker.push()
                    elif kind == "endif" and conditional_modified:
                        conditional_branches[-1]["branches"].append(  # type: ignore[union-attr]
                            _branch_snapshot(walker)
                        )
                        walker.pop()
                        conditional_modified[-1].update(
                            walker.modified_frames[-1] if walker.modified_frames else set()
                        )
                        walker.end_uncertain_region(discard_changed=False)
                        changed = conditional_modified.pop()
                        frame = conditional_branches.pop()
                        _merge_conditional_declarations(
                            walker,
                            frame["branches"],  # type: ignore[arg-type]
                            complete=bool(frame["complete"]),
                        )
                        for name in changed:
                            walker.invalidate_assignment(name)
                newline = text.find("\n", offset)
                offset = len(text) if newline < 0 else newline + 1
                statement = []
                continue
            ch = text[offset]
            if ch == "(":
                paren_depth += 1
                statement.append(ch)
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
                statement.append(ch)
                pending = "".join(statement).lstrip()
                if (
                    paren_depth == 0
                    and pending.startswith("for")
                    and pending.endswith(")")
                    and not pending_for
                ):
                    look = offset + 1
                    while look < len(text) and text[look] in " \t\r\n":
                        look += 1
                    if look < len(text) and text[look] != "{":
                        _apply_statement(walker, pending)
                        walker.begin_uncertain_region()
                        pending_for = True
                        statement = []
            elif ch == "{":
                if not seen_func_brace:
                    seen_func_brace = True
                    brace_depth = 1
                    statement = []
                elif (
                    init_depth
                    or (
                        statement
                        and "=" in "".join(statement)
                        and paren_depth == 0
                        and not "".join(statement).lstrip().startswith("for")
                    )
                ):
                    init_depth += 1
                    statement.append(ch)
                elif paren_depth == 0:
                    pending = "".join(statement).lstrip()
                    opens_region = pending_control or pending.startswith(
                        ("if", "while", "switch", "else", "for", "do")
                    )
                    if pending.startswith("for"):
                        _apply_statement(walker, pending)
                        pending_for = True
                        statement = []
                    elif statement:
                        _apply_statement(walker, "".join(statement))
                        statement = []
                    if pending_for:
                        pending_for = False
                        walker.begin_uncertain_region()
                        brace_regions.append(True)
                    else:
                        walker.push()
                        if opens_region:
                            walker.begin_uncertain_region()
                        brace_regions.append(opens_region)
                    pending_control = False
                    brace_depth += 1
                else:
                    statement.append(ch)
            elif ch == "}":
                if init_depth:
                    init_depth -= 1
                    statement.append(ch)
                elif paren_depth == 0 and seen_func_brace:
                    if statement:
                        _apply_statement(walker, "".join(statement))
                        statement = []
                    if brace_depth > 1:
                        closed_region = brace_regions.pop() if brace_regions else False
                        walker.pop()
                        if closed_region:
                            walker.end_uncertain_region(discard_changed=True)
                    brace_depth = max(0, brace_depth - 1)
                else:
                    statement.append(ch)
            elif ch == ";" and paren_depth == 0 and init_depth == 0:
                applied = "".join(statement).lstrip()
                kind = _apply_statement(walker, applied)
                statement = []
                if applied.startswith(("if", "while", "switch", "else", "do")):
                    pending_control = True
                if kind == "for":
                    pending_for = True
                elif pending_for:
                    walker.end_uncertain_region(discard_changed=True)
                    walker.pop()
                    pending_for = False
            else:
                statement.append(ch)
            offset += 1
        # Any call not reached is left unresolved.
        for call in ordered:
            for name in needed.get((call.line, call.col_start), []):
                resolved.setdefault((call.line, call.col_start, name), None)
    return resolved


def _strip_parens(expr: str) -> str:
    text = expr.strip()
    while text.startswith("(") and text.endswith(")"):
        inner = text[1:-1].strip()
        depth = 0
        wrapped = True
        for idx, ch in enumerate(text):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx != len(text) - 1:
                    wrapped = False
                    break
        if not wrapped:
            break
        text = inner
    return text


def classify_data_argument(arg: str) -> Optional[Tuple[str, str]]:
    """Return ``(identifier, form)`` for a supported data argument.

    Forms: ``address``, ``scalar``, ``pointer``. Unsupported or null
    expressions return None.
    """
    text = _strip_parens(arg)
    if not text or _NULL_RE.match(text) or _INT_RE.match(text):
        return None
    cast = _CAST_RE.match(text)
    if cast:
        text = _strip_parens(text[cast.end() :])
        if not text or _NULL_RE.match(text) or _INT_RE.match(text):
            return None
    if text.startswith("&"):
        name = text[1:].strip()
        name = _strip_parens(name)
        if _IDENT_RE.match(name):
            return name, "address"
        return None
    if _IDENT_RE.match(text):
        return text, "identifier"
    return None


def sanitize_request(request: str) -> Optional[str]:
    """Return a simple request identifier, or None for complex expressions."""
    text = request.strip()
    if _REQUEST_IDENT_RE.match(text):
        return text
    return None


def _describe(hit_symbol: str, evidence: TimeEvidence, request: Optional[str]) -> str:
    parts = [REVIEW_REASON]
    parts.append(f" Interface: ioctl. Symbol: {_clip(hit_symbol)}.")
    if evidence.basis == "assignment":
        declared = _clip(evidence.declared_type or "unavailable")
        parts.append(
            " Evidence basis: assignment from time(). "
            f"Declared type: {declared}."
        )
    else:
        parts.append(
            " Evidence basis: declaration. "
            f"Type evidence: {_clip(evidence.type_text)}."
        )
    if request:
        parts.append(f" Request: {_clip(request)}.")
    qualifier = CONDITIONAL_QUALIFIER if evidence.conditional else ""
    text = "".join(parts) + qualifier
    if len(text) <= _MAX_DESC:
        return text
    reserved = len(REVIEW_REASON) + len(qualifier)
    budget = max(0, _MAX_DESC - reserved)
    middle = "".join(parts)[len(REVIEW_REASON) :]
    if len(middle) > budget:
        middle = middle[: max(0, budget - 3)] + "..."
    return REVIEW_REASON + middle + qualifier


def analyze_external_interface_source(
    source: str,
    *,
    aliases: Mapping[str, Sequence[str]],
) -> List[ExternalInterfaceHit]:
    """Return qualifying ``ioctl`` hits for one translation unit."""
    signature = EXTERNAL_INTERFACE_SIGNATURES.get("ioctl")
    if (
        signature is None
        or "ioctl" not in SUPPORTED_EXTERNAL_INTERFACE_DISPATCH
        or signature.get("data_arg") != 2
    ):
        return []
    # Literal absence is a correctness-preserving rejection before masking.
    if "ioctl" not in source:
        return []
    masked = mask_source(source)
    if not file_may_contain_ioctl(masked):
        return []
    try:
        functions = scan_functions(source, masked=masked)
    except Exception:
        functions = []
    ambiguous = ambiguous_alias_names(aliases, masked)
    calls = find_ioctl_calls(source, masked)
    evidence_map = _walk_function_calls(
        masked=masked,
        source=source,
        functions=functions,
        calls=calls,
        aliases=aliases,
        ambiguous_aliases=ambiguous,
    )
    hits: List[ExternalInterfaceHit] = []
    data_arg = int(signature["data_arg"])
    for call in calls:
        if len(call.args) <= data_arg:
            continue
        classified = classify_data_argument(call.args[data_arg])
        if classified is None:
            continue
        name, form = classified
        evidence = evidence_map.get((call.line, call.col_start, name))
        if evidence is None:
            continue
        if form == "address" and evidence.pointer:
            continue
        request = sanitize_request(call.args[1])
        reasoning = _describe(name, evidence, request)
        hits.append(
            ExternalInterfaceHit(
                call=call,
                symbol=name,
                evidence=evidence,
                request=request,
                reasoning=reasoning,
                description=reasoning,
            )
        )
    return hits


def catalog_time_type_names() -> Set[str]:
    """Return established scalar and structure type names."""
    return set(SCALAR_TIME_TYPES) | {f"struct {name}" for name in STRUCT_TIME_TYPES}
