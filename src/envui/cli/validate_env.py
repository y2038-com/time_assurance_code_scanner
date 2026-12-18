# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Any, Tuple, Optional

from tacs.core.env_config_validation import (
    bound_environment_config_errors,
    collect_environment_config_errors,
    load_environment_schema,
    requires_mitigation,
)
from tacs.core.env_capabilities import capability_of

try:
    import jsonschema
except ImportError:
    jsonschema = None


class EnvironmentValidator:
    """Validates environment configuration against JSON schema and business rules."""
    
    def __init__(self, schema_path: str | None = None):
        """
        Initialize the validator.

        Args:
            schema_path: Path to the JSON schema file (defaults to package schema)
        """
        if schema_path is None:
            pkg_schema = Path(__file__).resolve().parent.parent / "schemas" / "environment.schema.json"
            schema_path = str(
                pkg_schema if pkg_schema.exists() else Path("envui/schemas/environment.schema.json")
            )
        self.schema_path = Path(schema_path) if schema_path else None
        self.schema = self._load_schema()
    
    def _load_schema(self) -> Dict[str, Any]:
        """Load the JSON schema from an explicit path or the installed package."""
        if self.schema_path is not None:
            with open(self.schema_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        return load_environment_schema()
    
    def validate(self, config: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Validate configuration against schema and business rules.
        
        Args:
            config: Configuration dictionary to validate
            
        Returns:
            Tuple of (is_valid, list_of_errors)
        """
        # Shared scanner validation covers the published schema and the
        # semantic rules that schema-only checks cannot express, including
        # mitigation requirements that do not depend on scenario_hint and
        # hints that contradict the ABI fields.
        errors = collect_environment_config_errors(config)
        # Keep the established envui business-rule diagnostics. Schema messages
        # already reject the same structural failures, and these messages name
        # the replacement a caller should use.
        if isinstance(config, dict):
            for error in self._validate_business_rules(config):
                if error not in errors:
                    errors.append(error)
        if self.schema_path is not None and jsonschema is not None and isinstance(config, dict):
            # An explicit schema path is a test or tooling override. Re-check
            # structure against that file, then keep the shared semantic errors.
            # Do not repeat jsonschema's message: it can echo the supplied value.
            try:
                jsonschema.validate(config, self.schema)
            except jsonschema.ValidationError as e:
                field = ".".join(str(part) for part in e.absolute_path) or "configuration"
                message = f"Schema validation error: {field} failed the {e.validator} constraint"
                if message not in errors:
                    errors.append(message)
        # Bound the combined shared and retained diagnostics with the same
        # policy used by the scanner.
        bounded = bound_environment_config_errors(errors)
        return len(errors) == 0, bounded
    
    def _validate_business_rules(self, config: Dict[str, Any]) -> List[str]:
        """Validate additional business rules not covered by JSON schema."""
        errors = []
        
        # Rule 1: d_time_bits_supported vs d_time_bits_setting. Read as a tri-state:
        # a truth test would hold an unknown config to the rule for a known-absent
        # one, and demand it say 'not_available'.
        d_time_bits_supported = capability_of(config, 'd_time_bits_supported')
        d_time_bits_setting = config.get('d_time_bits_setting', '')
        
        if d_time_bits_supported is False and d_time_bits_setting != 'not_available':
            errors.append("If d_time_bits_supported=false, d_time_bits_setting must be 'not_available'")
        
        if d_time_bits_supported is True and d_time_bits_setting == 'not_available':
            errors.append("If d_time_bits_supported=true, d_time_bits_setting cannot be 'not_available'")
        
        if d_time_bits_supported is None and d_time_bits_setting == 'not_available':
            errors.append("If d_time_bits_supported is unknown, d_time_bits_setting cannot be 'not_available'; use 'unknown'")
        
        # Rule 2: c_library="other" requires a nonblank description. A missing,
        # null, or non-string value is a validation error, not a strip() crash.
        c_library = config.get('c_library', '')
        c_library_other_text = config.get('c_library_other_text', '')
        
        if c_library == 'other' and (
            not isinstance(c_library_other_text, str) or not c_library_other_text.strip()
        ):
            errors.append("If c_library='other', c_library_other_text must be non-empty")
        
        # Rule 3: mitigation follows the ABI facts, not the optional hint.
        mitigation_path = config.get('mitigation_path')
        
        if requires_mitigation(config) and mitigation_path not in (
            'upgrade_env',
            'stay_and_patch',
        ):
            errors.append(
                "mitigation_path is required for ILP32 with signed 32-bit time_t "
                "when time64 availability is false or unknown"
            )
        
        # Rule 4: toolchain_flags pattern validation. Malformed input is what this
        # method exists to report, so a non-list value or a non-string entry
        # becomes an error rather than a TypeError out of iteration or re.match.
        toolchain_flags = config.get('toolchain_flags', [])
        flag_pattern = r'^(-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(=.+)?|-[DU][A-Za-z0-9_]+(=.+)?)$'
        
        import re
        if not isinstance(toolchain_flags, list):
            errors.append(
                f"toolchain_flags must be a list, found {type(toolchain_flags).__name__}"
            )
        else:
            for flag in toolchain_flags:
                if not isinstance(flag, str):
                    errors.append(
                        "Invalid toolchain flag: must be a string, "
                        f"found {type(flag).__name__}"
                    )
                elif not re.match(flag_pattern, flag):
                    errors.append(
                        "Invalid toolchain flag format. "
                        f"Must match pattern: {flag_pattern}"
                    )
        
        return errors
    
    def normalize_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize configuration by removing empty optional fields.
        
        Args:
            config: Configuration dictionary to normalize
            
        Returns:
            Normalized configuration dictionary
        """
        normalized = config.copy()
        
        # Remove empty optional string fields
        optional_string_fields = ['os_or_rtos', 'c_library_other_text', 'notes']
        for field in optional_string_fields:
            value = normalized.get(field)
            if field in normalized and isinstance(value, str) and not value.strip():
                del normalized[field]
        
        # Remove empty toolchain_flags array
        if 'toolchain_flags' in normalized and not normalized['toolchain_flags']:
            del normalized['toolchain_flags']
        
        return normalized
