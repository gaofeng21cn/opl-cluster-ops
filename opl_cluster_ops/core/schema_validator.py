"""Zero-dependency JSON Schema 2020-12 subset validator for OPL contracts."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

CONTRACTS_DIR = Path(__file__).resolve().parent.parent.parent / "contracts"
SCHEMAS_DIR = CONTRACTS_DIR / "schemas"


class SchemaValidationError(ValueError):
    """Raised when a JSON document fails contract schema validation."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def load_contract_schema(schema_name: str) -> Dict[str, Any]:
    filename = schema_name if schema_name.endswith(".schema.json") else f"{schema_name}.schema.json"
    path = SCHEMAS_DIR / filename
    if not path.is_file():
        raise FileNotFoundError(f"Contract schema not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def _resolve_ref(root_schema: Mapping[str, Any], ref: str) -> Mapping[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported external $ref: {ref}")
    cur: Any = root_schema
    for part in ref[2:].split("/"):
        cur = cur[part]
    if not isinstance(cur, Mapping):
        raise ValueError(f"Invalid $ref target {ref}")
    return cur


def _validate_node(
    instance: Any,
    schema: Mapping[str, Any],
    root_schema: Mapping[str, Any],
    pointer: str,
    errors: List[str],
) -> None:
    if "$ref" in schema:
        target = _resolve_ref(root_schema, str(schema["$ref"]))
        _validate_node(instance, target, root_schema, pointer, errors)
        return

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{pointer}: expected const {schema['const']!r}, got {instance!r}")
        return

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{pointer}: value {instance!r} not in enum {schema['enum']!r}")
        return

    if "type" in schema:
        raw_t = schema["type"]
        allowed_types = [raw_t] if isinstance(raw_t, str) else list(raw_t)
        if not any(_matches_type(instance, t) for t in allowed_types):
            errors.append(f"{pointer}: expected type {allowed_types!r}, got {type(instance).__name__}")
            return

    if "anyOf" in schema:
        branch_ok = False
        for branch in schema["anyOf"]:
            sub_errors: List[str] = []
            _validate_node(instance, branch, root_schema, pointer, sub_errors)
            if not sub_errors:
                branch_ok = True
                break
        if not branch_ok:
            errors.append(f"{pointer}: did not satisfy anyOf constraint")

    if "not" in schema:
        neg_errors: List[str] = []
        _validate_node(instance, schema["not"], root_schema, pointer, neg_errors)
        if not neg_errors:
            errors.append(f"{pointer}: matched forbidden 'not' schema constraint")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < int(schema["minLength"]):
            errors.append(f"{pointer}: string length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and re.search(str(schema["pattern"]), instance) is None:
            errors.append(f"{pointer}: string {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < float(schema["minimum"]):
            errors.append(f"{pointer}: number {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > float(schema["maximum"]):
            errors.append(f"{pointer}: number {instance} > maximum {schema['maximum']}")

    if isinstance(instance, dict):
        for req_key in schema.get("required", ()):
            if req_key not in instance:
                errors.append(f"{pointer}: missing required property {req_key!r}")
        props = schema.get("properties", {})
        if isinstance(props, Mapping):
            for key, sub_schema in props.items():
                if key in instance and isinstance(sub_schema, Mapping):
                    _validate_node(instance[key], sub_schema, root_schema, f"{pointer}/{key}", errors)

    if isinstance(instance, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, elem in enumerate(instance):
                _validate_node(elem, item_schema, root_schema, f"{pointer}[{idx}]", errors)


def validate_json_schema(
    instance: Any,
    schema: Optional[Mapping[str, Any]] = None,
    *,
    schema_name: Optional[str] = None,
    raise_on_error: bool = True,
) -> List[str]:
    resolved_schema = dict(schema) if schema is not None else load_contract_schema(str(schema_name))
    errors: List[str] = []
    _validate_node(instance, resolved_schema, resolved_schema, "$", errors)
    if errors and raise_on_error:
        raise SchemaValidationError(errors)
    return errors
