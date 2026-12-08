#!/usr/bin/env python3
"""Deterministic zero-dependency polyglot SDK type generator + drift guard.

Reads the authoritative OpenAPI 3.1.0 + JSON Schema specification exported by
`kata-client` (`sdk/schema/kata-api.openapi.json`) and generates strongly-typed
models for:

  - TypeScript (`sdk/typescript/src/types.ts`)
  - Python 3.10+ (`sdk/python/kata_sdk/types.py`)

Usage:
    python3 -B scripts/generate-sdks.py            # write generated files
    python3 -B scripts/generate-sdks.py --check    # verify zero byte-for-byte drift
"""

from __future__ import annotations

import argparse
import difflib
import json
import keyword
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_REL = Path("sdk/schema/kata-api.openapi.json")
TS_OUT_REL = Path("sdk/typescript/src/types.ts")
PY_OUT_REL = Path("sdk/python/kata_sdk/types.py")


def _pascal_case(raw: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", raw) if p]
    return "".join(p[0].upper() + p[1:] for p in parts)


def _snake_case(raw: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", raw)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _py_field_name(wire_key: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9_]", "_", wire_key)
    if keyword.iskeyword(ident):
        return f"{ident}_"
    return ident


def _ref_name(ref: str) -> str:
    prefix = "#/components/schemas/"
    if not ref.startswith(prefix):
        raise ValueError(f"unsupported $ref target {ref!r}")
    return ref[len(prefix) :]


def _unwrap_single_all_of(schema: Any) -> Any:
    if isinstance(schema, dict) and "allOf" in schema:
        branches = schema["allOf"]
        if isinstance(branches, list) and len(branches) == 1:
            merged = dict(branches[0]) if isinstance(branches[0], dict) else branches[0]
            if isinstance(merged, dict) and "description" in schema and "description" not in merged:
                merged["description"] = schema["description"]
            return merged
    return schema


def _split_nullable(schema: Any) -> tuple[Any, bool]:
    """Return `(non_null_schema, is_nullable)`."""
    schema = _unwrap_single_all_of(schema)
    if not isinstance(schema, dict):
        return schema, False

    if schema.get("nullable") is True:
        clone = dict(schema)
        clone.pop("nullable", None)
        return clone, True

    t = schema.get("type")
    if isinstance(t, list) and "null" in t:
        non_null = [item for item in t if item != "null"]
        clone = dict(schema)
        if len(non_null) == 1:
            clone["type"] = non_null[0]
        else:
            clone["type"] = non_null
        return clone, True

    for key in ("anyOf", "oneOf"):
        branches = schema.get(key)
        if isinstance(branches, list) and any(
            isinstance(b, dict) and b.get("type") == "null" for b in branches
        ):
            non_null_branches = [
                b for b in branches if not (isinstance(b, dict) and b.get("type") == "null")
            ]
            if len(non_null_branches) == 1:
                inner = _unwrap_single_all_of(non_null_branches[0])
                if isinstance(inner, dict) and "description" in schema and "description" not in inner:
                    inner = dict(inner)
                    inner["description"] = schema["description"]
                return inner, True
            clone = dict(schema)
            clone[key] = non_null_branches
            return clone, True

    return schema, False


def _extract_string_enum(schema: Any) -> list[str] | None:
    """Return literal string values when `schema` is a string enum (direct or `oneOf` of doc-annotated branches)."""
    if not isinstance(schema, dict):
        return None
    if schema.get("type") == "string" and isinstance(schema.get("enum"), list):
        if all(isinstance(v, str) for v in schema["enum"]):
            return list(schema["enum"])
    branches = schema.get("oneOf")
    if isinstance(branches, list) and branches:
        vals: list[str] = []
        for branch in branches:
            if not isinstance(branch, dict):
                return None
            if branch.get("type") == "string" and isinstance(branch.get("enum"), list) and len(branch["enum"]) == 1 and isinstance(branch["enum"][0], str):
                vals.append(branch["enum"][0])
            elif isinstance(branch.get("const"), str):
                vals.append(branch["const"])
            else:
                return None
        return vals
    return None


def _detect_discriminated_union(schema: dict[str, Any]) -> tuple[str, list[tuple[str, dict[str, Any]]]] | None:
    """Detect a `oneOf` tagged union where every branch is an object with a single-value tag."""
    branches = schema.get("oneOf")
    if not isinstance(branches, list) or not branches:
        return None
    if not all(isinstance(b, dict) and b.get("type") == "object" for b in branches):
        return None

    # Find a property present on every branch with a single-string `enum` (or `const`).
    candidate_tags: set[str] | None = None
    for branch in branches:
        props = branch.get("properties", {})
        branch_tags = {
            k
            for k, v in props.items()
            if isinstance(v, dict)
            and (
                (isinstance(v.get("enum"), list) and len(v["enum"]) == 1 and isinstance(v["enum"][0], str))
                or isinstance(v.get("const"), str)
            )
        }
        candidate_tags = branch_tags if candidate_tags is None else (candidate_tags & branch_tags)

    if not candidate_tags:
        return None
    tag_field = sorted(candidate_tags)[0]

    variants: list[tuple[str, dict[str, Any]]] = []
    for branch in branches:
        tag_prop = branch["properties"][tag_field]
        tag_val = tag_prop["const"] if "const" in tag_prop else tag_prop["enum"][0]
        variants.append((tag_val, branch))
    return tag_field, variants


# ---------------------------------------------------------------------------
# TypeScript emitter
# ---------------------------------------------------------------------------


def _ts_doc(description: str | None, indent: str = "") -> list[str]:
    if not description:
        return []
    lines = [line.strip() for line in description.strip().splitlines()]
    if len(lines) == 1:
        return [f"{indent}/** {lines[0]} */"]
    out = [f"{indent}/**"]
    for line in lines:
        out.append(f"{indent} * {line}" if line else f"{indent} *")
    out.append(f"{indent} */")
    return out


def _ts_type(schema: Any, indent: str = "") -> str:
    inner, nullable = _split_nullable(schema)
    base = _ts_type_non_null(inner, indent)
    if nullable:
        if " | " in base and not base.startswith("("):
            return f"({base}) | null"
        return f"{base} | null"
    return base


def _ts_type_non_null(schema: Any, indent: str = "") -> str:
    if schema is True or schema == {}:
        return "unknown"
    if schema is False:
        return "never"
    if not isinstance(schema, dict):
        return "unknown"

    if "$ref" in schema:
        return _ref_name(schema["$ref"])

    if "const" in schema:
        return json.dumps(schema["const"])

    enum_vals = _extract_string_enum(schema)
    if enum_vals is not None:
        return " | ".join(json.dumps(v) for v in enum_vals)

    if "enum" in schema and isinstance(schema["enum"], list):
        return " | ".join(json.dumps(v) for v in schema["enum"])

    if "oneOf" in schema or "anyOf" in schema:
        key = "oneOf" if "oneOf" in schema else "anyOf"
        branches = [_ts_type(b, indent) for b in schema[key]]
        return " | ".join(branches)

    t = schema.get("type")
    if t == "string":
        return "string"
    if t in ("integer", "number"):
        return "number"
    if t == "boolean":
        return "boolean"
    if t == "null":
        return "null"
    if t == "array":
        items = schema.get("items")
        if isinstance(items, list):
            parts = [_ts_type(it, indent) for it in items]
            return f"[{', '.join(parts)}]"
        if items is not None:
            elem = _ts_type(items, indent)
            if " | " in elem:
                return f"Array<{elem}>"
            return f"{elem}[]"
        return "unknown[]"
    if t == "object":
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            required = set(schema.get("required", []))
            field_indent = indent + "  "
            lines = ["{"]
            for key in sorted(props.keys()):
                prop_schema = props[key]
                if isinstance(prop_schema, dict):
                    lines.extend(_ts_doc(prop_schema.get("description"), field_indent))
                opt = "" if key in required else "?"
                prop_ty = _ts_type(prop_schema, field_indent)
                prop_key = key if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", key) else json.dumps(key)
                lines.append(f"{field_indent}{prop_key}{opt}: {prop_ty};")
            lines.append(f"{indent}}}")
            return "\n".join(lines)
        addl = schema.get("additionalProperties")
        if addl is not None and addl is not False:
            val_ty = _ts_type(addl, indent)
            return f"Record<string, {val_ty}>"
        return "Record<string, unknown>"

    return "unknown"


def generate_typescript(doc: dict[str, Any]) -> str:
    openapi_version = doc["openapi"]
    info = doc["info"]
    api_version = info["version"]
    schema_version = info["x-kata-schema-version"]
    schemas: dict[str, Any] = doc["components"]["schemas"]

    out: list[str] = [
        "/**",
        " * GENERATED FILE — DO NOT EDIT BY HAND.",
        " *",
        " * Source of truth: `sdk/schema/kata-api.openapi.json` (exported by `kata-client`).",
        " * Regenerate via:  `python3 -B scripts/generate-sdks.py`",
        " * Verify parity:   `python3 -B scripts/generate-sdks.py --check`",
        " */",
        "",
        f"export const OPENAPI_VERSION = {json.dumps(openapi_version)} as const;",
        f"export const KATA_API_VERSION = {json.dumps(api_version)} as const;",
        f"export const KATA_API_SCHEMA_VERSION = {schema_version} as const;",
        "",
    ]

    for name in sorted(schemas.keys()):
        schema = schemas[name]
        if isinstance(schema, dict):
            out.extend(_ts_doc(schema.get("description")))

        enum_vals = _extract_string_enum(schema)
        if enum_vals is not None:
            out.append(f"export type {name} =")
            for idx, val in enumerate(enum_vals):
                sep = ";" if idx == len(enum_vals) - 1 else ""
                out.append(f"  | {json.dumps(val)}{sep}")
            out.append("")
            continue

        if isinstance(schema, dict) and _detect_discriminated_union(schema) is not None:
            _, variants = _detect_discriminated_union(schema)  # type: ignore[misc]
            out.append(f"export type {name} =")
            for idx, (_, branch) in enumerate(variants):
                rendered = _ts_type_non_null(branch, "  ")
                branch_lines = rendered.splitlines()
                suffix = ";" if idx == len(variants) - 1 else ""
                if len(branch_lines) == 1:
                    out.append(f"  | {branch_lines[0]}{suffix}")
                else:
                    out.append(f"  | {branch_lines[0]}")
                    for mid in branch_lines[1:-1]:
                        out.append(mid)
                    out.append(f"{branch_lines[-1]}{suffix}")
            out.append("")
            continue

        if isinstance(schema, dict) and schema.get("type") == "object" and isinstance(schema.get("properties"), dict):
            props = schema["properties"]
            required = set(schema.get("required", []))
            out.append(f"export interface {name} {{")
            for key in sorted(props.keys()):
                prop_schema = props[key]
                if isinstance(prop_schema, dict):
                    out.extend(_ts_doc(prop_schema.get("description"), "  "))
                opt = "" if key in required else "?"
                prop_ty = _ts_type(prop_schema, "  ")
                prop_key = key if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", key) else json.dumps(key)
                out.append(f"  {prop_key}{opt}: {prop_ty};")
            out.append("}")
            out.append("")
            continue

        ts_ty = _ts_type(schema)
        out.append(f"export type {name} = {ts_ty};")
        out.append("")

    rendered = "\n".join(out)
    if "Literal[" in rendered:
        raise ValueError("generated TypeScript must not contain Python Literal[...] syntax")
    return rendered


# ---------------------------------------------------------------------------
# Python 3.10+ emitter (`@dataclass(frozen=True)` + `Literal` + unions)
# ---------------------------------------------------------------------------


def _py_type(schema: Any, schema_kinds: dict[str, str]) -> str:
    inner, nullable = _split_nullable(schema)
    base = _py_type_non_null(inner, schema_kinds)
    if nullable and base != "Any":
        return f"{base} | None"
    return base


def _py_type_non_null(schema: Any, schema_kinds: dict[str, str]) -> str:
    if schema is True or schema == {}:
        return "Any"
    if not isinstance(schema, dict):
        return "Any"

    if "$ref" in schema:
        return _ref_name(schema["$ref"])

    if "const" in schema:
        return f"Literal[{json.dumps(schema['const'])}]"

    enum_vals = _extract_string_enum(schema)
    if enum_vals is not None:
        vals = ", ".join(json.dumps(v) for v in enum_vals)
        return f"Literal[{vals}]"

    if "enum" in schema and isinstance(schema["enum"], list):
        vals = ", ".join(json.dumps(v) for v in schema["enum"])
        return f"Literal[{vals}]"

    t = schema.get("type")
    if t == "string":
        return "str"
    if t == "integer":
        return "int"
    if t == "number":
        return "float"
    if t == "boolean":
        return "bool"
    if t == "null":
        return "None"
    if t == "array":
        items = schema.get("items")
        if isinstance(items, list):
            parts = [_py_type(it, schema_kinds) for it in items]
            return f"tuple[{', '.join(parts)}]"
        if items is not None:
            return f"list[{_py_type(items, schema_kinds)}]"
        return "list[Any]"
    if t == "object":
        addl = schema.get("additionalProperties")
        if addl is not None and addl is not False:
            return f"dict[str, {_py_type(addl, schema_kinds)}]"
        return "dict[str, Any]"

    return "Any"


def _py_decode_expr(expr: str, schema: Any, schema_kinds: dict[str, str]) -> str:
    inner, nullable = _split_nullable(schema)
    decoded = _py_decode_non_null(expr, inner, schema_kinds)
    if nullable and decoded != expr:
        return f"(None if {expr} is None else {decoded})"
    return decoded


def _py_decode_non_null(expr: str, schema: Any, schema_kinds: dict[str, str]) -> str:
    if not isinstance(schema, dict):
        return expr
    if "$ref" in schema:
        target = _ref_name(schema["$ref"])
        kind = schema_kinds.get(target)
        if kind == "struct":
            return f"{target}.from_dict({expr})"
        if kind == "union":
            return f"parse_{_snake_case(target)}({expr})"
        return expr
    t = schema.get("type")
    if t == "array":
        items = schema.get("items")
        if isinstance(items, list):
            parts = [
                _py_decode_expr(f"{expr}[{idx}]", it, schema_kinds)
                for idx, it in enumerate(items)
            ]
            return f"({', '.join(parts)},)" if len(parts) == 1 else f"({', '.join(parts)})"
        if items is not None:
            elem_decode = _py_decode_expr("_item", items, schema_kinds)
            if elem_decode == "_item":
                return f"list({expr})"
            return f"[{elem_decode} for _item in {expr}]"
    if t == "object":
        addl = schema.get("additionalProperties")
        if addl is not None and addl is not False:
            val_decode = _py_decode_expr("_val", addl, schema_kinds)
            if val_decode == "_val":
                return f"dict({expr})"
            return f"{{_k: {val_decode} for _k, _val in {expr}.items()}}"
        return f"dict({expr})"
    return expr


def _py_encode_expr(expr: str, schema: Any, schema_kinds: dict[str, str]) -> str:
    inner, nullable = _split_nullable(schema)
    encoded = _py_encode_non_null(expr, inner, schema_kinds)
    if nullable and encoded != expr:
        return f"(None if {expr} is None else {encoded})"
    return encoded


def _py_encode_non_null(expr: str, schema: Any, schema_kinds: dict[str, str]) -> str:
    if not isinstance(schema, dict):
        return expr
    if "$ref" in schema:
        target = _ref_name(schema["$ref"])
        kind = schema_kinds.get(target)
        if kind in ("struct", "union"):
            return f"{expr}.to_dict()"
        return expr
    t = schema.get("type")
    if t == "array":
        items = schema.get("items")
        if isinstance(items, list):
            parts = [
                _py_encode_expr(f"{expr}[{idx}]", it, schema_kinds)
                for idx, it in enumerate(items)
            ]
            return f"[{', '.join(parts)}]"
        if items is not None:
            elem_enc = _py_encode_expr("_item", items, schema_kinds)
            if elem_enc == "_item":
                return f"list({expr})"
            return f"[{elem_enc} for _item in {expr}]"
    if t == "object":
        addl = schema.get("additionalProperties")
        if addl is not None and addl is not False:
            val_enc = _py_encode_expr("_val", addl, schema_kinds)
            if val_enc == "_val":
                return f"dict({expr})"
            return f"{{_k: {val_enc} for _k, _val in {expr}.items()}}"
        return f"dict({expr})"
    return expr


def _py_optional_default(prop_schema: Any, py_ty: str) -> tuple[str, str]:
    """Return `(final_annotation, default_clause)` for a non-required property."""
    inner, nullable = _split_nullable(prop_schema)
    if isinstance(prop_schema, dict) and "default" in prop_schema:
        raw_default = prop_schema["default"]
        if raw_default == []:
            return py_ty, "field(default_factory=list)"
        if raw_default == {}:
            return py_ty, "field(default_factory=dict)"
        if isinstance(raw_default, (bool, int, float, str)) or raw_default is None:
            return py_ty, repr(raw_default)

    if nullable or py_ty == "Any" or py_ty.endswith(" | None"):
        return py_ty, "None"
    if isinstance(inner, dict):
        t = inner.get("type")
        if t == "array":
            return py_ty, "field(default_factory=list)"
        if t == "object":
            return py_ty, "field(default_factory=dict)"
        if t == "boolean":
            return py_ty, "False"
        if t == "integer":
            return py_ty, "0"
        if t == "number":
            return py_ty, "0.0"
        if t == "string":
            return py_ty, '""'
    return f"{py_ty} | None", "None"


def _emit_py_dataclass(
    cls_name: str,
    schema: dict[str, Any],
    schema_kinds: dict[str, str],
    tag_fixed: tuple[str, str] | None = None,
) -> list[str]:
    props: dict[str, Any] = schema.get("properties", {})
    required = set(schema.get("required", []))

    req_fields: list[tuple[str, str, str, Any]] = []
    opt_fields: list[tuple[str, str, str, str, Any]] = []

    for wire_key in sorted(props.keys()):
        prop_schema = props[wire_key]
        py_name = _py_field_name(wire_key)
        if tag_fixed is not None and wire_key == tag_fixed[0]:
            opt_fields.append(
                (wire_key, py_name, f"Literal[{json.dumps(tag_fixed[1])}]", json.dumps(tag_fixed[1]), prop_schema)
            )
            continue

        py_ty = _py_type(prop_schema, schema_kinds)
        if wire_key in required:
            req_fields.append((wire_key, py_name, py_ty, prop_schema))
        else:
            final_ty, default_clause = _py_optional_default(prop_schema, py_ty)
            opt_fields.append((wire_key, py_name, final_ty, default_clause, prop_schema))

    lines: list[str] = ["@dataclass(frozen=True)", f"class {cls_name}:"]
    desc = schema.get("description")
    if isinstance(desc, str) and desc.strip():
        one_line = " ".join(line.strip() for line in desc.strip().splitlines())
        lines.append(f'    """{one_line.replace(chr(34), chr(39))}"""')
        lines.append("")

    if not req_fields and not opt_fields:
        lines.append("    pass")
    else:
        for _, py_name, py_ty, _ in req_fields:
            lines.append(f"    {py_name}: {py_ty}")
        for _, py_name, py_ty, default_clause, _ in opt_fields:
            lines.append(f"    {py_name}: {py_ty} = {default_clause}")

    # `from_dict` classmethod
    lines.append("")
    lines.append("    @classmethod")
    lines.append(f"    def from_dict(cls, data: Mapping[str, Any]) -> {cls_name}:")
    lines.append("        return cls(")
    for wire_key, py_name, _, prop_schema in req_fields:
        decoded = _py_decode_expr(f"data[{wire_key!r}]", prop_schema, schema_kinds)
        lines.append(f"            {py_name}={decoded},")
    for wire_key, py_name, final_ty, default_clause, prop_schema in opt_fields:
        if tag_fixed is not None and wire_key == tag_fixed[0]:
            lines.append(f"            {py_name}={json.dumps(tag_fixed[1])},")
            continue
        inner_expr = f"data[{wire_key!r}]"
        decoded = _py_decode_expr(inner_expr, prop_schema, schema_kinds)
        if default_clause == "None":
            lines.append(
                f"            {py_name}=None if {wire_key!r} not in data or data[{wire_key!r}] is None else {decoded},"
            )
        elif default_clause == "field(default_factory=list)":
            lines.append(
                f"            {py_name}=[] if {wire_key!r} not in data or data[{wire_key!r}] is None else {decoded},"
            )
        elif default_clause == "field(default_factory=dict)":
            lines.append(
                f"            {py_name}={{}} if {wire_key!r} not in data or data[{wire_key!r}] is None else {decoded},"
            )
        else:
            lines.append(
                f"            {py_name}={default_clause} if {wire_key!r} not in data or data[{wire_key!r}] is None else {decoded},"
            )
    lines.append("        )")

    # `to_dict` method
    lines.append("")
    lines.append("    def to_dict(self) -> dict[str, Any]:")
    lines.append("        out: dict[str, Any] = {}")
    for wire_key, py_name, _, prop_schema in req_fields:
        enc = _py_encode_expr(f"self.{py_name}", prop_schema, schema_kinds)
        lines.append(f"        out[{wire_key!r}] = {enc}")
    for wire_key, py_name, _, default_clause, prop_schema in opt_fields:
        if tag_fixed is not None and wire_key == tag_fixed[0]:
            lines.append(f"        out[{wire_key!r}] = self.{py_name}")
            continue
        enc = _py_encode_expr(f"self.{py_name}", prop_schema, schema_kinds)
        if default_clause == "None":
            lines.append(f"        if self.{py_name} is not None:")
            lines.append(f"            out[{wire_key!r}] = {enc}")
        else:
            lines.append(f"        out[{wire_key!r}] = {enc}")
    lines.append("        return out")
    lines.append("")
    lines.append("")
    return lines


def generate_python(doc: dict[str, Any]) -> str:
    openapi_version = doc["openapi"]
    info = doc["info"]
    api_version = info["version"]
    schema_version = info["x-kata-schema-version"]
    schemas: dict[str, Any] = doc["components"]["schemas"]

    schema_kinds: dict[str, str] = {}
    for name, schema in schemas.items():
        if _extract_string_enum(schema) is not None:
            schema_kinds[name] = "enum"
        elif isinstance(schema, dict) and _detect_discriminated_union(schema) is not None:
            schema_kinds[name] = "union"
        elif isinstance(schema, dict) and schema.get("type") == "object" and isinstance(schema.get("properties"), dict):
            schema_kinds[name] = "struct"
        else:
            schema_kinds[name] = "alias"

    out: list[str] = [
        '"""GENERATED FILE — DO NOT EDIT BY HAND.',
        "",
        "Source of truth: `sdk/schema/kata-api.openapi.json` (exported by `kata-client`).",
        "Regenerate via:  `python3 -B scripts/generate-sdks.py`",
        "Verify parity:   `python3 -B scripts/generate-sdks.py --check`",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from collections.abc import Mapping",
        "from dataclasses import dataclass, field",
        "from typing import Any, Literal",
        "",
        f"OPENAPI_VERSION: str = {json.dumps(openapi_version)}",
        f"KATA_API_VERSION: str = {json.dumps(api_version)}",
        f"KATA_API_SCHEMA_VERSION: int = {schema_version}",
        "",
        "",
    ]

    # Emit enums first, then unions, then structs/aliases, each in sorted order.
    for name in sorted(schemas.keys()):
        if schema_kinds[name] != "enum":
            continue
        enum_vals = _extract_string_enum(schemas[name])
        assert enum_vals is not None
        vals = ", ".join(json.dumps(v) for v in enum_vals)
        out.append(f"{name} = Literal[{vals}]")
    out.append("")
    out.append("")

    for name in sorted(schemas.keys()):
        if schema_kinds[name] != "union":
            continue
        tag_field, variants = _detect_discriminated_union(schemas[name])  # type: ignore[misc]
        variant_names: list[tuple[str, str]] = []
        for tag_val, branch in variants:
            vcls = f"{name}{_pascal_case(tag_val)}"
            variant_names.append((tag_val, vcls))
            out.extend(_emit_py_dataclass(vcls, branch, schema_kinds, tag_fixed=(tag_field, tag_val)))

        union_expr = " | ".join(vcls for _, vcls in variant_names)
        out.append(f"{name} = {union_expr}")
        out.append("")
        out.append("")
        fn_name = f"parse_{_snake_case(name)}"
        out.append(f"def {fn_name}(data: Mapping[str, Any]) -> {name}:")
        out.append(f"    tag = data.get({tag_field!r})")
        for idx, (tag_val, vcls) in enumerate(variant_names):
            kw = "if" if idx == 0 else "elif"
            out.append(f"    {kw} tag == {tag_val!r}:")
            out.append(f"        return {vcls}.from_dict(data)")
        out.append(f'    raise ValueError(f"unknown {name} discriminator {{tag!r}}")')
        out.append("")
        out.append("")

    for name in sorted(schemas.keys()):
        kind = schema_kinds[name]
        if kind == "struct":
            out.extend(_emit_py_dataclass(name, schemas[name], schema_kinds))
        elif kind == "alias":
            out.append(f"{name} = {_py_type(schemas[name], schema_kinds)}")
            out.append("")

    # Normalize trailing newline cleanly.
    return "\n".join(out).rstrip("\n") + "\n"


def run_generator(root: Path, check: bool) -> int:
    schema_path = root / SCHEMA_REL
    if not schema_path.is_file():
        print(f"error: schema file not found: {schema_path}", file=sys.stderr)
        return 1

    doc = json.loads(schema_path.read_text(encoding="utf-8"))
    outputs: list[tuple[Path, str]] = [
        (root / TS_OUT_REL, generate_typescript(doc)),
        (root / PY_OUT_REL, generate_python(doc)),
    ]

    if check:
        drifted = False
        for path, expected in outputs:
            if not path.is_file():
                print(f"drift: missing generated file {path.relative_to(root)}", file=sys.stderr)
                drifted = True
                continue
            actual = path.read_text(encoding="utf-8")
            if actual != expected:
                drifted = True
                rel = path.relative_to(root)
                print(f"drift: {rel} differs from {SCHEMA_REL}", file=sys.stderr)
                diff = difflib.unified_diff(
                    actual.splitlines(keepends=True),
                    expected.splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                    n=2,
                )
                sys.stderr.writelines(diff)
        if drifted:
            print(
                "Run `python3 -B scripts/generate-sdks.py` to regenerate SDK types.",
                file=sys.stderr,
            )
            return 1
        print("sdk-generate: OK (TypeScript and Python types match OpenAPI schema byte-for-byte)")
        return 0

    for path, content in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"sdk-generate: wrote {path.relative_to(root)} ({len(content)} bytes)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate TypeScript and Python SDK types from kata-api OpenAPI schema.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated files match the committed schema byte-for-byte without modifying disk.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="Repository root containing sdk/schema/kata-api.openapi.json.",
    )
    args = parser.parse_args(argv)
    return run_generator(args.root.resolve(), check=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
