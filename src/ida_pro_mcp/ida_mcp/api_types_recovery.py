"""Type and structure recovery helpers."""

from __future__ import annotations

from typing import Annotated

from . import compat
from .analysis_helpers import (
    classify_profile,
    collect_function_profile,
    resolve_function_start,
    sanitize_identifier,
    summarize_field_offsets,
)
from .rpc import tool
from .sync import idasync, tool_timeout


def _generic_field_name(offset: int, type_text: str, size: int) -> tuple[str, str]:
    lowered = type_text.lower()
    if offset == 0 and "*" in lowered:
        return "vtable_or_next", "medium"
    if "char" in lowered and size >= 8:
        return "buffer", "medium"
    if "size_t" in lowered or "unsigned __int64" in lowered:
        return "length_or_size", "low"
    if "*" in lowered:
        return f"ptr_{offset:x}", "low"
    return f"field_{offset:x}", "low"


@tool
@idasync
@tool_timeout(120.0)
def infer_struct_from_accesses(
    target: Annotated[str, "Function address or name whose object accesses should be summarized"],
    max_fields: Annotated[int, "Maximum offset-derived fields to include"] = 24,
) -> dict:
    """Infer a rough structure layout from repeated pointer-plus-offset access
    patterns in a function's decompilation. The result is heuristic and keeps
    uncertain names explicit. Use it to create a first-pass context structure."""

    ea, err = resolve_function_start(target)
    if err:
        return {"target": target, "fields": [], "error": err}
    profile = collect_function_profile(ea, include_decompile=True)
    offsets = summarize_field_offsets(profile, max_fields=max(1, min(max_fields, 64)))
    role = classify_profile(profile, roles=["network", "decoder", "config_loader", "dispatcher"])
    struct_name = sanitize_identifier(f"{role['primary_role']}_{profile['name']}_ctx")
    fields = []
    for item in offsets:
        offset = int(item["offset"])
        name = "vtable" if offset == 0 else f"field_{offset:x}"
        fields.append(
            {
                "offset": hex(offset),
                "count": item["count"],
                "suggested_name": name,
                "type": "unknown",
                "confidence": "medium" if offset == 0 else "low",
            }
        )
    lines = [f"struct {struct_name} {{"]
    for field in fields:
        lines.append(f"    /* {field['offset']} */ uint8_t {field['suggested_name']};")
    lines.append("};")
    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "suggested_struct_name": struct_name,
        "fields": fields,
        "candidate_decl": "\n".join(lines),
        "evidence": role["evidence"],
    }


@tool
@idasync
@tool_timeout(120.0)
def recover_class_layout(
    vtable_addr: Annotated[str, "Vtable address to decode"],
    max_methods: Annotated[int, "Maximum function pointers to decode from the table"] = 32,
) -> dict:
    """Recover a candidate class layout from a vtable-like pointer array. The
    tool stops when entries stop looking like code pointers, so the result stays
    bounded and reviewable. Use it when C++ dispatch is still unnamed."""

    import ida_bytes
    import idaapi
    import idautils

    from .utils import parse_address

    ea = parse_address(vtable_addr)
    ptr_size = 8 if compat.inf_is_64bit() else 4
    read_ptr = idaapi.get_qword if ptr_size == 8 else idaapi.get_dword
    methods = []
    for index in range(max(1, min(max_methods, 128))):
        slot_ea = ea + index * ptr_size
        target = read_ptr(slot_ea)
        if not target or target == idaapi.BADADDR:
            break
        flags = ida_bytes.get_flags(target)
        if not ida_bytes.is_code(flags):
            break
        func = idaapi.get_func(target)
        methods.append(
            {
                "slot": hex(slot_ea),
                "target": hex(target),
                "name": idaapi.get_func_name(func.start_ea) if func else idaapi.get_name(target),
            }
        )
    xrefs = [{"addr": hex(xref.frm)} for xref in idautils.XrefsTo(ea, 0)][:20]
    class_name = sanitize_identifier(f"class_{ea:x}")
    return {
        "vtable": hex(ea),
        "suggested_class_name": class_name,
        "methods": methods,
        "xrefs_to_vtable": xrefs,
    }


@tool
@idasync
@tool_timeout(120.0)
def suggest_function_prototype(
    addr: Annotated[str, "Function address or name to prototype"],
) -> dict:
    """Suggest a higher-level prototype candidate from role hints, imports, and
    existing type information. This does not claim the prototype is proven; it
    simply packages the most defensible next guess with rationale."""

    import idaapi

    from .utils import get_prototype

    ea, err = resolve_function_start(addr)
    if err:
        return {"addr": addr, "error": err}
    profile = collect_function_profile(ea)
    role = classify_profile(profile, roles=["decoder", "network", "config_loader", "init"])
    func = idaapi.get_func(ea)
    current_proto = get_prototype(func) if func else None

    if role["primary_role"] == "decoder":
        candidate = f"size_t __fastcall {role['suggested_name']}(void *ctx, void *dst, const void *src, size_t len)"
    elif role["primary_role"] == "network":
        candidate = f"int __fastcall {role['suggested_name']}(void *ctx, const void *buf, size_t len)"
    elif role["primary_role"] == "config_loader":
        candidate = f"bool __fastcall {role['suggested_name']}(void *ctx, const char *path)"
    else:
        candidate = f"int __fastcall {role['suggested_name']}(void *ctx)"

    return {
        "addr": profile["addr"],
        "name": profile["name"],
        "current_prototype": current_proto,
        "suggested_prototype": candidate,
        "confidence": role["confidence"],
        "rationale": role["evidence"],
    }


@tool
@idasync
@tool_timeout(120.0)
def rename_fields_by_usage(
    struct_name: Annotated[str, "Structure name to inspect and optionally rename"],
    apply: Annotated[bool, "Apply medium-confidence suggestions in the IDB"] = False,
) -> dict:
    """Suggest field names for a structure using lightweight type and offset
    heuristics. This favors conservative names and only applies medium-confidence
    changes when requested. Use it after you already know the structure boundary."""

    import idc
    import ida_typeinf

    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, struct_name):
        return {"struct": struct_name, "fields": [], "error": "Structure not found"}

    udt = ida_typeinf.udt_type_data_t()
    if not tif.get_udt_details(udt):
        return {"struct": struct_name, "fields": [], "error": "Failed to enumerate structure members"}

    sid = idc.get_struc_id(struct_name)
    results = []
    for member in udt:
        offset = member.offset // 8
        size = member.size // 8
        current_name = member.name
        type_text = member.type._print()
        suggested_name, confidence = _generic_field_name(offset, type_text, size)
        entry = {
            "offset": hex(offset),
            "current_name": current_name,
            "type": type_text,
            "suggested_name": suggested_name,
            "confidence": confidence,
            "applied": False,
        }
        generic = current_name.startswith(("field_", "gap", "unknown"))
        if apply and confidence != "low" and generic and sid != idc.BADADDR:
            try:
                if idc.set_member_name(sid, offset, suggested_name):
                    entry["applied"] = True
            except Exception as exc:
                entry["error"] = str(exc)
        results.append(entry)
    return {"struct": struct_name, "fields": results}
