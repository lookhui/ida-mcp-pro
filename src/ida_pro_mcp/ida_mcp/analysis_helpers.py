"""Shared heuristics for higher-level reverse engineering workflows.

This module intentionally keeps pure string/ranking helpers separate from
IDA-bound helpers so some logic can be tested without a live IDA session.
"""

from __future__ import annotations

import json
import re
from collections import Counter, deque
from typing import Any


CALL_MNEMONICS = {"call"}
INDIRECT_OPERAND_TYPES = {1, 3, 4, 5}  # reg, phrase, displ, immediate-near variants

ROLE_RULES: dict[str, dict[str, list[str]]] = {
    "entry": {
        "names": ["main", "start", "entry", "winmain", "wmain", "driverentry"],
        "strings": [],
        "apis": [],
    },
    "dispatcher": {
        "names": ["dispatch", "handler", "process", "route", "main_loop", "loop"],
        "strings": ["state", "command", "message", "opcode", "event"],
        "apis": [],
    },
    "init": {
        "names": ["init", "setup", "startup", "bootstrap", "ctor", "initialize"],
        "strings": ["config", "version", "usage", "initializ", "startup"],
        "apis": ["getmodulehandle", "loadlibrary", "setlocale"],
    },
    "config_loader": {
        "names": ["config", "load", "parse", "read_settings", "read_ini"],
        "strings": [".ini", ".json", ".xml", "config", "setting", "profile"],
        "apis": [
            "fopen",
            "readfile",
            "getprivateprofilestring",
            "regopenkey",
            "regqueryvalue",
        ],
    },
    "network": {
        "names": ["socket", "connect", "send", "recv", "http", "tls", "dns"],
        "strings": ["http://", "https://", "user-agent", "host:", "socket"],
        "apis": [
            "socket",
            "connect",
            "send",
            "recv",
            "wsastartup",
            "internetopen",
            "winhttp",
            "curl",
        ],
    },
    "decoder": {
        "names": ["decode", "decrypt", "xor", "rc4", "aes", "unpack", "transform"],
        "strings": ["key", "decrypt", "decode", "cipher", "xor"],
        "apis": ["memcpy", "memmove", "rtlmovememory", "virtualalloc"],
    },
    "persistence": {
        "names": ["service", "autorun", "persist", "install", "startup"],
        "strings": ["runonce", "currentversion\\run", "service", "scheduled task"],
        "apis": ["regsetvalue", "createservice", "schtasks", "writefile"],
    },
    "injection": {
        "names": ["inject", "remote", "hollow", "mapview", "loadlibrary"],
        "strings": ["createremotethread", "writeprocessmemory", "apc"],
        "apis": [
            "virtualallocex",
            "writeprocessmemory",
            "createremotethread",
            "queueuserapc",
            "ntmapviewofsection",
        ],
    },
    "anti_analysis": {
        "names": ["isdebuggerpresent", "checkvm", "anti", "sandbox", "debug"],
        "strings": ["vmware", "virtualbox", "debugger", "sandbox", "wireshark"],
        "apis": [
            "isdebuggerpresent",
            "checkremotedebuggerpresent",
            "outputdebugstring",
            "cpuid",
            "rdtsc",
        ],
    },
    "crypto": {
        "names": ["aes", "sha", "md5", "rsa", "cipher", "crypt"],
        "strings": ["aes", "sha", "md5", "rsa", "key"],
        "apis": ["crypt", "bcrypt", "openssl", "mbedtls"],
    },
}

MALWARE_BEHAVIOR_RULES: dict[str, list[str]] = {
    "networking": ["socket", "connect", "recv", "send", "http", "dns", "winhttp"],
    "persistence": ["regsetvalue", "createservice", "runonce", "scheduled task"],
    "injection": ["virtualallocex", "writeprocessmemory", "createremotethread"],
    "crypto": ["crypt", "bcrypt", "aes", "sha", "rc4"],
    "anti_analysis": ["isdebuggerpresent", "checkremotedebuggerpresent", "vmware", "vbox"],
}

DANGEROUS_MEMORY_CALLS = {
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "memcpy",
    "memmove",
    "scanf",
    "sscanf",
    "snprintf",
    "recv",
    "read",
}

LENGTH_RELATED_CALLS = {
    "malloc",
    "calloc",
    "realloc",
    "memcpy",
    "memmove",
    "strncpy",
    "recv",
    "read",
}

CONFIG_PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"https?://[^\s\"']+", re.IGNORECASE),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "registry": re.compile(r"hkey_[a-z_\\]+|software\\[^\s\"']+", re.IGNORECASE),
    "path": re.compile(r"(?:[a-z]:\\|/)[^\s\"']{3,}", re.IGNORECASE),
    "mutex": re.compile(r"mutex|global\\\\|local\\\\", re.IGNORECASE),
    "service": re.compile(r"service|svc", re.IGNORECASE),
    "user_agent": re.compile(r"user-agent|mozilla/|curl/", re.IGNORECASE),
}


def unique_preserve(items: list[str], limit: int = 0) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if not item:
            continue
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
        if limit and len(out) >= limit:
            break
    return out


def sanitize_identifier(text: str) -> str:
    normalized = re.sub(r"[^0-9a-zA-Z_]+", "_", text.strip())
    normalized = re.sub(r"_+", "_", normalized).strip("_")
    if not normalized:
        return "candidate"
    if normalized[0].isdigit():
        normalized = f"fn_{normalized}"
    return normalized.lower()


def confidence_from_score(score: int) -> str:
    if score >= 8:
        return "high"
    if score >= 4:
        return "medium"
    if score >= 2:
        return "low"
    return "very_low"


def classify_strings(strings: list[str]) -> dict[str, list[str]]:
    findings: dict[str, list[str]] = {key: [] for key in CONFIG_PATTERNS}
    for value in strings:
        for kind, pattern in CONFIG_PATTERNS.items():
            if pattern.search(value):
                findings[kind].append(value)
    return {kind: unique_preserve(values, 20) for kind, values in findings.items() if values}


def extract_ascii_strings_from_bytes(
    data: bytes, min_length: int = 4, max_results: int = 8
) -> list[str]:
    if not data:
        return []
    pattern = rb"[ -~]{%d,}" % min_length
    out = [match.decode("ascii", errors="ignore") for match in re.findall(pattern, data)]

    # Basic UTF-16LE support for debugger memory snapshots.
    if len(out) < max_results:
        utf16_matches = re.findall((rb"(?:[\x20-\x7e]\x00){%d,}" % min_length), data)
        for match in utf16_matches:
            try:
                out.append(match.decode("utf-16le", errors="ignore"))
            except Exception:
                continue
    return unique_preserve([item.strip() for item in out if item.strip()], max_results)


def parse_snapshot(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
        except Exception:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def score_role(profile: dict[str, Any], role: str) -> tuple[int, list[str]]:
    rules = ROLE_RULES.get(role, {})
    score = 0
    evidence: list[str] = []
    name = str(profile.get("name", "")).lower()
    strings = [str(item).lower() for item in profile.get("strings", [])]
    imports = [str(item).lower() for item in profile.get("import_names", [])]
    block_count = int(profile.get("block_count", 0) or 0)
    callee_count = int(profile.get("callee_count", 0) or 0)
    caller_count = int(profile.get("caller_count", 0) or 0)
    max_preds = int(profile.get("max_predecessors", 0) or 0)
    indirect_calls = len(profile.get("indirect_calls", []) or [])

    for keyword in rules.get("names", []):
        if keyword in name:
            score += 3
            evidence.append(f"name:{keyword}")
            break
    for keyword in rules.get("strings", []):
        if any(keyword in item for item in strings):
            score += 2
            evidence.append(f"string:{keyword}")
            break
    for keyword in rules.get("apis", []):
        if any(keyword in item for item in imports):
            score += 2
            evidence.append(f"api:{keyword}")
            break

    if role == "entry":
        if caller_count == 0:
            score += 2
            evidence.append("no_callers")
        if callee_count >= 3:
            score += 1
            evidence.append("fanout")
    elif role == "dispatcher":
        if callee_count >= 8:
            score += 2
            evidence.append("many_callees")
        if block_count >= 10:
            score += 2
            evidence.append("many_blocks")
        if max_preds >= 4:
            score += 2
            evidence.append("hub_block")
        if indirect_calls:
            score += 1
            evidence.append("indirect_branch")
    elif role == "init":
        if caller_count <= 2:
            score += 1
            evidence.append("few_callers")
        if callee_count >= 2:
            score += 1
            evidence.append("setup_fanout")
    elif role == "config_loader":
        if any(item.endswith((".ini", ".json", ".xml")) for item in strings):
            score += 2
            evidence.append("config_file_hint")
    elif role == "network":
        if classify_strings(profile.get("strings", [])).get("url"):
            score += 2
            evidence.append("embedded_url")
    elif role == "decoder":
        if indirect_calls:
            score += 1
            evidence.append("indirect_access")
        if not strings and callee_count <= 4 and block_count >= 4:
            score += 1
            evidence.append("tight_transform_loop")

    return score, evidence


def classify_profile(profile: dict[str, Any], roles: list[str] | None = None) -> dict[str, Any]:
    roles = roles or list(ROLE_RULES)
    ranked: list[dict[str, Any]] = []
    for role in roles:
        score, evidence = score_role(profile, role)
        ranked.append(
            {
                "role": role,
                "score": score,
                "confidence": confidence_from_score(score),
                "evidence": evidence,
            }
        )
    ranked.sort(key=lambda item: (item["score"], item["role"]), reverse=True)
    best = ranked[0] if ranked else {"role": "unknown", "score": 0, "confidence": "very_low", "evidence": []}
    suggested = suggest_role_name(profile, best["role"])
    return {
        "primary_role": best["role"],
        "confidence": best["confidence"],
        "score": best["score"],
        "evidence": best["evidence"],
        "ranked_roles": ranked,
        "suggested_name": suggested,
    }


def suggest_role_name(profile: dict[str, Any], role: str) -> str:
    name = str(profile.get("name", "") or "")
    if name and not name.startswith("sub_") and role in name.lower():
        return name
    suffix = str(profile.get("addr", "0x0")).replace("0x", "")
    return sanitize_identifier(f"{role}_{name or suffix}")


def rank_behaviors(import_names: list[str], strings: list[str]) -> list[dict[str, Any]]:
    haystack = " ".join([*import_names, *strings]).lower()
    findings: list[dict[str, Any]] = []
    for tag, keywords in MALWARE_BEHAVIOR_RULES.items():
        hits = [keyword for keyword in keywords if keyword in haystack]
        if not hits:
            continue
        findings.append(
            {
                "tag": tag,
                "confidence": confidence_from_score(len(hits) + 1),
                "evidence": hits[:6],
                "score": len(hits),
            }
        )
    findings.sort(key=lambda item: (item["score"], item["tag"]), reverse=True)
    return findings


def resolve_function_start(query: str | int) -> tuple[int | None, str | None]:
    import idaapi

    from .utils import parse_address

    if isinstance(query, int):
        ea = query
    else:
        text = str(query or "").strip()
        if not text:
            return None, "Function query is required"
        try:
            ea = parse_address(text)
        except Exception:
            ea = idaapi.get_name_ea(idaapi.BADADDR, text)
            if ea == idaapi.BADADDR:
                return None, f"Failed to resolve function: {text}"
    func = idaapi.get_func(ea)
    if not func:
        return None, f"Function not found at {query}"
    return func.start_ea, None


def get_function_name(ea: int) -> str:
    import ida_funcs

    return ida_funcs.get_func_name(ea) or f"sub_{ea:x}"


def iter_function_starts(
    *, include_library: bool = False, max_functions: int = 0
) -> list[int]:
    import idaapi
    import idautils

    starts: list[int] = []
    for ea in idautils.Functions():
        func = idaapi.get_func(ea)
        if not func:
            continue
        if not include_library and bool(func.flags & idaapi.FUNC_LIB):
            continue
        starts.append(func.start_ea)
        if max_functions and len(starts) >= max_functions:
            break
    return starts


def get_call_sites(ea: int, max_sites: int = 200) -> list[dict[str, Any]]:
    import idaapi
    import idautils
    import idc

    func = idaapi.get_func(ea)
    if not func:
        return []

    sites: list[dict[str, Any]] = []
    for item_ea in idautils.FuncItems(func.start_ea):
        insn = idaapi.insn_t()
        if idaapi.decode_insn(insn, item_ea) <= 0:
            continue
        mnem = (insn.get_canon_mnem() or "").lower()
        if mnem not in CALL_MNEMONICS and mnem != "jmp":
            continue
        op_type = insn.ops[0].type
        op_text = idc.print_operand(item_ea, 0) or ""
        refs = list(idautils.CodeRefsFrom(item_ea, 0))
        if refs:
            target = refs[0]
            target_func = idaapi.get_func(target)
            name = idc.get_name(target, 0) or get_function_name(target)
            sites.append(
                {
                    "site": hex(item_ea),
                    "target": hex(target),
                    "name": name,
                    "kind": "internal" if target_func else "external",
                    "mnemonic": mnem,
                    "operand": op_text,
                    "indirect": False,
                }
            )
        elif op_type != idaapi.o_void:
            sites.append(
                {
                    "site": hex(item_ea),
                    "target": None,
                    "name": op_text,
                    "kind": "indirect",
                    "mnemonic": mnem,
                    "operand": op_text,
                    "indirect": True,
                }
            )
        if len(sites) >= max_sites:
            break
    return sites


def get_flow_metrics(ea: int) -> dict[str, Any]:
    import idaapi

    func = idaapi.get_func(ea)
    if not func:
        return {
            "block_count": 0,
            "edge_count": 0,
            "max_predecessors": 0,
            "max_successors": 0,
            "hub_blocks": [],
            "unreachable_blocks": [],
        }

    blocks = list(idaapi.FlowChart(func))
    starts = [block.start_ea for block in blocks]
    succs: dict[int, list[int]] = {}
    preds: dict[int, list[int]] = {}
    edges = 0
    for block in blocks:
        cur_succs = [succ.start_ea for succ in block.succs()]
        succs[block.start_ea] = cur_succs
        edges += len(cur_succs)
        preds[block.start_ea] = [pred.start_ea for pred in block.preds()]

    reachable: set[int] = set()
    if starts:
        todo = deque([starts[0]])
        while todo:
            current = todo.popleft()
            if current in reachable:
                continue
            reachable.add(current)
            todo.extend(succs.get(current, []))

    hub_blocks = [
        hex(start)
        for start in starts
        if len(preds.get(start, [])) >= 4 or len(succs.get(start, [])) >= 4
    ]
    unreachable = [hex(start) for start in starts if start not in reachable]
    return {
        "block_count": len(blocks),
        "edge_count": edges,
        "max_predecessors": max((len(preds.get(start, [])) for start in starts), default=0),
        "max_successors": max((len(succs.get(start, [])) for start in starts), default=0),
        "hub_blocks": hub_blocks[:16],
        "unreachable_blocks": unreachable[:32],
        "entry_block": hex(starts[0]) if starts else None,
    }


def collect_function_profile(
    ea: int,
    *,
    max_strings: int = 20,
    max_constants: int = 20,
    include_decompile: bool = False,
) -> dict[str, Any]:
    import idaapi

    from .utils import (
        decompile_function_safe,
        extract_function_constants,
        extract_function_strings,
        get_callers,
    )

    func = idaapi.get_func(ea)
    if not func:
        return {"addr": hex(ea), "error": "Function not found"}

    strings_raw = extract_function_strings(func.start_ea)
    string_values = unique_preserve(
        [item.get("string", "") for item in strings_raw if item.get("string")], max_strings
    )
    constants_raw = extract_function_constants(func.start_ea)
    constants = [
        int(item.get("decimal", 0))
        for item in constants_raw
        if isinstance(item.get("decimal"), int)
    ][:max_constants]
    callers = get_callers(hex(func.start_ea), limit=200)
    call_sites = get_call_sites(func.start_ea)
    flow = get_flow_metrics(func.start_ea)
    imports = [site["name"] for site in call_sites if site.get("kind") == "external"]
    decompiled = decompile_function_safe(func.start_ea) if include_decompile else None

    return {
        "addr": hex(func.start_ea),
        "name": get_function_name(func.start_ea),
        "size": func.end_ea - func.start_ea,
        "caller_count": len(callers),
        "callers": callers[:20],
        "callee_count": len(call_sites),
        "callsites": call_sites,
        "import_names": unique_preserve(imports, 30),
        "strings": string_values,
        "constants": constants,
        "indirect_calls": [site for site in call_sites if site.get("indirect")],
        "decompiled": decompiled,
        **flow,
    }


def collect_profiles_for_functions(
    starts: list[int],
    *,
    max_items: int = 50,
    include_decompile: bool = False,
) -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    for ea in starts[:max_items]:
        profile = collect_function_profile(ea, include_decompile=include_decompile)
        if profile.get("error"):
            continue
        profiles.append(profile)
    return profiles


def find_entry_candidates(max_candidates: int = 8) -> list[dict[str, Any]]:
    import idaapi
    import ida_nalt

    candidates: list[int] = []
    preferred_names = {"main", "wmain", "winmain", "driverentry"}

    for name in preferred_names:
        ea = idaapi.get_name_ea(idaapi.BADADDR, name)
        if ea != idaapi.BADADDR:
            func = idaapi.get_func(ea)
            if func:
                candidates.append(func.start_ea)

    entry_qty = ida_nalt.get_import_module_qty()  # cheap call to force module availability
    _ = entry_qty
    try:
        from . import compat

        for i in range(compat.get_entry_qty()):
            ordinal = compat.get_entry_ordinal(i)
            ea = compat.get_entry(ordinal)
            func = idaapi.get_func(ea)
            if func:
                candidates.append(func.start_ea)
    except Exception:
        pass

    for ea in iter_function_starts(max_functions=200):
        if len(candidates) >= max_candidates * 3:
            break
        name = get_function_name(ea).lower()
        if any(keyword in name for keyword in preferred_names | {"start", "entry"}):
            candidates.append(ea)

    unique = []
    seen: set[int] = set()
    for ea in candidates:
        if ea in seen:
            continue
        seen.add(ea)
        unique.append(ea)

    ranked: list[dict[str, Any]] = []
    for ea in unique[: max_candidates * 2]:
        profile = collect_function_profile(ea)
        role = classify_profile(profile, roles=["entry", "init", "dispatcher"])
        ranked.append({**profile, **role})
    ranked.sort(key=lambda item: (item["score"], item.get("callee_count", 0)), reverse=True)
    return ranked[:max_candidates]


def build_call_chain(
    root_ea: int,
    *,
    depth: int = 3,
    max_nodes: int = 40,
) -> dict[str, Any]:
    visited: set[int] = set()
    nodes: dict[int, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    queue = deque([(root_ea, 0)])
    truncated = False

    while queue:
        current, level = queue.popleft()
        if current in visited:
            continue
        if len(nodes) >= max_nodes:
            truncated = True
            break
        visited.add(current)
        profile = collect_function_profile(current)
        if profile.get("error"):
            continue
        role = classify_profile(profile, roles=["entry", "dispatcher", "init", "config_loader", "network"])
        nodes[current] = {
            "addr": profile["addr"],
            "name": profile["name"],
            "depth": level,
            "role": role["primary_role"],
            "confidence": role["confidence"],
        }
        if level >= depth:
            continue
        for site in profile.get("callsites", []):
            target = site.get("target")
            if not target:
                continue
            try:
                target_ea = int(target, 16)
            except Exception:
                continue
            edges.append(
                {
                    "from": profile["addr"],
                    "to": target,
                    "site": site["site"],
                    "kind": site["kind"],
                }
            )
            if target_ea not in visited:
                queue.append((target_ea, level + 1))

    return {
        "root": hex(root_ea),
        "nodes": list(nodes.values()),
        "edges": edges[: max_nodes * 4],
        "truncated": truncated,
    }


def summarize_indirect_target_hints(func_ea: int, insn_ea: int, max_backtrack: int = 10) -> list[dict[str, Any]]:
    import idaapi
    import idc

    func = idaapi.get_func(func_ea)
    if not func:
        return []

    current = insn_ea
    candidates: list[dict[str, Any]] = []
    steps = 0
    while current != idaapi.BADADDR and current >= func.start_ea and steps < max_backtrack:
        current = idc.prev_head(current, func.start_ea)
        if current == idaapi.BADADDR or current < func.start_ea:
            break
        steps += 1
        insn = idaapi.insn_t()
        if idaapi.decode_insn(insn, current) <= 0:
            continue
        mnem = (insn.get_canon_mnem() or "").lower()
        if mnem not in {"mov", "lea", "push"}:
            continue
        for idx in range(2):
            op = insn.ops[idx]
            if op.type in {idaapi.o_imm, idaapi.o_mem, idaapi.o_near, idaapi.o_far}:
                target = op.addr if op.type in {idaapi.o_mem, idaapi.o_near, idaapi.o_far} else op.value
                name = idc.get_name(target, 0) or ""
                candidates.append(
                    {
                        "candidate": hex(target),
                        "name": name or None,
                        "source_insn": hex(current),
                        "mnemonic": mnem,
                    }
                )
        if len(candidates) >= 8:
            break
    deduped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str | None]] = set()
    for item in candidates:
        key = (item["candidate"], item.get("name"))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(item)
    return deduped[:8]


def detect_iocs_from_strings(strings: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for kind, values in classify_strings(strings).items():
        for value in values:
            findings.append({"type": kind, "value": value})
    return findings


def summarize_memory_call_risks(profile: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    imports = [str(name).lower() for name in profile.get("import_names", [])]
    strings = [str(item).lower() for item in profile.get("strings", [])]
    constants = [int(value) for value in profile.get("constants", []) if isinstance(value, int)]

    for name in imports:
        base_name = name.split("@", 1)[0]
        if base_name in DANGEROUS_MEMORY_CALLS:
            score = 2
            evidence = [f"call:{base_name}"]
            if base_name in LENGTH_RELATED_CALLS and any(value > 0x1000 for value in constants):
                score += 1
                evidence.append("large_constant_length")
            if any("%s" in value or "%n" in value for value in strings):
                score += 1
                evidence.append("format_string")
            findings.append(
                {
                    "sink": base_name,
                    "confidence": confidence_from_score(score),
                    "score": score,
                    "evidence": evidence,
                }
            )
    findings.sort(key=lambda item: (item["score"], item["sink"]), reverse=True)
    return findings


def summarize_length_hints(profile: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    imports = [str(name).lower() for name in profile.get("import_names", [])]
    callsites = profile.get("callsites", [])
    for site in callsites:
        name = str(site.get("name", "")).lower()
        if name not in LENGTH_RELATED_CALLS:
            continue
        findings.append(
            {
                "site": site.get("site"),
                "callee": site.get("name"),
                "kind": "length_sink",
                "evidence": [site.get("operand", "")],
            }
        )
    if "recv" in imports or "read" in imports:
        findings.append(
            {
                "site": None,
                "callee": "input_source",
                "kind": "user_controlled_length_candidate",
                "evidence": ["input_api_present"],
            }
        )
    return findings


def summarize_field_offsets(profile: dict[str, Any], max_fields: int = 24) -> list[dict[str, Any]]:
    offsets: Counter[int] = Counter()
    decompiled = profile.get("decompiled") or ""
    for match in re.finditer(r"[\*\w]+\s*\+\s*(0x[0-9a-fA-F]+|\d+)", decompiled):
        try:
            offsets[int(match.group(1), 0)] += 1
        except Exception:
            continue
    return [
        {"offset": offset, "count": count}
        for offset, count in offsets.most_common(max_fields)
    ]
