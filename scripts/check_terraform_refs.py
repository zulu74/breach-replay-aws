#!/usr/bin/env python3
"""Offline cross-reference check for the Terraform in this repo.

`tofu validate` needs provider plugins from a registry. This checker needs
nothing: it catches the mistakes that make a first `apply` fail for silly
reasons, in CI and in sandboxes with no registry access.

Checks, per module directory:
  * every var.X used is declared;           every declared var without a default is passed by callers
  * every local.X used is defined;
  * every resource/data reference (aws_x.y) points at something declared in the same module;
  * every module.X.out reference points at a declared module and a declared output;
  * every argument a caller passes is a declared variable of the callee.
It is deliberately regex-based and conservative: it reports, it does not guess.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "terraform"

RE_VAR_DECL = re.compile(r'^variable\s+"([^"]+)"\s*{', re.M)
RE_OUT_DECL = re.compile(r'^output\s+"([^"]+)"\s*{', re.M)
RE_RES_DECL = re.compile(r'^(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*{', re.M)
RE_MOD_DECL = re.compile(r'^module\s+"([^"]+)"\s*{', re.M)
RE_LOCALS = re.compile(r"^locals\s*{", re.M)

RE_VAR_USE = re.compile(r"\bvar\.([A-Za-z_][\w]*)")
RE_LOCAL_USE = re.compile(r"\blocal\.([A-Za-z_][\w]*)")
RE_MOD_USE = re.compile(r"\bmodule\.([A-Za-z_][\w-]*)(?:\[[^\]]*\])?\.([A-Za-z_][\w]*)")
RE_RES_USE = re.compile(r"(?<![\w.\"])((?:data\.)?aws_[a-z0-9_]+)\.([A-Za-z_][\w-]*)")

BUILTIN_PREFIXES = ("each.", "count.", "path.", "terraform.", "self.")


def strip_comments_and_strings(text: str) -> str:
    """Remove comments and quoted string *literals* but keep ${...} interpolations."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"(?m)^\s*(#|//).*$", "", text)
    text = re.sub(r"(?m)\s#.*$", "", text)

    def keep_interps(m: re.Match) -> str:
        return " ".join(re.findall(r"\$\{[^}]*\}", m.group(0)))

    # heredocs
    text = re.sub(r"<<-?(\w+)\n.*?\n\s*\1\n", lambda m: keep_interps(m), text, flags=re.S)
    text = re.sub(r'"(?:[^"\\]|\\.)*"', keep_interps, text)
    return text


def block_body(text: str, start: int) -> str:
    """Return the text of the {...} block whose opening brace is at/after `start`."""
    i = text.index("{", start)
    depth, j = 0, i
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
        j += 1
    return text[i + 1:]


def read_module(path: Path) -> dict:
    raw = "\n".join(p.read_text() for p in sorted(path.glob("*.tf")))
    code = strip_comments_and_strings(raw)
    mod = {"path": path, "raw": raw, "code": code, "vars": {}, "outputs": set(), "decls": set(),
           "modules": {}, "locals": set()}
    for m in RE_VAR_DECL.finditer(raw):
        body = block_body(raw, m.start())
        mod["vars"][m.group(1)] = bool(re.search(r"^\s*default\s*=", body, re.M))
    mod["outputs"] = set(RE_OUT_DECL.findall(raw))
    for m in RE_RES_DECL.finditer(raw):
        prefix = "data." if m.group(1) == "data" else ""
        mod["decls"].add(f"{prefix}{m.group(2)}.{m.group(3)}")
    for m in RE_MOD_DECL.finditer(raw):
        body = block_body(raw, m.start())
        src = re.search(r'^\s*source\s*=\s*"([^"]+)"', body, re.M)
        args = set(re.findall(r"^\s{2}([A-Za-z_]\w*)\s*=", body, re.M))
        args -= {"source", "count", "for_each", "depends_on", "providers", "version"}
        mod["modules"][m.group(1)] = {"source": src.group(1) if src else "", "args": args}
    for m in RE_LOCALS.finditer(raw):
        body = block_body(raw, m.start())
        depth, cur = 0, ""
        for ch in body:
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
            cur += ch
            if ch == "\n" and depth == 0:
                mm = re.match(r"\s*([A-Za-z_]\w*)\s*=", cur)
                if mm:
                    mod["locals"].add(mm.group(1))
                cur = ""
        mm = re.match(r"\s*([A-Za-z_]\w*)\s*=", cur)
        if mm:
            mod["locals"].add(mm.group(1))
    return mod


def main() -> int:
    dirs = [ROOT] + sorted(p for p in (ROOT / "modules").iterdir() if p.is_dir())
    mods = {d: read_module(d) for d in dirs}
    errors: list[str] = []

    for d, m in mods.items():
        rel = d.relative_to(ROOT.parent)
        code = m["code"]

        for name in sorted(set(RE_VAR_USE.findall(code))):
            if name not in m["vars"]:
                errors.append(f"{rel}: var.{name} used but not declared")

        for name in sorted(set(RE_LOCAL_USE.findall(code))):
            if name not in m["locals"]:
                errors.append(f"{rel}: local.{name} used but not defined")

        for rtype, rname in sorted(set(RE_RES_USE.findall(code))):
            key = f"{rtype}.{rname}"
            if key not in m["decls"]:
                errors.append(f"{rel}: reference to {key} but it is not declared in this module")

        for mname, oname in sorted(set(RE_MOD_USE.findall(code))):
            if mname not in m["modules"]:
                errors.append(f"{rel}: module.{mname} referenced but not declared")
                continue
            callee = (d / m["modules"][mname]["source"]).resolve()
            if callee in mods and oname not in mods[callee]["outputs"]:
                errors.append(f"{rel}: module.{mname}.{oname} is not an output of {m['modules'][mname]['source']}")

        for mname, info in m["modules"].items():
            callee = (d / info["source"]).resolve()
            if callee not in mods:
                errors.append(f"{rel}: module.{mname} source {info['source']} not found")
                continue
            declared = mods[callee]["vars"]
            for arg in sorted(info["args"]):
                if arg not in declared:
                    errors.append(f"{rel}: module.{mname} passes '{arg}' which {info['source']} does not declare")
            for var, has_default in declared.items():
                if not has_default and var not in info["args"]:
                    errors.append(f"{rel}: module.{mname} is missing required variable '{var}'")

    if errors:
        print("Terraform reference check FAILED:")
        for e in errors:
            print("  -", e)
        return 1
    n_res = sum(len(m["decls"]) for m in mods.values())
    print(f"Terraform reference check OK: {len(mods)} module dirs, {n_res} resources/data sources, "
          "all variable/local/resource/module references resolve.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
