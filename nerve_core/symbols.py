"""Multi-language code outline and direct symbol-targeted reader (AST for Python + brace/indent parser for Go/Rust/JS/TS/C/Shell)."""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass
class SymbolSpan:
    name: str
    qualified_name: str
    kind: str
    start_line: int  # 1-based inclusive
    end_line: int  # 1-based inclusive
    signature: str


BRACE_LANG_PATTERNS: Dict[str, List[Tuple[str, re.Pattern]]] = {
    ".go": [
        ("type", re.compile(r"^\s*type\s+(\w+)(?:\[[^\]]+\])?\s+(?:struct|interface)\b")),
        ("type", re.compile(r"^\s*type\s+(\w+)\s+[^=\n]+")),
        ("func", re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?(\w+)(?:\[[^\]]+\])?\s*\(")),
    ],
    ".rs": [
        ("fn", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)")),
        ("type", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|mod|type)\s+(\w+)")),
        ("impl", re.compile(r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+(?:[\w:]+\s+for\s+)?(\w+)")),
    ],
    ".ts": [
        ("type", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?(?:class|interface|type|enum)\s+(\w+)")),
        ("func", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+(\w+)")),
        ("func", re.compile(r"^\s*(?:export\s+)?(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>")),
    ],
    ".js": [
        ("class", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?class\s+(\w+)")),
        ("func", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+(\w+)")),
        ("func", re.compile(r"^\s*(?:export\s+)?(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>")),
    ],
    ".sh": [
        ("func", re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)")),
    ],
    ".c": [
        ("type", re.compile(r"^\s*(?:typedef\s+)?(?:struct|enum|union)\s+(\w+)")),
        ("func", re.compile(r"^[A-Za-z_][\w\s\*]+\b([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$")),
    ],
    ".cpp": [
        ("type", re.compile(r"^\s*(?:class|struct|namespace|enum)\s+(\w+)")),
        ("func", re.compile(r"^[A-Za-z_][\w\s\*:<>&]+\b([A-Za-z_][\w:]*)\s*\([^;]*\)\s*(?:const)?\s*\{?\s*$")),
    ],
}
BRACE_LANG_PATTERNS[".tsx"] = BRACE_LANG_PATTERNS[".ts"]
BRACE_LANG_PATTERNS[".jsx"] = BRACE_LANG_PATTERNS[".js"]
BRACE_LANG_PATTERNS[".mjs"] = BRACE_LANG_PATTERNS[".js"]
BRACE_LANG_PATTERNS[".cjs"] = BRACE_LANG_PATTERNS[".js"]
BRACE_LANG_PATTERNS[".bash"] = BRACE_LANG_PATTERNS[".sh"]
BRACE_LANG_PATTERNS[".h"] = BRACE_LANG_PATTERNS[".c"]
BRACE_LANG_PATTERNS[".hpp"] = BRACE_LANG_PATTERNS[".cpp"]


def _extract_python_symbols(text: str) -> Tuple[str, List[SymbolSpan]]:
    spans: List[SymbolSpan] = []
    lines = text.splitlines()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        pat = re.compile(r"^(\s*)(async\s+def|def|class)\s+([A-Za-z_]\w*)")
        for idx, raw in enumerate(lines, 1):
            m = pat.match(raw)
            if m:
                spans.append(
                    SymbolSpan(
                        name=m.group(3),
                        qualified_name=m.group(3),
                        kind=m.group(2),
                        start_line=idx,
                        end_line=min(idx + 30, len(lines)),
                        signature=raw.rstrip(),
                    )
                )
        return "python-regex-fallback", spans

    def walk(nodes: List[ast.AST], prefix: str = "") -> None:
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                qname = f"{prefix}.{node.name}" if prefix else node.name
                end_line = getattr(node, "end_lineno", node.lineno)
                sig = lines[node.lineno - 1].rstrip() if node.lineno <= len(lines) else f"class {node.name}"
                spans.append(SymbolSpan(node.name, qname, "class", node.lineno, end_line, sig))
                walk(node.body, qname)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{prefix}.{node.name}" if prefix else node.name
                kind = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                end_line = getattr(node, "end_lineno", node.lineno)
                sig = lines[node.lineno - 1].rstrip() if node.lineno <= len(lines) else f"{kind} {node.name}"
                spans.append(SymbolSpan(node.name, qname, kind, node.lineno, end_line, sig))

    walk(tree.body)
    return "python-ast", spans


def _find_brace_block_end(lines: List[str], start_idx: int) -> int:
    """Given 0-based start_idx, find matching closing '}' line (1-based)."""
    depth = 0
    seen_open = False
    max_scan = min(len(lines), start_idx + 400)
    for idx in range(start_idx, max_scan):
        line = lines[idx]
        # Strip simple line comments to reduce brace false positives
        code = line.split("//", 1)[0]
        for ch in code:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx + 1
        if not seen_open and idx > start_idx + 4:
            # Single-line declaration (e.g., type alias or prototype)
            return start_idx + 1
    return min(len(lines), start_idx + 40)


def _extract_brace_symbols(ext: str, text: str) -> Tuple[str, List[SymbolSpan]]:
    patterns = BRACE_LANG_PATTERNS.get(ext)
    lines = text.splitlines()
    spans: List[SymbolSpan] = []

    if patterns:
        for idx, raw in enumerate(lines):
            stripped = raw.rstrip()
            for kind, pat in patterns:
                m = pat.search(stripped)
                if m:
                    sym_name = m.group(1)
                    end_line = _find_brace_block_end(lines, idx)
                    spans.append(
                        SymbolSpan(
                            name=sym_name,
                            qualified_name=sym_name,
                            kind=kind,
                            start_line=idx + 1,
                            end_line=end_line,
                            signature=stripped[:180],
                        )
                    )
                    break
        return f"brace-{ext.lstrip('.')}", spans

    # Generic headings (Markdown / TOML / INI)
    for idx, raw in enumerate(lines, 1):
        s = raw.rstrip()
        if s.startswith("#") or (ext in (".toml", ".ini") and s.startswith("[")):
            name = s.lstrip("#").strip(" []")
            spans.append(SymbolSpan(name, name, "heading", idx, min(idx + 30, len(lines)), s[:180]))
    return "generic-headings", spans


def extract_symbols(abs_path: str) -> Tuple[str, int, List[SymbolSpan]]:
    _, ext = os.path.splitext(abs_path)
    ext_lower = ext.lower()
    with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read(512 * 1024)
    total_lines = len(text.splitlines())
    if ext_lower == ".py":
        mode, spans = _extract_python_symbols(text)
    else:
        mode, spans = _extract_brace_symbols(ext_lower, text)
    return mode, total_lines, spans


def find_symbol_span(abs_path: str, symbol: str) -> Tuple[Optional[SymbolSpan], List[str]]:
    """Locate symbol by exact qualified name, exact short name, or case-insensitive match."""
    _, _, spans = extract_symbols(abs_path)
    target = symbol.strip()
    for sp in spans:
        if sp.qualified_name == target:
            return sp, []
    for sp in spans:
        if sp.name == target:
            return sp, []
    low = target.lower()
    for sp in spans:
        if sp.qualified_name.lower() == low or sp.name.lower() == low:
            return sp, []
    suggestions = [sp.qualified_name for sp in spans[:25]]
    return None, suggestions
