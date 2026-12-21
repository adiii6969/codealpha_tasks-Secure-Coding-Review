import ast
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from scanner.rules import (
    DESERIALIZERS,
    RANDOM_FUNCS,
    RULES,
    SECRET_NAME,
    SEVERITY_ORDER,
    WEAK_HASHES,
)

SKIP_DIRS = {"__pycache__", ".git", "venv", ".venv", "node_modules", "reports"}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    code: str
    recommendation: str


def dotted_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def is_str_const(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def is_dynamic_string(node):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return is_str_const(node.left) != is_str_const(node.right) or is_dynamic_string(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "format" and is_str_const(node.func.value)
    return False


def is_risky_path(node):
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call) and dotted_name(node.func) == "os.path.join":
        return any(not is_str_const(arg) for arg in node.args)
    return False


class Analyzer(ast.NodeVisitor):
    def __init__(self, source, filename):
        self.filename = filename
        self.lines = source.splitlines()
        self.findings = []
        self.dynamic_names = set()

    def prepare(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and is_dynamic_string(node.value):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.dynamic_names.add(target.id)

    def add(self, rule_id, node):
        rule = RULES[rule_id]
        line = getattr(node, "lineno", 0)
        code = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=rule["title"],
                severity=rule["severity"],
                cwe=rule["cwe"],
                owasp=rule["owasp"],
                file=self.filename,
                line=line,
                code=code,
                recommendation=rule["recommendation"],
            )
        )

    def visit_Call(self, node):
        name = dotted_name(node.func)
        keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        short = name.rsplit(".", 1)[-1]

        if name in ("eval", "exec"):
            self.add("PY001", node)
        if name in DESERIALIZERS:
            self.add("PY002", node)
        if name in ("os.system", "os.popen") or (name.startswith("subprocess.") and is_true(keywords.get("shell"))):
            self.add("PY003", node)
        if name in WEAK_HASHES:
            self.add("PY004", node)
        if short in ("execute", "executemany", "executescript") and node.args:
            first = node.args[0]
            if is_dynamic_string(first) or (isinstance(first, ast.Name) and first.id in self.dynamic_names):
                self.add("PY005", node)
        if name.startswith("random.") and short in RANDOM_FUNCS:
            self.add("PY007", node)
        if name == "tempfile.mktemp":
            self.add("PY008", node)
        if name == "ssl._create_unverified_context" or is_false(keywords.get("verify")):
            self.add("PY009", node)
        if name == "open" and node.args and is_risky_path(node.args[0]):
            self.add("PY012", node)
        if name == "yaml.load" and "Loader" not in keywords:
            self.add("PY013", node)
        if short == "run" and is_true(keywords.get("debug")):
            self.add("PY014", node)
        self.generic_visit(node)

    def check_secret(self, target_name, value, node):
        if value is not None and is_str_const(value) and value.value and SECRET_NAME.search(target_name):
            self.add("PY006", node)

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.check_secret(target.id, node.value, node)
            elif isinstance(target, ast.Attribute):
                self.check_secret(target.attr, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name):
            self.check_secret(node.target.id, node.value, node)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.type is None or all(isinstance(item, ast.Pass) for item in node.body):
            self.add("PY010", node)
        self.generic_visit(node)

    def visit_Assert(self, node):
        self.add("PY011", node)
        self.generic_visit(node)


def display_path(path):
    try:
        return os.path.relpath(path, Path.cwd()).replace(os.sep, "/")
    except ValueError:
        return str(path)


def scan_file(path):
    source = Path(path).read_text(encoding="utf-8", errors="ignore")
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        print(f"skipped {path}: {exc}", file=sys.stderr)
        return []
    analyzer = Analyzer(source, display_path(path))
    analyzer.prepare(tree)
    analyzer.visit(tree)
    return analyzer.findings


def collect_files(path):
    path = Path(path)
    if path.is_file():
        return [path]
    return sorted(p for p in path.rglob("*.py") if not SKIP_DIRS.intersection(p.parts))


def scan_path(path):
    findings = []
    for file_path in collect_files(path):
        findings.extend(scan_file(file_path))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    return findings
