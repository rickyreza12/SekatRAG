"""Inspect synthetic source text without importing or executing it."""
import argparse
import ast
import json
import re
from pathlib import Path

SENSITIVE = re.compile(r"secret|password|token|api_key", re.I)

def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return name(node.value) + "." + node.attr
    return ""

def analyze_python(source):
    findings = []
    def emit(rule, node):
        findings.append({"rule": rule, "line": node.lineno})
    def kind(node, env):
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Call):
            fn = name(node.func)
            if fn == "input":
                return "untrusted"
            if fn == "os.getenv" and node.args and isinstance(node.args[0], ast.Constant):
                return "sensitive" if SENSITIVE.search(str(node.args[0].value)) else None
            if fn == "shlex.quote":
                return None
        values = {kind(child, env) for child in ast.iter_child_nodes(node)}
        return "sensitive" if "sensitive" in values else "untrusted" if "untrusted" in values else None
    def guard(node):
        return isinstance(node, ast.Call) and name(node.func) == "is_authorized"
    def block(statements, env, authorized=False):
        for stmt in statements:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                block(stmt.body, {})
                continue
            if isinstance(stmt, ast.If):
                left, right = dict(env), dict(env)
                block(stmt.body, left, authorized or guard(stmt.test))
                block(stmt.orelse, right, authorized)
                for key in left.keys() | right.keys():
                    env[key] = left.get(key) or right.get(key)
                continue
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = kind(stmt.value, env)
            for node in ast.walk(stmt):
                if not isinstance(node, ast.Call):
                    continue
                fn = name(node.func)
                kinds = {kind(arg, env) for arg in node.args}
                if fn == "print" and "sensitive" in kinds:
                    emit("sensitive-output", node)
                if fn == "os.system" and "untrusted" in kinds:
                    emit("command-injection", node)
                if fn == "delete_user" and not authorized:
                    emit("missing-authorization", node)
    block(ast.parse(source).body, {})
    return sorted(findings, key=lambda f: (f["line"], f["rule"]))

def analyze_c(source):
    findings = []
    sensitive, untrusted = set(), set()
    depth, guards = 0, []
    for number, line in enumerate(source.splitlines(), 1):
        line = re.sub(r"//.*$", "", line)
        def emit(rule):
            findings.append({"rule": rule, "line": number})
        match = re.search(r'\b(\w+)\s*=\s*getenv\s*\(\s*"([^"]+)"', line)
        if match and SENSITIVE.search(match[2]):
            sensitive.add(match[1])
        match = re.search(r"\bgets\s*\(\s*(\w+)", line)
        if match:
            untrusted.add(match[1])
        if re.search(r"\b(?:gets|strcpy)\s*\(", line):
            emit("unsafe-buffer")
        if re.search(r"\bprintf\s*\(", line) and any(re.search(r"\b"+re.escape(v)+r"\b", line) for v in sensitive):
            emit("sensitive-output")
        if re.search(r"\bsystem\s*\(", line) and any(re.search(r"\b"+re.escape(v)+r"\b", line) for v in untrusted):
            emit("command-injection")
        if re.search(r"\bif\s*\(\s*is_authorized\s*\([^)]*\)\s*\)\s*\{", line):
            guards.append(depth + 1)
        if re.search(r"\bdelete_user\s*\(", line) and not guards:
            emit("missing-authorization")
        depth += line.count("{") - line.count("}")
        guards = [g for g in guards if g <= depth]
    return sorted(findings, key=lambda f: (f["line"], f["rule"]))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--language", choices=["python", "c"], required=True)
    args = parser.parse_args()
    analyzer = analyze_python if args.language == "python" else analyze_c
    print(json.dumps(analyzer(args.path.read_text(encoding="utf-8")), indent=2))

if __name__ == "__main__":
    main()
