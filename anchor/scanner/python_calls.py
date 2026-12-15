
"""Scope-aware detection of shell and dynamic-code sinks in Python.

Names are resolved the way Python binds them: imports and aliases are followed,
and a parameter or local assignment shadows an outer name. Analysis is per module
and follows source order; it does not follow values across functions or files.
"""
from __future__ import annotations

import ast
from typing import Dict, Iterator, List, Optional, Tuple

SHELL_ALWAYS = frozenset({"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                          "asyncio.create_subprocess_shell"})
SHELL_IF_FLAG = frozenset(f"subprocess.{n}" for n in ("run", "call", "check_call", "check_output", "Popen"))
DYNAMIC = frozenset({"builtins.eval", "builtins.exec"})
_BUILTINS = ("eval", "exec", "getattr", "__import__", "__builtins__")

Env = Dict[str, Optional[str]]  # name -> canonical dotted path; None means shadowed/unknown


def _text(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left), _text(node.right)
        return None if left is None or right is None else left + right
    return None


def _resolve(node: ast.AST, env: Env) -> Optional[str]:
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        return f"builtins.{node.id}" if node.id in _BUILTINS else None
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, env)
        if base == "builtins.__builtins__":
            base = "builtins"
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Subscript) and _resolve(node.value, env) in ("builtins.__builtins__", "builtins"):
        key = _text(node.slice)
        return f"builtins.{key}" if key else None
    if isinstance(node, ast.Call) and node.args:
        func = _resolve(node.func, env)
        if func == "builtins.getattr" and len(node.args) > 1:
            base, attr = _resolve(node.args[0], env), _text(node.args[1])
            return f"{base}.{attr}" if base and attr else None
        if func in ("importlib.import_module", "builtins.__import__"):
            return _text(node.args[0])
        if func == "functools.partial":
            return _resolve(node.args[0], env)
    return None


def _bound_names(target: ast.AST) -> Iterator[str]:
    for node in ast.walk(target):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            yield node.id


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.env: Env = {}
        self.hits: List[Tuple[int, str, str]] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            self.env[alias.asname or root] = alias.name if alias.asname else root

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            local = alias.asname or alias.name
            self.env[local] = f"{node.module}.{alias.name}" if node.module and not node.level else None

    def _function(self, node) -> None:
        for expr in node.decorator_list + node.args.defaults + [d for d in node.args.kw_defaults if d]:
            self.visit(expr)
        self.env[node.name] = None
        outer, self.env = self.env, dict(self.env)
        args = node.args
        for arg in args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]:
            if arg is not None:
                self.env[arg.arg] = None
        for statement in node.body:
            self.visit(statement)
        self.env = outer

    visit_FunctionDef = visit_AsyncFunctionDef = _function

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        value = _resolve(node.value, self.env)
        for target in node.targets:
            direct = isinstance(target, ast.Name)
            for name in _bound_names(target):
                self.env[name] = value if direct else None

    def visit_For(self, node) -> None:
        self.visit(node.iter)
        for name in _bound_names(node.target):
            self.env[name] = None
        for statement in node.body + node.orelse:
            self.visit(statement)

    visit_AsyncFor = visit_For

    def visit_Call(self, node: ast.Call) -> None:
        name = _resolve(node.func, self.env)
        first = node.args[0] if node.args else next(
            (k.value for k in node.keywords if k.arg in ("args", "cmd", "command")), None)
        constant = isinstance(first, ast.Constant)
        # Anything other than an explicit falsy constant may enable the shell.
        shell = any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value)
                    for k in node.keywords)
        if first is not None and not constant:
            if name in SHELL_ALWAYS or (name in SHELL_IF_FLAG and shell):
                self.hits.append((node.lineno, "SEC-007", name))
            elif name in DYNAMIC:
                self.hits.append((node.lineno, "SEC-010", name))
        self.generic_visit(node)


def find_sinks(tree: ast.Module) -> List[Tuple[int, str, str]]:
    visitor = _Visitor()
    visitor.visit(tree)
    return visitor.hits
