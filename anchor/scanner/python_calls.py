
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
DESERIALIZERS = frozenset({"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "dill.loads",
                           "dill.load", "joblib.load"})
YAML_LOADERS = frozenset({"yaml.load", "yaml.unsafe_load", "yaml.full_load"})
# Loaders that construct only plain data (str, int, list, dict), never arbitrary objects.
_SAFE_YAML_LOADERS = frozenset({"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader",
                                "yaml.loader.SafeLoader", "yaml.loader.BaseLoader",
                                "yaml.cyaml.CSafeLoader", "yaml.cyaml.CBaseLoader"})
# Serialisers whose output a program has just produced itself.
_OWN_SERIALISERS = frozenset({"pickle.dumps", "marshal.dumps", "dill.dumps", "cloudpickle.dumps"})
# os.exec*/os.spawn*/pty.spawn: the position of the program argument differs.
_EXEC = {f"os.{n}": 0 for n in ("execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                                "posix_spawn", "posix_spawnp")}
_EXEC.update({f"os.{n}": 1 for n in ("spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve",
                                     "spawnvp", "spawnvpe")})
_EXEC["pty.spawn"] = 0
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "pwsh"})
_SINKS = SHELL_ALWAYS | SHELL_IF_FLAG | DYNAMIC | DESERIALIZERS | YAML_LOADERS | frozenset(_EXEC)
_BUILTINS = ("eval", "exec", "getattr", "__import__", "__builtins__")

Env = Dict[str, Optional[str]]  # name -> canonical dotted path; None means shadowed/unknown


def _text(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _text(node.left), _text(node.right)
        return None if left is None or right is None else left + right
    return None


def _resolve(node: ast.AST, env: Env, star: Tuple[str, ...] = ()) -> Optional[str]:
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        if node.id in _BUILTINS:
            return f"builtins.{node.id}"
        # ``from module import *``: the name is a sink only if one of those modules defines it as one.
        return next((f"{m}.{node.id}" for m in star if f"{m}.{node.id}" in _SINKS), None)
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, env, star)
        if base == "builtins.__builtins__":
            base = "builtins"
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Subscript) and _resolve(node.value, env, star) in ("builtins.__builtins__", "builtins"):
        key = _text(node.slice)
        return f"builtins.{key}" if key else None
    if isinstance(node, ast.Call) and node.args:
        func = _resolve(node.func, env, star)
        if func == "builtins.getattr" and len(node.args) > 1:
            base, attr = _resolve(node.args[0], env, star), _text(node.args[1])
            return f"{base}.{attr}" if base and attr else None
        if func in ("importlib.import_module", "builtins.__import__"):
            return _text(node.args[0])
        if func == "functools.partial":
            return _resolve(node.args[0], env, star)
    return None


def _argv_shaped(node: ast.AST) -> bool:
    """A list or tuple expression, or a concatenation of them: an argument vector, not a command string."""
    if isinstance(node, (ast.List, ast.Tuple, ast.ListComp)):
        return True
    # ``[prog] + rest`` is a list whatever ``rest`` is: adding a list to a string raises TypeError.
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and (
        _argv_shaped(node.left) or _argv_shaped(node.right))


def _bound_names(target: ast.AST) -> Iterator[str]:
    for node in ast.walk(target):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            yield node.id


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.env: Env = {}
        self.class_bases: Dict[str, List[Optional[str]]] = {}
        self.star: Tuple[str, ...] = ()
        self.hits: List[Tuple[int, str, str]] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            self.env[alias.asname or root] = alias.name if alias.asname else root

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*" and node.module and not node.level:
                self.star += (node.module,)
                continue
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

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for expr in node.decorator_list + node.bases + [k.value for k in node.keywords]:
            self.visit(expr)
        marker = f"<class {node.name}@{node.lineno}>"
        self.class_bases[marker] = [_resolve(base, self.env, self.star) for base in node.bases]
        self.env[node.name] = marker
        outer, self.env = self.env, dict(self.env)
        for statement in node.body:
            self.visit(statement)
        self.env = outer

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        value = _resolve(node.value, self.env, self.star)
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
        name = _resolve(node.func, self.env, self.star)
        first = node.args[0] if node.args else next(
            (k.value for k in node.keywords if k.arg in ("args", "cmd", "command")), None)
        constant = isinstance(first, ast.Constant)
        # Anything other than an explicit falsy constant may enable the shell.
        shell = any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value)
                    for k in node.keywords)
        # ``**options`` may carry shell=True unless it is a dict literal that visibly does not.
        splat = any(k.arg is None and not (isinstance(k.value, ast.Dict) and all(
            isinstance(key, ast.Constant) and key.value != "shell" for key in k.value.keys))
            for k in node.keywords)
        # ``Popen([prog, *args], **options)``: an argument list is not a shell string, and shell=True
        # would have to come from the options. Do not report that on the splat alone.
        if splat and not shell and first is not None and _argv_shaped(first):
            splat = False
        if first is not None and not constant:
            if name in SHELL_ALWAYS or (name in SHELL_IF_FLAG and (shell or splat)):
                self.hits.append((node.lineno, "SEC-007", name))
            elif name in DYNAMIC:
                self.hits.append((node.lineno, "SEC-010", name))
            elif name in DESERIALIZERS and not self._own_serialisation(first):
                self.hits.append((node.lineno, "SEC-023", name))
            elif name in YAML_LOADERS and not self._safe_loader(node, name):
                self.hits.append((node.lineno, "SEC-023", name))
        if name in _EXEC and self._unsafe_exec(node, _EXEC[name]):
            self.hits.append((node.lineno, "SEC-007", name))
        self.generic_visit(node)

    def _own_serialisation(self, argument: ast.AST) -> bool:
        """``pickle.loads(pickle.dumps(obj))``: the bytes were produced here, not received."""
        return (isinstance(argument, ast.Call)
                and _resolve(argument.func, self.env, self.star) in _OWN_SERIALISERS)

    def _safe_loader(self, node: ast.Call, name: str) -> bool:
        if name != "yaml.load":
            return False  # unsafe_load and full_load are never safe for untrusted input
        loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
        if loader is None and len(node.args) > 1:
            loader = node.args[1]
        return loader is not None and self._is_safe_loader(_resolve(loader, self.env, self.star))

    def _is_safe_loader(self, resolved: Optional[str], seen: Tuple[str, ...] = ()) -> bool:
        if resolved in _SAFE_YAML_LOADERS:
            return True
        bases = self.class_bases.get(resolved or "")
        # A class defined in this file is safe only if every base is, so one unsafe or unknown
        # base (a Loader from another module, FullLoader, UnsafeLoader) keeps the finding.
        return bool(bases) and resolved not in seen and all(
            self._is_safe_loader(base, seen + (resolved,)) for base in bases)

    def _unsafe_exec(self, node: ast.Call, program_at: int) -> bool:
        if len(node.args) <= program_at:
            return False
        program = node.args[program_at]
        if _resolve(program, self.env, self.star) == "sys.executable":
            return False  # re-executing the current interpreter
        if not isinstance(program, ast.Constant):
            return True
        if str(program.value).replace("\\", "/").rsplit("/", 1)[-1].lower() not in _SHELLS:
            return False
        rest = [e for a in node.args[program_at + 1:] for e in (a.elts if isinstance(a, (ast.List, ast.Tuple)) else [a])]
        return any(not isinstance(e, ast.Constant) for e in rest)


def find_sinks(tree: ast.Module) -> List[Tuple[int, str, str]]:
    visitor = _Visitor()
    visitor.visit(tree)
    return visitor.hits
