"""AST sink detector: resolves import/assignment aliases and constant strings."""
import ast

SHELL_ALWAYS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
SHELL_IF_FLAG = {f"subprocess.{n}" for n in ("run", "call", "check_call", "check_output", "Popen")}
DYNAMIC = {"builtins.eval", "builtins.exec"}

def _const(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _const(node.left), _const(node.right)
        return a + b if a is not None and b is not None else None
    return None

def _resolve(node, env):
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        return f"builtins.{node.id}" if node.id in ("eval", "exec", "getattr", "__import__") else node.id
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, env)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == "__builtins__":
        key = _const(node.slice)
        return f"builtins.{key}" if key else None
    if isinstance(node, ast.Call) and node.args:
        fn = _resolve(node.func, env)
        if fn == "builtins.getattr" and len(node.args) > 1:
            base, attr = _resolve(node.args[0], env), _const(node.args[1])
            return f"{base}.{attr}" if base and attr else None
        if fn in ("importlib.import_module", "builtins.__import__"):
            return _const(node.args[0])
    return None

def find_sinks(tree):
    """Yield (line, rule_id, resolved_name). Flow-insensitive, one module at a time."""
    env, nodes = {}, list(ast.walk(tree))
    for n in nodes:
        if isinstance(n, ast.Import):
            for a in n.names:
                env[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                env[a.asname or a.name] = f"{n.module}.{a.name}"
    for n in nodes:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            target = _resolve(n.value, env)
            if target in SHELL_ALWAYS | SHELL_IF_FLAG | DYNAMIC:
                env[n.targets[0].id] = target
    for n in nodes:
        if not isinstance(n, ast.Call):
            continue
        name = _resolve(n.func, env)
        literal = bool(n.args) and isinstance(n.args[0], ast.Constant)
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and bool(k.value.value) for k in n.keywords)
        if (name in SHELL_ALWAYS or (name in SHELL_IF_FLAG and shell)) and not literal:
            yield n.lineno, "SEC-007", name
        elif name in DYNAMIC and not literal:
            yield n.lineno, "SEC-010", name
