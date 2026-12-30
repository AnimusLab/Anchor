"""Detectors for Python source. Each rule reads a parsed tree; nothing is executed."""
import ast

from anchor.finding import Finding

SUBPROCESS_CALLS = {"run", "call", "check_call", "check_output", "Popen"}
ALWAYS_SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}


def import_names(tree: ast.AST) -> dict[str, str]:
    """Map each local name to what was imported, so aliases don't hide calls."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                local = a.asname or a.name.split(".")[0]
                names[local] = a.name if a.asname else local
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                names[a.asname or a.name] = f"{node.module}.{a.name}"
    return names


def full_name(func: ast.expr, names: dict[str, str]) -> str:
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if not isinstance(func, ast.Name) or func.id not in names:
        return ""
    return ".".join([names[func.id], *reversed(parts)])


def shell_execution(tree: ast.AST, path: str) -> list[Finding]:
    names = import_names(tree)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = full_name(node.func, names)
        module, _, function = name.rpartition(".")
        shell_true = module == "subprocess" and function in SUBPROCESS_CALLS and any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and bool(k.value.value)
            for k in node.keywords
        )
        if shell_true or name in ALWAYS_SHELL:
            found.append(Finding(path, node.lineno, "SEC-007", f"{name} runs through a shell"))
    return found


UNSAFE_PICKLE = {"pickle.load", "pickle.loads", "pickle.Unpickler", "_pickle.load", "_pickle.loads"}
UNSAFE_YAML = {"yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all"}
SAFE_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}


def is_round_trip(call: ast.Call, names: dict[str, str]) -> bool:
    """pickle.loads(pickle.dumps(x)) only reads bytes this process just made."""
    if full_name(call.func, names) not in {"pickle.loads", "_pickle.loads"} or not call.args:
        return False
    inner = call.args[0]
    return isinstance(inner, ast.Call) and full_name(inner.func, names) in {"pickle.dumps", "_pickle.dumps"}


def unsafe_deserialization(tree: ast.AST, path: str) -> list[Finding]:
    names = import_names(tree)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = full_name(node.func, names)
        unsafe = name in UNSAFE_YAML or (name in UNSAFE_PICKLE and not is_round_trip(node, names))
        if name in {"yaml.load", "yaml.load_all"}:
            loader = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "Loader"), None
            )
            # A missing or unrecognised loader is treated as unsafe.
            unsafe = loader is None or full_name(loader, names) not in SAFE_LOADERS
        if unsafe:
            found.append(Finding(path, node.lineno, "SEC-008", f"{name} can build unsafe objects"))
    return found


RULES = [shell_execution, unsafe_deserialization]