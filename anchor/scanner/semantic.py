"""Semantic (taint-flow) detectors for Python source.

The regex detectors answer "does this line contain a dangerous call?".
These detectors answer a different question: "can data the application does
not control actually reach a dangerous sink, and was it checked on the way?"

The analysis is deliberately conservative about what counts as a source and
what counts as a sanitiser, because the cost of a false accusation is high:

* only recognised untrusted entry points taint a value (HTTP request data,
  ``input()``, stdin, tool output, and route/tool handler parameters);
* taint propagates through assignment, f-strings, concatenation, ``%``,
  ``.format``, attribute/subscript access, list/dict literals and awaits;
* a small set of sanitiser names clears taint (``sanitize``, ``escape``,
  ``shlex.quote``, ``bleach.clean``, ...). Unknown calls do not clear it;
* a finding requires a tainted value at a sink, not just a sink.

Known limitations, which must be stated in reports rather than hidden:

* analysis is per function; a value returned from one helper and passed to a
  sink in another function is not tracked across the call boundary;
* no branch or loop sensitivity: assignments are unioned in program order;
* only Python source is analysed. TypeScript/JavaScript still receive the
  pattern detectors.

Detector identity follows the same split as the native engine: ``detector_id``
is the implementation identity, ``rule_id`` is the canonical governance rule
this analysis implements, and the legacy ID is emitted for report and pragma
compatibility.
"""

from __future__ import annotations

import ast
import os
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from anchor.scanner.pragmas import SKIP_DIRS, read_text, PRAGMA_RE, legacy_pragmas_enabled
from anchor.scanner.python_calls import find_sinks

__all__ = ["RULES", "detectors", "scan_semantic"]


@dataclass(frozen=True)
class SemanticRule:
    detector_id: str
    rule_id: str
    name: str
    severity: str
    statute: str
    description: str


RULES: Tuple[SemanticRule, ...] = (
    SemanticRule(
        "SEM-SEC-001-TAINT",
        "SEC-001",
        "Prompt Injection (untrusted data reaches a prompt sink)",
        "blocker",
        "OWASP-LLM01",
        "Request, stdin or tool data flows into a prompt argument without a sanitiser.",
    ),
    SemanticRule(
        "SEM-SEC-002-TAINT",
        "SEC-002",
        "Data Poisoning (untrusted document reaches a vector store)",
        "blocker",
        "OWASP-LLM03",
        "An untrusted document is written to a retrieval index without provenance checks.",
    ),
    SemanticRule(
        "SEM-SEC-004-TAINT",
        "SEC-004",
        "Credential Harvesting (secret file content is egressed)",
        "blocker",
        "OWASP-LLM02",
        "Content read from a credential file reaches a network or prompt sink.",
    ),
    SemanticRule(
        "SEM-SEC-006-TAINT",
        "SEC-006",
        "Raw Network Access (request data reaches the network client)",
        "error",
        "",
        "Request-controlled data is used as a URL, host or socket target.",
    ),
    SemanticRule(
        "SEM-SEC-007-TAINT",
        "SEC-007",
        "Shell Injection (untrusted data reaches a shell)",
        "blocker",
        "OWASP-LLM07",
        "A command string built from untrusted data is executed through a shell.",
    ),
    SemanticRule(
        "SEM-SEC-008-TAINT",
        "SEC-008",
        "Insecure Deserialization of untrusted data",
        "error",
        "",
        "pickle/marshal/dill/yaml/torch deserializes bytes the application does not control.",
    ),
    SemanticRule(
        "SEM-SEC-009-TAINT",
        "SEC-009",
        "SQL Injection (untrusted value is concatenated into SQL)",
        "blocker",
        "",
        "A tainted value is interpolated into the SQL text instead of passed as a parameter.",
    ),
    SemanticRule(
        "SEM-SEC-010-TAINT",
        "SEC-010",
        "Insecure Python Execution (dynamic code built from untrusted data)",
        "blocker",
        "OWASP-LLM05",
        "eval/exec/compile receives an expression or module name derived from request data.",
    ),
)

_BY_DETECTOR: Dict[str, SemanticRule] = {rule.detector_id: rule for rule in RULES}

# Untrusted entry points. Matched against the dotted call name, so
# ``flask.request.get_json`` matches the ``request.get_json`` entry.
UNTRUSTED_CALLS = frozenset({
    "input",
    "raw_input",
    "sys.stdin.read",
    "sys.stdin.readline",
    "request.json",
    "request.form",
    "request.args",
    "request.values",
    "request.data",
    "request.get_json",
    "request.get_data",
    "request.files",
    "request.body",
    "request.query_params",
    "request.text",
    "request.content",
    "tool.invoke",
    "tool.run",
    "tool.execute",
    "tool.output",
})

# Parameter names that are treated as request data when the function is a route
# or tool handler, plus the names that are always considered externally supplied.
UNTRUSTED_PARAMS = frozenset({
    "user_input", "user_text", "user_message", "user_query", "user_data",
    "prompt", "message", "messages", "query", "q", "payload", "body",
    "request", "document", "doc", "document_text", "tool_result",
    "tool_output", "llm_output", "model_output", "llm_response", "completion", "file_content", "uploaded_file", "content", "text", "data",
})

# Request objects imported at module scope (``from flask import request``,
# ``flask.request``) carry the current request without being a parameter.
ALWAYS_TAINTED_NAMES = frozenset({"request"})

# Sanitisers that clear taint. Unknown calls do not clear it.
SANITISERS = frozenset({
    "sanitize",
    "sanitize_prompt",
    "sanitise",
    "escape",
    "html.escape",
    "markupsafe.escape",
    "bleach.clean",
    "shlex.quote",
    "quote",
    "validate",
    "validate_input",
    "safe",
    "to_safe",
    "purify",
    "clean",
})

_PROMPT_RECEIVERS = frozenset({
    "llm", "chain", "model", "client", "agent", "pipeline", "prompt", "chat",
    "openai", "anthropic", "bedrock", "vertexai", "genai", "groq", "mistral",
    "cohere", "ollama", "litellm", "completion", "completions", "responses",
})
_PROMPT_METHODS = frozenset({
    "create", "invoke", "ainvoke", "run", "arun", "generate", "agenerate",
    "chat", "complete", "completion", "predict", "stream",
})
_PROMPT_KEYWORDS = frozenset({"messages", "prompt", "system", "input", "instruction", "instructions"})

_VECTOR_RECEIVERS = frozenset({
    "store", "vectorstore", "vector_store", "index", "collection", "kb",
    "knowledge", "memory", "retriever", "chroma", "pinecone", "weaviate",
    "qdrant", "faiss", "pgvector", "docstore", "embeddings",
})
_VECTOR_METHODS = frozenset({
    "add_documents", "add_texts", "add_embeddings", "from_documents",
    "from_texts", "upsert", "add", "insert",
})
_VECTOR_RECEIVER_MARKERS = (
    "vector", "store", "index", "chroma", "pinecone", "weaviate", "qdrant",
    "faiss", "embedding", "knowledge", "kb", "retriever", "docstore",
)
_VECTOR_STRONG_METHODS = ("document", "text", "embedding", "upsert")

# Receivers that are unambiguously LLM clients. Positional arguments only count
# as prompts for these; a generic `.predict(features)` is model inference, not
# prompt injection.
_STRICT_PROMPT_RECEIVERS = frozenset({
    "llm", "chain", "client", "agent", "prompt", "chat", "openai",
    "anthropic", "bedrock", "vertexai", "genai", "groq", "mistral", "cohere",
    "ollama", "litellm", "completion", "completions", "responses",
})

_NETWORK_ROOTS = frozenset({
    "requests", "httpx", "aiohttp", "urllib", "urllib3", "socket", "ftplib",
    "paramiko", "http.client",
})

_SQL_METHODS = frozenset({"execute", "executemany", "executescript"})

_CREDENTIAL_PATHS = (
    "/.aws/credentials",
    "/.aws/config",
    "/.ssh/",
    "/.netrc",
    "/.kube/config",
    "/.config/gcloud/",
    "/.azure/",
    "/etc/shadow",
    "/etc/passwd",
    "id_rsa",
    "id_ed25519",
    ".env",
)

_SHELL_MODULES = ("os.system", "os.popen", "commands.getoutput", "subprocess.")
_SHELL_METHODS = {"run", "call", "check_call", "check_output", "Popen", "popen"}

_DESERIALIZERS = frozenset({
    "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
    "dill.loads", "dill.load", "shelve.open", "joblib.load",
})
_YAML_LOADERS = frozenset({"yaml.load", "yaml.unsafe_load", "yaml.full_load"})
_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader"})


def _dotted(node: ast.AST) -> str:
    """``a.b.c`` for Name/Attribute chains, else ``""``."""
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _root_name(node: ast.AST) -> str:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


def _call_name(node: ast.Call) -> str:
    return _dotted(node.func)


def _base_name(call: ast.Call) -> str:
    """Receiver of a method call: the ``store`` in a ``store.add_documents`` call."""
    if isinstance(call.func, ast.Attribute):
        return _root_name(call.func.value).lower()
    return ""


def _method_name(call: ast.Call) -> str:
    return call.func.attr if isinstance(call.func, ast.Attribute) else ""


def _is_untrusted_call(node: ast.Call) -> bool:
    name = _call_name(node)
    if not name:
        return False
    for entry in UNTRUSTED_CALLS:
        if name == entry or name.endswith("." + entry):
            return True
    return False


def _is_sanitiser(node: ast.Call) -> bool:
    return _call_name(node) in SANITISERS


def _string_built(node: ast.AST) -> bool:
    """True when the expression assembles SQL/shell text from values."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "format"
    return False


def _literal_path(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            part.value for part in node.values
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
    return ""


def _is_credential_path(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _CREDENTIAL_PATHS)


class _Scope:
    """Taint state of one function (or the module body)."""

    def __init__(self, tainted: Iterable[str] = (), secrets: Iterable[str] = ()):
        self.tainted: Set[str] = set(tainted)
        self.secrets: Set[str] = set(secrets)

    def taint(self, names: Iterable[str]) -> None:
        self.tainted.update(n for n in names if n)

    def mark_secret(self, names: Iterable[str]) -> None:
        self.secrets.update(n for n in names if n)

    # -- expression evaluation -------------------------------------------------
    def evaluate(self, node: Optional[ast.AST]) -> Tuple[bool, bool]:
        """Return ``(tainted, secret)`` for an expression."""
        if node is None:
            return False, False

        if isinstance(node, ast.Name):
            return node.id in self.tainted or node.id in ALWAYS_TAINTED_NAMES, node.id in self.secrets

        if isinstance(node, ast.Attribute):
            root = _root_name(node)
            if root:
                if root in self.secrets:
                    return True, True
                return root in self.tainted or root in ALWAYS_TAINTED_NAMES, False
            return self.evaluate(node.value)

        if isinstance(node, ast.Subscript):
            taint, secret = self.evaluate(node.value)
            return taint, secret

        if isinstance(node, ast.Constant):
            return False, False

        if isinstance(node, ast.JoinedStr):
            results = [self.evaluate(value) for value in node.values]
            return any(t for t, _ in results), any(s for _, s in results)

        if isinstance(node, ast.FormattedValue):
            return self.evaluate(node.value)

        if isinstance(node, ast.BinOp):
            lt, ls = self.evaluate(node.left)
            rt, rs = self.evaluate(node.right)
            return lt or rt, ls or rs

        if isinstance(node, ast.BoolOp):
            results = [self.evaluate(value) for value in node.values]
            return any(t for t, _ in results), any(s for _, s in results)

        if isinstance(node, ast.Compare):
            results = [self.evaluate(node.left)] + [self.evaluate(c) for c in node.comparators]
            return any(t for t, _ in results), any(s for _, s in results)

        if isinstance(node, ast.IfExp):
            bt, bs = self.evaluate(node.body)
            ot, os_ = self.evaluate(node.orelse)
            return bt or ot, bs or os_

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            results = [self.evaluate(element) for element in node.elts]
            return any(t for t, _ in results), any(s for _, s in results)

        if isinstance(node, ast.Dict):
            results = [self.evaluate(key) for key in node.keys if key is not None]
            results += [self.evaluate(value) for value in node.values]
            return any(t for t, _ in results), any(s for _, s in results)

        if isinstance(node, ast.Await):
            return self.evaluate(node.value)

        if isinstance(node, ast.Starred):
            return self.evaluate(node.value)

        if isinstance(node, ast.NamedExpr):
            return self.evaluate(node.value)

        if isinstance(node, ast.Call):
            if _is_sanitiser(node):
                return False, False
            if _is_untrusted_call(node):
                return True, False
            if _call_name(node) == "open" and node.args:
                if _is_credential_path(_literal_path(node.args[0])):
                    return False, True
            results = [self.evaluate(arg) for arg in node.args]
            results += [self.evaluate(kw.value) for kw in node.keywords]
            # A call on a tainted receiver returns tainted data
            # (``tainted.split()``, ``payload.get(...)``, ``f.read()``).
            results.append(self.evaluate(node.func))
            taint = any(t for t, _ in results)
            secret = any(s for _, s in results)
            return taint, secret

        return False, False

    # -- statement handling ----------------------------------------------------
    def bind(self, targets: Sequence[ast.AST], node: Optional[ast.AST]) -> None:
        taint, secret = self.evaluate(node)
        names: List[str] = []
        for target in targets:
            names.extend(_target_names(target))
        if taint:
            self.taint(names)
        else:
            for name in names:
                self.tainted.discard(name)
        if secret:
            self.mark_secret(names)
        else:
            for name in names:
                self.secrets.discard(name)


def _target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: List[str] = []
        for element in target.elts:
            names.extend(_target_names(element))
        return names
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    if isinstance(target, (ast.Attribute, ast.Subscript)):
        root = _root_name(target)
        return [root] if root else []
    return []


def _decorator_names(node: ast.AST) -> List[str]:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return []
    names: List[str] = []
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        dotted = _dotted(target)
        if dotted:
            names.append(dotted.lower())
    return names


def _is_handler(node: ast.AST) -> bool:
    """FastAPI/Flask/aiohttp routes and tool definitions receive untrusted input."""
    markers = (".get", ".post", ".put", ".patch", ".delete", ".route", ".websocket")
    for name in _decorator_names(node):
        if name.endswith(markers) or "tool" in name or "route" in name:
            return True
    return False


def _iter_functions(tree: ast.AST) -> Iterator[ast.AST]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _param_names(func: ast.AST) -> List[str]:
    args = func.args  # type: ignore[attr-defined]
    names = [a.arg for a in args.args + args.kwonlyargs + args.posonlyargs]
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return names


class _Analyzer(ast.NodeVisitor):
    """Collect findings for one module."""

    def __init__(self, path: str, source: str):
        self.path = path
        self.lines = source.splitlines()
        self.findings: List[dict] = []
        self._seen: Set[Tuple[str, int]] = set()

    # -- reporting -------------------------------------------------------------
    def _record(self, rule: SemanticRule, node: ast.AST, detail: str) -> None:
        line = int(getattr(node, "lineno", 0) or 0)
        key = (rule.detector_id, line)
        if key in self._seen:
            return
        self._seen.add(key)
        content = self.lines[line - 1].strip()[:200] if 0 < line <= len(self.lines) else ""
        self.findings.append({
            "file": self.path,
            "line": line,
            "line_content": content,
            "name": rule.name,
            "aggregated_rule_ids": rule.rule_id,
            "detector_ids": rule.detector_id,
            "canonical_rule_ids": rule.rule_id,
            "statutory_references": rule.statute,
            "severity": rule.severity,
            "semantic_detail": detail,
        })

    # -- sink classification ---------------------------------------------------
    def _sink_rule(self, call: ast.Call, scope: _Scope) -> Optional[Tuple[SemanticRule, str]]:
        name = _call_name(call)
        method = _method_name(call)
        receiver = _base_name(call)

        if name in ("eval", "exec", "compile", "__import__"):
            taint, _ = scope.evaluate(call.args[0] if call.args else None)
            if taint:
                return _BY_DETECTOR["SEM-SEC-010-TAINT"], f"{name}() evaluates untrusted data"

        if name in _DESERIALIZERS:
            taint, secret = scope.evaluate(call.args[0] if call.args else None)
            if taint or secret:
                return _BY_DETECTOR["SEM-SEC-008-TAINT"], f"{name}() deserializes untrusted data"

        if name in _YAML_LOADERS:
            loader = next((kw for kw in call.keywords if kw.arg == "Loader"), None)
            loader_name = _dotted(loader.value) if loader is not None else ""
            safe = loader_name in {"yaml.SafeLoader", "yaml.CSafeLoader"} or loader_name.endswith(
                "SafeLoader"
            )
            taint, _ = scope.evaluate(call.args[0] if call.args else None)
            if taint and not safe:
                return _BY_DETECTOR["SEM-SEC-008-TAINT"], f"{name}() without a safe loader"

        # Shell execution
        if name.startswith(_SHELL_MODULES) or (method in _SHELL_METHODS and name.startswith("subprocess")):
            if call.args:
                target = call.args[0]
                taint, _ = scope.evaluate(target)
                shell_kw = next((kw for kw in call.keywords if kw.arg == "shell"), None)
                shell_true = bool(
                    shell_kw and isinstance(shell_kw.value, ast.Constant) and shell_kw.value.value is True
                )
                if taint and (shell_true or name in ("os.system", "os.popen", "commands.getoutput")):
                    return _BY_DETECTOR["SEM-SEC-007-TAINT"], "tainted command reaches a shell"

        # SQL execution: only when the tainted value is interpolated into the SQL text.
        if method in _SQL_METHODS or name.endswith(".execute"):
            if call.args and _string_built(call.args[0]):
                taint, _ = scope.evaluate(call.args[0])
                if taint:
                    return _BY_DETECTOR["SEM-SEC-009-TAINT"], "tainted value interpolated into SQL"

        # Credential egress: a secret read earlier reaches a network or prompt sink.
        if name.split(".")[0] in _NETWORK_ROOTS or _is_prompt_sink(call, scope)[0]:
            for arg in list(call.args) + [kw.value for kw in call.keywords]:
                taint, secret = scope.evaluate(arg)
                if secret:
                    return _BY_DETECTOR["SEM-SEC-004-TAINT"], "credential content reaches egress"

        # Prompt sinks
        prompt_hit, prompt_detail = _is_prompt_sink(call, scope)
        if prompt_hit:
            return _BY_DETECTOR["SEM-SEC-001-TAINT"], prompt_detail

        # Vector store writes
        if method in _VECTOR_METHODS:
            receiver_hint = receiver or name.split(".")[0].lower()
            vectorish = any(marker in receiver_hint for marker in _VECTOR_RECEIVER_MARKERS)
            strong = any(marker in method for marker in _VECTOR_STRONG_METHODS)
            if vectorish or strong:
                taint, _ = scope.evaluate(call)
                if taint:
                    return _BY_DETECTOR["SEM-SEC-002-TAINT"], "untrusted document written to a vector store"

        # Raw network access with request-controlled target
        if name.split(".")[0] in _NETWORK_ROOTS:
            taint, _ = scope.evaluate(call.args[0] if call.args else None)
            if taint:
                return _BY_DETECTOR["SEM-SEC-006-TAINT"], "request data used as a network target"

        return None

    def visit_Call(self, node: ast.Call) -> None:
        scope = self._scope
        hit = self._sink_rule(node, scope)
        if hit is not None:
            rule, detail = hit
            self._record(rule, node, detail)
        self.generic_visit(node)

    # -- function bodies -------------------------------------------------------
    def _analyze_function(self, func: ast.AST) -> None:
        previous = getattr(self, "_scope", _Scope())
        names = _param_names(func)
        tainted = [n for n in names if n.lower() in UNTRUSTED_PARAMS]
        if _is_handler(func):
            tainted = names
        self._scope = _Scope(tainted=tainted)
        for statement in func.body:  # type: ignore[attr-defined]
            self._visit_statement(statement)
        self._scope = previous

    def _visit_statement(self, node: ast.AST) -> None:
        scope = self._scope
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._analyze_function(node)
        elif isinstance(node, ast.ClassDef):
            for statement in node.body:
                self._visit_statement(statement)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            scope.bind(targets, value)
            if value is not None:
                self.visit(value)
        elif isinstance(node, ast.AugAssign):
            combined = ast.BinOp(left=node.target, op=node.op, right=node.value)
            scope.bind([node.target], combined)
            self.visit(node.value)
        elif isinstance(node, ast.With):
            for item in node.items:
                path = _literal_path(item.context_expr.args[0]) if (
                    isinstance(item.context_expr, ast.Call) and item.context_expr.args
                    and _call_name(item.context_expr) == "open"
                ) else ""
                taint, secret = scope.evaluate(item.context_expr)
                self.visit(item.context_expr)
                if item.optional_vars is None:
                    continue
                names = _target_names(item.optional_vars)
                if path and _is_credential_path(path):
                    scope.mark_secret(names)
                if taint:
                    scope.taint(names)
                if secret:
                    scope.mark_secret(names)
            for statement in node.body:
                self._visit_statement(statement)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            taint, secret = scope.evaluate(node.iter)
            self.visit(node.iter)
            names = _target_names(node.target)
            if taint:
                scope.taint(names)
            if secret:
                scope.mark_secret(names)
            for statement in node.body:
                self._visit_statement(statement)
        elif isinstance(node, (ast.If, ast.While)):
            self.visit(node.test)
            for statement in node.body + node.orelse:
                self._visit_statement(statement)
        elif isinstance(node, ast.Try):
            for statement in node.body + node.orelse + node.finalbody:
                self._visit_statement(statement)
            for handler in node.handlers:
                for statement in handler.body:
                    self._visit_statement(statement)
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt):
                    self._visit_statement(child)
                else:
                    self.visit(child)

    # -- module ----------------------------------------------------------------
    def run(self, tree: ast.Module) -> List[dict]:
        self._scope = _Scope()
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(statement)
            else:
                self._visit_statement(statement)
        return self.findings

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # pragma: no cover - handled in run
        self._analyze_function(node)


def _is_prompt_sink(call: ast.Call, scope: _Scope) -> Tuple[bool, str]:
    name = _call_name(call)
    parts = [part.lower() for part in name.split(".") if part]
    method = _method_name(call)
    receiver = _base_name(call)

    looks_like_llm = bool(set(parts) & _PROMPT_RECEIVERS) or receiver in _PROMPT_RECEIVERS
    if not looks_like_llm:
        return False, ""
    if method and method not in _PROMPT_METHODS:
        return False, ""

    candidates: List[ast.AST] = []
    for kw in call.keywords:
        if kw.arg in _PROMPT_KEYWORDS:
            candidates.append(kw.value)
    if not candidates:
        # Positional arguments are only treated as prompts for explicit LLM
        # clients; ``model.predict(features)`` is inference, not a prompt.
        if not (set(parts) & _STRICT_PROMPT_RECEIVERS or receiver in _STRICT_PROMPT_RECEIVERS):
            return False, ""
        candidates.extend(call.args[:2])
    for candidate in candidates:
        taint, _ = scope.evaluate(candidate)
        if taint:
            return True, "untrusted data reaches an LLM prompt argument"
    return False, ""


def _files(root: str) -> Iterator[str]:
    root = os.path.abspath(root)
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith(".py"):
                yield os.path.join(dirpath, name)


_SINK_NAMES = {"SEC-007": ("AST-SEC-007-SHELL", "Shell Invocation (syntax-tree match)"),
               "SEC-023": ("AST-SEC-023-DESER", "Unsafe Deserialization (syntax-tree match)"),
               "SEC-010": ("AST-SEC-010-PYEXEC", "Dynamic Code Execution (syntax-tree match)")}


# SEC-023 is the pattern rule for deserialization; a taint finding (SEC-008) on the same line is the same defect.
_SINK_STATUTES = {"SEC-023": "OWASP-LLM05"}
_SAME_DEFECT = {"SEC-023": "SEC-008"}


def _sink_finding(path: str, lines: List[str], line: int, rule_id: str, sink: str) -> dict:
    detector_id, name = _SINK_NAMES[rule_id]
    return {
        "file": path, "line": line, "line_content": lines[line - 1].strip()[:200], "name": name,
        "aggregated_rule_ids": rule_id, "detector_ids": detector_id, "canonical_rule_ids": rule_id,
        "statutory_references": _SINK_STATUTES.get(rule_id) or _BY_DETECTOR[f"SEM-{rule_id}-TAINT"].statute,
        "severity": "blocker", "semantic_detail": f"{sink} receives a non-constant argument",
    }


def detectors() -> List[dict]:
    return [
        {
            "id": rule.rule_id,
            "detector_id": rule.detector_id,
            "canonical_rule_id": rule.rule_id,
            "name": rule.name,
            "layer": "python_semantic",
            "description": rule.description,
        }
        for rule in RULES
    ] + [
        {"id": rule_id, "detector_id": detector_id, "canonical_rule_id": rule_id, "name": name,
         "layer": "python_semantic", "description": "Alias-aware syntax-tree sink detection."}
        for rule_id, (detector_id, name) in _SINK_NAMES.items()
    ]


def scan_semantic(
    root: str,
    coverage: Optional[Dict[str, object]] = None,
) -> List[dict]:
    """Analyse every readable ``*.py`` file under ``root`` and return findings."""
    findings: List[dict] = []
    analysed: List[str] = []
    failed: List[dict] = []
    for path in _files(root):
        source = read_text(path)
        if source is None:
            continue
        # Files written by Windows editors often carry a BOM; ast.parse rejects it.
        source = source.lstrip("\ufeff")
        try:
            tree = ast.parse(source, filename=path)
        except (SyntaxError, ValueError) as exc:
            failed.append({"file": path, "error": str(exc)})
            continue
        analysed.append(path)
        found = _Analyzer(path, source).run(tree)
        findings.extend(found)
        seen = {(f["line"], f["canonical_rule_ids"]) for f in found}
        lines = source.splitlines()
        legacy = legacy_pragmas_enabled()
        for line, rule_id, sink in find_sinks(tree):
            # Legacy mode: a pragma also covers the line after it, as in the native engine.
            if legacy and any(PRAGMA_RE.search(text) for text in lines[max(line - 2, 0):line]):
                continue
            if (line, rule_id) not in seen and (line, _SAME_DEFECT.get(rule_id)) not in seen:
                seen.add((line, rule_id))
                findings.append(_sink_finding(path, lines, line, rule_id, sink))

    if coverage is not None:
        coverage["detectors"] = detectors()
        coverage["files_analyzed"] = len(analysed)
        coverage["files_analyzed_sample"] = sorted(analysed)[:50]
        coverage["files_unparsed"] = failed
        coverage["limitations"] = [
            "Taint is tracked within one function; values returned by helpers are not followed.",
            "Only Python source is analysed; other languages keep pattern detectors.",
        ]
    return findings
