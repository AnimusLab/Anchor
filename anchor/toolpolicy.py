
"""Deny-by-default argument authorization for agent tools.

Pattern matching can only block what it recognises. A tool policy states what is
allowed, and everything else is refused before the function runs.

    @tool_policy(table=OneOf("orders", "users"), limit=IntRange(1, 100))
    def read_rows(table, limit): ...
"""
from __future__ import annotations

import functools
import inspect
import math
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

__all__ = ["tool_policy", "OneOf", "IntRange", "NumberRange", "Matches", "PathWithin", "HttpsHost",
           "PolicyViolation"]


class PolicyViolation(PermissionError):
    """A call did not satisfy its declared policy."""


class OneOf:
    def __init__(self, *values):
        self.values = values

    def __call__(self, value):
        return any(type(value) is type(v) and value == v for v in self.values)


class IntRange:
    def __init__(self, low: int, high: int):
        self.low, self.high = low, high

    def __call__(self, value):
        return type(value) is int and self.low <= value <= self.high


class NumberRange:
    def __init__(self, low: float, high: float):
        self.low, self.high = low, high

    def __call__(self, value):
        return type(value) in (int, float) and math.isfinite(value) and self.low <= value <= self.high


class Matches:
    def __init__(self, pattern: str, max_length: int = 256):
        self.pattern, self.max_length = re.compile(pattern), max_length

    def __call__(self, value):
        return type(value) is str and len(value) <= self.max_length and self.pattern.fullmatch(value) is not None


class PathWithin:
    """The resolved path (symlinks followed) must stay under ``root``. Check again at open time if
    the directory is writable by untrusted code."""

    def __init__(self, root: str):
        self.root = Path(root).resolve()

    def __call__(self, value):
        if not isinstance(value, (str, os.PathLike)) or "\x00" in os.fspath(value):
            return False
        return (self.root / value).resolve().is_relative_to(self.root)


class HttpsHost:
    """Exact host allowlist. Redirects must be disabled or re-checked by the tool."""

    def __init__(self, *hosts: str):
        self.hosts = frozenset(h.lower() for h in hosts)

    def __call__(self, value):
        if type(value) is not str or any(c <= " " or c == "\\" for c in value):
            return False
        try:
            url = urlsplit(value)
            port = url.port
        except ValueError:
            return False
        return (url.scheme == "https" and url.username is None and url.password is None
                and port in (None, 443) and (url.hostname or "") in self.hosts)


def tool_policy(**rules):
    """Require one validator for every parameter. Misconfiguration fails at import time."""

    def decorate(func):
        signature = inspect.signature(func)
        if any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in signature.parameters.values()):
            raise TypeError(f"{func.__qualname__}: *args/**kwargs cannot be authorized")
        parameters = set(signature.parameters)
        names = list(signature.parameters)
        # The receiver of a method is not caller-controlled input.
        if names[:1] in (["self"], ["cls"]) and "." in func.__qualname__ and names[0] not in rules:
            parameters.discard(names[0])
        if set(rules) != parameters:
            raise TypeError(f"{func.__qualname__}: rules {sorted(rules)} must match parameters "
                            f"{sorted(parameters)}")

        def check(args, kwargs):
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            for name, value in bound.arguments.items():
                if name not in rules:
                    continue
                if rules[name](value) is not True:
                    raise PolicyViolation(f"{func.__qualname__}: argument '{name}' is not allowed by policy")
            return bound

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs):
                bound = check(args, kwargs)
                return await func(*bound.args, **bound.kwargs)
            return async_wrapper

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            bound = check(args, kwargs)
            return func(*bound.args, **bound.kwargs)
        return wrapper

    return decorate
