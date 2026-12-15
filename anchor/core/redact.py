
"""Remove credential material from text before it is printed or stored."""
import re

_TOKENS = re.compile(
    r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{8,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*")
_ASSIGNED = re.compile(
    r"""(?i)((?:api[_-]?key|secret|token|passw(?:or)?d|credential|authorization)[\w.\]'"]*\s*(?:==|[:=])\s*[rbf]?)"""
    r"""(["'])(.+?)\2""")
_URL_CREDENTIALS = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@\"']+:)[^\s@/\"']+(@)")
_BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]{8,}")
MASK = "****REDACTED****"


def redact(text: str) -> str:
    text = _ASSIGNED.sub(lambda m: f"{m[1]}{m[2]}{MASK}{m[2]}", text)
    text = _BEARER.sub(lambda m: m[1] + MASK, text)
    text = _URL_CREDENTIALS.sub(lambda m: m[1] + MASK + m[2], text)
    return _TOKENS.sub(MASK, text)
