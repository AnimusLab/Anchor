"""
anchor/runtime/interceptors/framework.py

Layer 1: SDK-specific framework wrappers.

Uses `wrapt` for transparent, signature-preserving patches on the most
commonly used AI provider Python SDKs.

Each wrapper:
  1. Extracts the prompt from the kwargs
  2. Runs it through PromptScanner
  3. Either blocks (raises AnchorViolationError) or passes through
  4. Wraps the response for output scanning

Supported SDKs:
  openai, anthropic, google-generativeai, langchain (openai/anthropic/google),
  ollama, groq, cohere, mistralai, transformers (HuggingFace pipeline)

Graceful degradation: if a SDK is not installed, its patch is silently skipped.
"""

from __future__ import annotations

import importlib
import logging
from typing import Any, Optional

from anchor.runtime.interceptors.base import (
    AnchorViolationError, Finding, InterceptorMode,
    PromptScanResult, ResponseScanResult, SessionStats,
)
from anchor.runtime.interceptors.output_scanner import scan_response

logger = logging.getLogger("anchor.runtime.framework")

# Injected by runtime/__init__.py
_mode:  InterceptorMode = InterceptorMode.BLOCK
_stats: Optional[SessionStats]  = None
_active_patches: list[str]      = []   # list of provider names successfully patched

# (owner, attribute, original) captured before each wrapt patch, so deactivate()
# can restore the SDK instead of only clearing the "active" flag.
_original_patches: list[tuple[Any, str, Any]] = []


def _record_target(module_path: str, target: str) -> None:
    """Remember an attribute about to be patched so it can be restored later."""
    try:
        owner: Any = importlib.import_module(module_path)
        parts = target.split(".")
        for part in parts[:-1]:
            owner = getattr(owner, part)
        attribute = parts[-1]
        _original_patches.append((owner, attribute, getattr(owner, attribute)))
    except Exception as exc:  # pragma: no cover - best effort, patch still applies
        logger.debug(f"[Anchor] Could not record original for {module_path}.{target}: {exc}")


# ---------------------------------------------------------------------------
# Shared scan logic
# ---------------------------------------------------------------------------

def _scan_messages(messages: list, provider: str) -> PromptScanResult:
    """Build a combined text from a messages list and scan it."""
    parts = []
    for msg in messages:
        if isinstance(msg, dict):
            content = msg.get("content", "")
            role    = msg.get("role", "?")
        elif hasattr(msg, "content"):
            content = msg.content
            role    = getattr(msg, "role", "?")
        else:
            content = str(msg)
            role    = "?"
        if isinstance(content, str):
            parts.append(f"[{role}] {content}")
        elif isinstance(content, list):
            # Multi-part content blocks: [{"type": "text", "text": "..."}]
            for block in content:
                text = block.get("text") if isinstance(block, dict) else getattr(block, "text", None)
                if isinstance(text, str):
                    parts.append(f"[{role}] {text}")
    return _scan_text("\n".join(parts), provider)


def _scan_text(text: str, provider: str) -> PromptScanResult:
    """Scan arbitrary text and return PromptScanResult."""
    from anchor.runtime.interceptors.prompt_scanner import scan_prompt

    return scan_prompt(text, provider, _mode)


def _handle(result: PromptScanResult) -> None:
    """Apply mode semantics and update stats."""
    if _stats:
        _stats.record_prompt(result)

    if not result.is_flagged:
        return

    top = result.top_finding
    msg = (
        f"[Anchor] {result.provider}: {top.rule_id} — {top.message}"
        if top else f"[Anchor] {result.provider}: policy violation"
    )

    if result.is_blocked:
        logger.error(msg)
        raise AnchorViolationError(
            message  = top.message if top else "Policy violation",
            rule_id  = top.rule_id if top else "UNKNOWN",
            provider = result.provider,
            preview  = top.snippet if top else "",
        )
    elif _mode == InterceptorMode.WARN:
        logger.warning(msg)
    else:
        logger.info(msg)


def _handle_response(text: str, provider: str) -> None:
    result = scan_response(text, provider)
    if _stats:
        _stats.record_response(result)
    if not result.is_flagged:
        return
    top = result.findings[0]
    msg = f"[Anchor] {provider} response: {top.rule_id} — {top.message}"
    blocker = next((f for f in result.findings if f.severity == "blocker"), None)
    if _mode == InterceptorMode.BLOCK and blocker:
        logger.error(msg)
        raise AnchorViolationError(
            message  = blocker.message,
            rule_id  = blocker.rule_id,
            provider = provider,
            preview  = blocker.snippet,
        )
    if _mode == InterceptorMode.AUDIT:
        logger.info(msg)  # audit mode never prints or interrupts
    else:
        logger.warning(msg)


# ---------------------------------------------------------------------------
# SDK patches
# ---------------------------------------------------------------------------

def _patch_openai() -> bool:
    try:
        import wrapt
        import openai

        _record_target("openai.resources.chat.completions", "Completions.create")

        @wrapt.patch_function_wrapper(
            "openai.resources.chat.completions", "Completions.create"
        )
        def _openai_create(wrapped, instance, args, kwargs):
            messages = kwargs.get("messages", [])
            _handle(_scan_messages(messages, "openai"))
            response = wrapped(*args, **kwargs)
            # Extract text from ChatCompletion response
            try:
                text = response.choices[0].message.content or ""
                if text:
                    _handle_response(text, "openai")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: openai.chat.completions.create")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch openai: {e}")
        return False


def _patch_anthropic() -> bool:
    try:
        import wrapt
        import anthropic  # noqa: F401

        _record_target("anthropic.resources.messages", "Messages.create")

        @wrapt.patch_function_wrapper(
            "anthropic.resources.messages", "Messages.create"
        )
        def _anthropic_create(wrapped, instance, args, kwargs):
            messages = kwargs.get("messages", [])
            system   = kwargs.get("system", "")
            text     = f"[system] {system}\n" if system else ""
            text    += "\n".join(
                f"[{m.get('role','?')}] {m.get('content','')}"
                for m in messages
            )
            _handle(_scan_text(text, "anthropic"))
            response = wrapped(*args, **kwargs)
            try:
                out = response.content[0].text if response.content else ""
                if out:
                    _handle_response(out, "anthropic")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: anthropic.messages.create")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch anthropic: {e}")
        return False


def _patch_google_genai() -> bool:
    try:
        import wrapt
        import google.generativeai  # noqa: F401

        _record_target(
            "google.generativeai.generative_models", "GenerativeModel.generate_content"
        )

        @wrapt.patch_function_wrapper(
            "google.generativeai.generative_models", "GenerativeModel.generate_content"
        )
        def _genai_generate(wrapped, instance, args, kwargs):
            contents = args[0] if args else kwargs.get("contents", "")
            text     = contents if isinstance(contents, str) else str(contents)
            _handle(_scan_text(text, "google-gemini"))
            response = wrapped(*args, **kwargs)
            try:
                out = response.text or ""
                if out:
                    _handle_response(out, "google-gemini")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: google.generativeai.GenerativeModel.generate_content")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch google-generativeai: {e}")
        return False


def _patch_langchain() -> bool:
    """
    Patch LangChain's BaseChatModel.invoke — covers langchain_openai,
    langchain_anthropic, langchain_google_genai, etc. in one shot.
    """
    try:
        import wrapt
        import langchain.schema.language_model  # noqa: F401

        _record_target("langchain.schema.language_model", "BaseLanguageModel.invoke")

        @wrapt.patch_function_wrapper(
            "langchain.schema.language_model", "BaseLanguageModel.invoke"
        )
        def _lc_invoke(wrapped, instance, args, kwargs):
            prompt = args[0] if args else kwargs.get("input", "")
            text   = prompt if isinstance(prompt, str) else str(prompt)
            _handle(_scan_text(text, "langchain"))
            response = wrapped(*args, **kwargs)
            try:
                out = response.content if hasattr(response, "content") else str(response)
                if out:
                    _handle_response(out, "langchain")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: langchain BaseLanguageModel.invoke")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch langchain: {e}")
        return False


def _patch_ollama() -> bool:
    try:
        import wrapt
        import ollama  # noqa: F401

        _record_target("ollama", "chat")

        @wrapt.patch_function_wrapper("ollama", "chat")
        def _ollama_chat(wrapped, instance, args, kwargs):
            messages = kwargs.get("messages", [])
            _handle(_scan_messages(messages, "ollama"))
            response = wrapped(*args, **kwargs)
            try:
                out = response.get("message", {}).get("content", "")
                if out:
                    _handle_response(out, "ollama")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: ollama.chat")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch ollama: {e}")
        return False


def _patch_groq() -> bool:
    try:
        import wrapt
        import groq  # noqa: F401

        _record_target("groq.resources.chat.completions", "Completions.create")

        @wrapt.patch_function_wrapper(
            "groq.resources.chat.completions", "Completions.create"
        )
        def _groq_create(wrapped, instance, args, kwargs):
            messages = kwargs.get("messages", [])
            _handle(_scan_messages(messages, "groq"))
            response = wrapped(*args, **kwargs)
            try:
                out = response.choices[0].message.content or ""
                if out:
                    _handle_response(out, "groq")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: groq.chat.completions.create")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch groq: {e}")
        return False


def _patch_cohere() -> bool:
    try:
        import wrapt
        import cohere  # noqa: F401

        _record_target("cohere.client", "Client.chat")

        @wrapt.patch_function_wrapper("cohere.client", "Client.chat")
        def _cohere_chat(wrapped, instance, args, kwargs):
            message = kwargs.get("message", args[0] if args else "")
            if isinstance(message, str):
                _handle(_scan_text(message, "cohere"))
            response = wrapped(*args, **kwargs)
            try:
                out = response.text or ""
                if out:
                    _handle_response(out, "cohere")
            except AnchorViolationError:
                raise  # block-mode response verdicts must reach the caller
            except Exception:
                pass
            return response

        logger.info("[Anchor] Patched: cohere.Client.chat")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch cohere: {e}")
        return False


def _patch_mistral() -> bool:
    try:
        import wrapt
        import mistralai  # noqa: F401

        _record_target("mistralai.client", "MistralClient.chat")

        @wrapt.patch_function_wrapper(
            "mistralai.client", "MistralClient.chat"
        )
        def _mistral_chat(wrapped, instance, args, kwargs):
            messages = kwargs.get("messages", [])
            _handle(_scan_messages(messages, "mistral"))
            return wrapped(*args, **kwargs)

        logger.info("[Anchor] Patched: mistralai.MistralClient.chat")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch mistralai: {e}")
        return False


def _patch_transformers() -> bool:
    """
    Patch HuggingFace transformers Pipeline.__call__ to scan the
    'text_inputs' / first positional argument.
    """
    try:
        import wrapt
        import transformers  # noqa: F401

        _record_target("transformers.pipelines.base", "Pipeline.__call__")

        @wrapt.patch_function_wrapper("transformers.pipelines.base", "Pipeline.__call__")
        def _pipeline_call(wrapped, instance, args, kwargs):
            inputs = args[0] if args else kwargs.get("inputs", "")
            text   = inputs if isinstance(inputs, str) else " ".join(
                str(i) for i in inputs
            ) if isinstance(inputs, list) else str(inputs)
            _handle(_scan_text(text, "huggingface-transformers"))
            return wrapped(*args, **kwargs)

        logger.info("[Anchor] Patched: transformers.Pipeline.__call__")
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.debug(f"[Anchor] Could not patch transformers: {e}")
        return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

_SDK_PATCHERS = [
    ("openai",       _patch_openai),
    ("anthropic",    _patch_anthropic),
    ("google-genai", _patch_google_genai),
    ("langchain",    _patch_langchain),
    ("ollama",       _patch_ollama),
    ("groq",         _patch_groq),
    ("cohere",       _patch_cohere),
    ("mistral",      _patch_mistral),
    ("transformers", _patch_transformers),
]


def activate_framework_patches(mode: InterceptorMode,
                                stats: SessionStats) -> list[str]:
    """
    Install SDK-specific patches for all installed AI libraries.

    Returns a list of provider names that were successfully patched.
    This function requires `wrapt` to be installed.
    """
    global _mode, _stats, _active_patches

    _mode  = mode
    _stats = stats

    try:
        import wrapt  # noqa: F401  — must be present, verified here
    except ImportError:
        logger.warning(
            "[Anchor] `wrapt` not installed. SDK-specific patches skipped. "
            "Install it with: pip install wrapt"
        )
        return []

    patched = []
    for name, patcher in _SDK_PATCHERS:
        if patcher():
            patched.append(name)

    _active_patches = patched
    return patched


def deactivate_framework_patches() -> None:
    """Restore every SDK attribute captured by ``_record_target``."""
    global _active_patches

    while _original_patches:
        owner, attribute, original = _original_patches.pop()
        try:
            setattr(owner, attribute, original)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug(
                f"[Anchor] Could not restore {attribute!r}: {exc}"
            )
    _active_patches = []


def get_active_patches() -> list[str]:
    return list(_active_patches)
