"""Framework-neutral, zero-dependency adapters for enforcing FVK Agent Guard."""

from __future__ import annotations

import inspect
import json
import math
import traceback
import uuid
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from fvk.agent_guard import AgentGuardError, _safe_label, inspect_agent_payload


def _discard_exception(error: BaseException) -> None:
    """Detach an internal inspection failure from payload-bearing traceback frames."""
    pending = [error]
    seen = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if current.__cause__ is not None:
            pending.append(current.__cause__)
        if current.__context__ is not None:
            pending.append(current.__context__)
        if current.__traceback__ is not None:
            traceback.clear_frames(current.__traceback__)
        current.__traceback__ = None
        current.__cause__ = None
        current.__context__ = None


class AgentGuardBlockedError(AgentGuardError):
    """Raised when Agent Guard blocks a model/tool boundary transition."""

    def __init__(self, report: Dict[str, Any]) -> None:
        self.stage = report.get("stage", "unknown")
        self.finding_count = report.get("finding_count", 0)
        self.finding_ids = tuple(
            item["id"]
            for item in report.get("findings", [])
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        )
        super().__init__(
            "Agent Guard blocked stage {0!r} ({1} finding(s)); payload content was not included.".format(
                self.stage, self.finding_count
            )
        )


def _payload_text(payload: Any) -> str:
    """Flatten supported payloads while preserving every string verbatim.

    JSON escaping is intentionally avoided: escaping quotes inside a credential
    can change what text-based detectors see. Keys are retained as context and
    scalar string values are emitted without repr()/JSON quoting.
    """
    if type(payload) is str:
        return payload
    if type(payload) is bytes:
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AgentGuardError("Adapter payload bytes must contain valid UTF-8") from exc

    parts = []
    total_bytes = 0
    visited_nodes = 0
    active_containers = set()
    max_depth = 64
    max_nodes = 100_000
    max_bytes = 10_000_000

    def append(label: str, value: str) -> None:
        nonlocal total_bytes
        if len(label) + len(value) > max_bytes:
            raise AgentGuardError("Structured adapter payload exceeds the 10 MB serialization limit")
        line = "{0}: {1}".format(label, value) if label else value
        try:
            encoded_size = len(line.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise AgentGuardError("Adapter payload contains invalid Unicode text") from exc
        total_bytes += encoded_size + 1
        if total_bytes > max_bytes:
            raise AgentGuardError("Structured adapter payload exceeds the 10 MB serialization limit")
        parts.append(line)

    def visit(value: Any, path: str, depth: int) -> None:
        nonlocal visited_nodes
        visited_nodes += 1
        if visited_nodes > max_nodes or depth > max_depth:
            raise AgentGuardError("Structured adapter payload exceeds its nesting or item limit")

        if type(value) is str:
            append(path, value)
            return
        if type(value) is bytes:
            try:
                append(path, value.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise AgentGuardError("Structured adapter payload bytes must contain valid UTF-8") from exc
            return
        if type(value) is dict:
            identity = id(value)
            if identity in active_containers:
                raise AgentGuardError("Structured adapter payload contains a circular reference")
            active_containers.add(identity)
            try:
                keys = list(value)
                if not all(type(key) is str for key in keys):
                    raise AgentGuardError("Structured adapter payload object keys must be strings")
                if not keys:
                    append(path, "{}")
                for key in sorted(keys):
                    child_path = "{0}.{1}".format(path, key) if path else key
                    visit(value[key], child_path, depth + 1)
            finally:
                active_containers.remove(identity)
            return
        if type(value) in (list, tuple):
            identity = id(value)
            if identity in active_containers:
                raise AgentGuardError("Structured adapter payload contains a circular reference")
            active_containers.add(identity)
            try:
                if not value:
                    append(path, "[]")
                for index, item in enumerate(value):
                    child_path = "{0}[{1}]".format(path, index) if path else "[{0}]".format(index)
                    visit(item, child_path, depth + 1)
            finally:
                active_containers.remove(identity)
            return
        if value is None or type(value) in (bool, int, float):
            if isinstance(value, float) and not math.isfinite(value):
                raise AgentGuardError("Structured adapter payload contains a non-finite number")
            try:
                rendered = json.dumps(value, allow_nan=False, separators=(",", ":"))
            except (TypeError, ValueError) as exc:
                raise AgentGuardError("Structured adapter payload contains an unsupported value") from exc
            append(path, rendered)
            return
        raise AgentGuardError(
            "Adapter payload must contain only UTF-8 text/bytes and JSON-compatible values; refusing an incomplete inspection"
        )

    visit(payload, "", 0)
    return "\n".join(parts)


def _tool_arguments(
    tool: Callable[..., Any], args: Tuple[Any, ...], kwargs: Dict[str, Any]
) -> Dict[str, Any]:
    """Bind arguments to the callable signature, including implicit defaults."""
    try:
        bound = inspect.signature(tool).bind(*args, **kwargs)
        bound.apply_defaults()
    except (AttributeError, TypeError, ValueError) as exc:
        raise AgentGuardError(
            "Could not bind complete tool arguments for inspection; refusing to invoke the tool"
        ) from exc
    return dict(bound.arguments)


def _try_tool_arguments(
    tool: Callable[..., Any], args: Tuple[Any, ...], kwargs: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    try:
        return _tool_arguments(tool, args, kwargs)
    except Exception as error:
        _discard_exception(error)
        return None


def _tool_exception_text(error: Exception) -> Optional[str]:
    """Render exception type, message and chained traceback for result inspection."""
    try:
        return "".join(traceback.format_exception(type(error), error, error.__traceback__))
    except Exception:
        return None


class AgentGuardAdapter:
    """Enforce the v1.2 Agent Guard contract at a Python agent/tool lifecycle.

    The adapter reuses the existing local scanner, policy and HMAC audit ledger.
    It does not import or depend on any agent framework. Keep the adapter and
    wrapped callables in trusted application code, outside the agent's control.
    """

    def __init__(
        self,
        project_root: Optional[Path] = None,
        agent_id: str = "generic",
        session_id: Optional[str] = None,
    ) -> None:
        self.project_root = Path(project_root or Path.cwd()).resolve()
        self.agent_id = _safe_label(agent_id, "agent_id", "generic")
        self.session_id = _safe_label(session_id, "session_id", uuid.uuid4().hex)

    def inspect(self, stage: str, payload: Any) -> Dict[str, Any]:
        """Inspect and audit text or structured payload; return the v1.2-compatible report."""
        text: Optional[str] = None
        serialization_failed = False
        try:
            text = _payload_text(payload)
        except Exception as error:
            _discard_exception(error)
            serialization_failed = True

        if serialization_failed or text is None:
            payload = None
            raise AgentGuardError("Adapter payload could not be serialized safely; refusing the transition")

        report: Optional[Dict[str, Any]] = None
        inspection_failed = False
        try:
            report = inspect_agent_payload(
                text,
                stage=stage,
                agent_id=self.agent_id,
                session_id=self.session_id,
                project_root=self.project_root,
            )
        except Exception as error:
            _discard_exception(error)
            inspection_failed = True

        text = ""
        payload = None
        if inspection_failed or report is None:
            raise AgentGuardError("Agent Guard inspection or audit failed; refusing the transition")
        return report

    def enforce(self, stage: str, payload: Any) -> Dict[str, Any]:
        """Inspect/audit a boundary and raise if the configured block policy rejects it."""
        report = self.inspect(stage, payload)
        if report["blocked"]:
            payload = None
            raise AgentGuardBlockedError(report)
        return report

    def _try_inspect(self, stage: str, payload: Any) -> Optional[Dict[str, Any]]:
        """Return a report or None after sanitizing any inspection/audit failure."""
        try:
            return self.inspect(stage, payload)
        except Exception as error:
            _discard_exception(error)
            return None

    def _inspect_tool_exception(self, error: Exception) -> Optional[Dict[str, Any]]:
        rendered = _tool_exception_text(error)
        if rendered is None:
            return None
        report = self._try_inspect("tool_result", {"tool_exception": rendered})
        rendered = ""
        return report

    def guard_tool(self, tool: Callable[..., Any]) -> Callable[..., Any]:
        """Wrap a sync or async tool, checking arguments before and result after execution.

        Tool arguments and results must be UTF-8 text/bytes or nested JSON-compatible
        values; structured strings are flattened verbatim rather than JSON-escaped.
        For bound instance methods, pass the bound method (``obj.method``) so the
        instance itself is not mistaken for a tool argument.
        """
        if not (inspect.isfunction(tool) or inspect.ismethod(tool)):
            raise AgentGuardError("guard_tool expects a Python function or bound method")

        if inspect.iscoroutinefunction(tool):

            @wraps(tool)
            async def guarded_async(*args: Any, **kwargs: Any) -> Any:
                bound_arguments = _try_tool_arguments(tool, args, kwargs)
                if bound_arguments is None:
                    args = ()
                    kwargs = {}
                    raise AgentGuardError("Could not bind complete tool arguments; tool was not invoked")
                argument_report = self._try_inspect("tool_arguments", bound_arguments)
                bound_arguments = None
                if argument_report is None or argument_report["blocked"]:
                    args = ()
                    kwargs = {}
                    if argument_report is None:
                        raise AgentGuardError("Agent Guard could not inspect tool arguments; tool was not invoked")
                    raise AgentGuardBlockedError(argument_report)

                result: Any = None
                tool_error: Optional[Exception] = None
                try:
                    result = await tool(*args, **kwargs)
                except Exception as exc:
                    tool_error = exc
                if tool_error is not None:
                    exception_report = self._inspect_tool_exception(tool_error)
                    if exception_report is None or exception_report["blocked"]:
                        tool_error = None
                        args = ()
                        kwargs = {}
                        if exception_report is None:
                            raise AgentGuardError("Agent Guard could not audit the tool exception; original exception suppressed")
                        raise AgentGuardBlockedError(exception_report)
                    raise tool_error.with_traceback(tool_error.__traceback__)

                result_report = self._try_inspect("tool_result", result)
                if result_report is None or result_report["blocked"]:
                    result = None
                    args = ()
                    kwargs = {}
                    if result_report is None:
                        raise AgentGuardError("Agent Guard could not inspect the tool result; result suppressed")
                    raise AgentGuardBlockedError(result_report)
                return result

            return guarded_async

        @wraps(tool)
        def guarded_sync(*args: Any, **kwargs: Any) -> Any:
            bound_arguments = _try_tool_arguments(tool, args, kwargs)
            if bound_arguments is None:
                args = ()
                kwargs = {}
                raise AgentGuardError("Could not bind complete tool arguments; tool was not invoked")
            argument_report = self._try_inspect("tool_arguments", bound_arguments)
            bound_arguments = None
            if argument_report is None or argument_report["blocked"]:
                args = ()
                kwargs = {}
                if argument_report is None:
                    raise AgentGuardError("Agent Guard could not inspect tool arguments; tool was not invoked")
                raise AgentGuardBlockedError(argument_report)

            result: Any = None
            tool_error: Optional[Exception] = None
            try:
                result = tool(*args, **kwargs)
            except Exception as exc:
                tool_error = exc
            if tool_error is not None:
                exception_report = self._inspect_tool_exception(tool_error)
                if exception_report is None or exception_report["blocked"]:
                    tool_error = None
                    args = ()
                    kwargs = {}
                    if exception_report is None:
                        raise AgentGuardError("Agent Guard could not audit the tool exception; original exception suppressed")
                    raise AgentGuardBlockedError(exception_report)
                raise tool_error.with_traceback(tool_error.__traceback__)

            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                result = None
                args = ()
                kwargs = {}
                raise AgentGuardError(
                    "Synchronous guarded tool returned an awaitable; declare it with async def so its result can be inspected"
                )
            result_report = self._try_inspect("tool_result", result)
            if result_report is None or result_report["blocked"]:
                result = None
                args = ()
                kwargs = {}
                if result_report is None:
                    raise AgentGuardError("Agent Guard could not inspect the tool result; result suppressed")
                raise AgentGuardBlockedError(result_report)
            return result

        return guarded_sync
