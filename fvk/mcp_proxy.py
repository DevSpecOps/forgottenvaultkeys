"""Zero-dependency MCP stdio bridge with Agent Guard tool-boundary enforcement."""

from __future__ import annotations

import copy
import fnmatch
import json
import math
import queue

# The CLI launches only the explicitly configured MCP server using a discrete argv list.
import subprocess  # nosec B404
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple, cast

from fvk.agent_adapter import AgentGuardAdapter, AgentGuardBlockedError
from fvk.agent_guard import AgentGuardError
from fvk.agent_policy import record_mcp_tool_policy_decision
from fvk.config import FVKConfigError, load_config

MAX_MCP_LINE_BYTES = 16 * 1024 * 1024
CURRENT_MCP_VERSION = "2026-07-28"
LEGACY_MCP_VERSION = "2025-11-25"
DISCOVERY_TIMEOUT_SECONDS = 1.5
MAX_PENDING_REQUESTS = 1024
CLIENT_QUEUE_DEPTH = 4
STDERR_BUFFER_CHUNK = 64 * 1024
_PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"


class MCPProxyError(RuntimeError):
    """Raised when the MCP stdio bridge cannot preserve its protocol contract."""


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ValueError("non-finite JSON number")


def _parse_message(raw: bytes, direction: str) -> Dict[str, Any]:
    if len(raw) > MAX_MCP_LINE_BYTES:
        raise MCPProxyError("MCP {0} message exceeds the 16 MiB line limit".format(direction))
    if not raw.endswith(b"\n"):
        raise MCPProxyError("MCP {0} message is not newline terminated".format(direction))
    try:
        text = raw[:-1].decode("utf-8")
        if text.endswith("\r"):
            text = text[:-1]
        message = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise MCPProxyError("MCP {0} message is not valid UTF-8 JSON".format(direction)) from exc
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise MCPProxyError("MCP {0} message must be a JSON-RPC 2.0 object".format(direction))
    has_method = isinstance(message.get("method"), str)
    has_id = "id" in message
    has_result = "result" in message
    has_error = "error" in message
    if has_method:
        if has_id and not _valid_request_id(message.get("id")):
            raise MCPProxyError("MCP {0} request has an invalid JSON-RPC request ID".format(direction))
        if has_result or has_error:
            raise MCPProxyError("MCP {0} request/notification contains a response field".format(direction))
    elif has_id and has_result and not has_error:
        if not _valid_request_id(message.get("id")):
            raise MCPProxyError("MCP {0} response has an invalid JSON-RPC request ID".format(direction))
    elif has_id and has_error and not has_result:
        if not _valid_request_id(message.get("id")):
            raise MCPProxyError("MCP {0} response has an invalid JSON-RPC request ID".format(direction))
        error = message.get("error")
        if (
            not isinstance(error, dict)
            or isinstance(error.get("code"), bool)
            or not isinstance(error.get("code"), int)
            or not isinstance(error.get("message"), str)
            or not error.get("message")
        ):
            raise MCPProxyError("MCP {0} JSON-RPC error response has an invalid error object".format(direction))
    else:
        raise MCPProxyError("MCP {0} message is not a request, notification or response".format(direction))
    return message


def _valid_request_id(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, str):
        return True
    if type(value) is int:
        return True
    if type(value) is float:
        return math.isfinite(value)
    return False


def _id_key(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _encode_message(message: Dict[str, Any]) -> bytes:
    try:
        rendered = json.dumps(
            message,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        encoded = rendered.encode("utf-8") + b"\n"
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise MCPProxyError("FVK could not serialize a safe MCP response") from exc
    if len(encoded) > MAX_MCP_LINE_BYTES:
        raise MCPProxyError("FVK-generated MCP response exceeds the 16 MiB line limit")
    return encoded


def _request_is_modern(message: Dict[str, Any], legacy_peer: bool) -> bool:
    metadata = message.get("_meta")
    version = metadata.get(_PROTOCOL_VERSION_KEY) if isinstance(metadata, dict) else None
    if not isinstance(version, str):
        return False
    # Protocol versions use ISO dates. 2026-07-28 introduced complete-result
    # discriminators; older revisions retain the legacy content/isError shape.
    if len(version) != 10 or version[4:5] != "-" or version[7:8] != "-":
        return False
    try:
        year, month, day = (int(part) for part in version.split("-"))
        return (year, month, day) >= (2026, 7, 28)
    except (TypeError, ValueError):
        return False


def _json_rpc_error(request_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _tool_execution_error(request_id: Any, modern: bool, message: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }
    if modern:
        result = {"resultType": "complete", **result}
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _scan_result_payload(result: Any) -> Any:
    """Include a concatenated content view so findings spanning content blocks are visible."""
    parts: List[str] = []
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                    parts.append(item["text"])
    if not parts:
        return result
    # Keep the original result structure and add one joined view for boundary-crossing secrets.
    return {"mcp_result": result, "joined_text_content": "".join(parts)}


def _profile_allows_tool(profile: Dict[str, Any], tool_name: str) -> bool:
    if any(fnmatch.fnmatchcase(tool_name, pattern) for pattern in profile["deny_tools"]):
        return False
    allowed = profile["allow_tools"]
    return bool(allowed) and any(fnmatch.fnmatchcase(tool_name, pattern) for pattern in allowed)



def _profile_deny_reason(profile: Dict[str, Any], tool_name: str) -> str:
    if any(fnmatch.fnmatchcase(tool_name, pattern) for pattern in profile["deny_tools"]):
        return "profile_denylist"
    return "profile_not_allowlisted"

def _resolve_profile(
    project_root: Path, agent_id: str, profile_name: Optional[str]
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, str], str]:
    config = load_config(project_root)
    agent_guard = config["agent_guard"]
    selected_name = profile_name if profile_name is not None else agent_guard["default_profile"]
    profiles = agent_guard["profiles"]
    if selected_name not in profiles:
        raise FVKConfigError("Unknown Agent Guard policy profile: {0}".format(selected_name))
    profile = profiles[selected_name]
    if not any(fnmatch.fnmatchcase(agent_id, pattern) for pattern in profile["agents"]):
        raise FVKConfigError("The selected Agent Guard profile does not match this agent ID")

    profile_config = copy.deepcopy(config)
    effective_mode = profile.get("mode") or agent_guard["mode"]
    profile_config["agent_guard"]["mode"] = effective_mode
    profile_config["agent_guard"]["max_payload_bytes"] = profile["max_payload_bytes"]
    stage_modes: Dict[str, str] = {}
    if profile.get("tool_arguments_mode") is not None:
        stage_modes["tool_arguments"] = profile["tool_arguments_mode"]
    if profile.get("tool_result_mode") is not None:
        stage_modes["tool_result"] = profile["tool_result_mode"]
    return profile_config, profile, stage_modes, selected_name


def _write_all(stream: BinaryIO, payload: bytes, lock: threading.Lock) -> None:
    with lock:
        view = memoryview(payload)
        while view:
            written = stream.write(view)
            if written is None:
                # Buffered streams may report None only when they accept the entire buffer.
                break
            if written <= 0:
                raise BrokenPipeError("MCP stdio destination closed")
            view = view[written:]
        flush = getattr(stream, "flush", None)
        if callable(flush):
            flush()


def _write_process_input(stream: BinaryIO, payload: bytes) -> None:
    """Handle partial writes from unbuffered subprocess stdin."""
    view = memoryview(payload)
    while view:
        written = stream.write(view)
        if written is None or written <= 0:
            raise BrokenPipeError("MCP upstream stdin closed during a partial write")
        view = view[written:]
    stream.flush()


def run_stdio_proxy(
    command: List[str],
    project_root: Path,
    agent_id: str = "generic",
    profile_name: Optional[str] = None,
    session_id: Optional[str] = None,
    shutdown_timeout: float = 5.0,
    stdin: Optional[BinaryIO] = None,
    stdout: Optional[BinaryIO] = None,
    stderr: Optional[Any] = None,
) -> int:
    """Run an upstream MCP stdio server and guard client tools/call boundaries."""
    input_stream = cast(BinaryIO, stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin))
    output_stream = cast(BinaryIO, stdout if stdout is not None else getattr(sys.stdout, "buffer", sys.stdout))
    error_stream = stderr if stderr is not None else sys.stderr

    if not command or any(not isinstance(item, str) or not item for item in command):
        error_stream.write("[FVK MCP] an upstream command is required after '--'\n")
        return 2
    if not 0.1 <= shutdown_timeout <= 60.0:
        error_stream.write("[FVK MCP] shutdown timeout must be between 0.1 and 60 seconds\n")
        return 2

    root = Path(project_root).resolve()
    try:
        # Construct the adapter before spawning untrusted code so invalid config,
        # profile selection, or agent identity cannot start an upstream process.
        guard = AgentGuardAdapter(root, agent_id=agent_id, session_id=session_id)
        profile_config, profile, stage_modes, selected_profile_name = _resolve_profile(
            root, guard.agent_id, profile_name
        )
        guard = AgentGuardAdapter(
            root,
            agent_id=guard.agent_id,
            session_id=guard.session_id,
            config=profile_config,
            stage_modes=stage_modes,
        )
    except (AgentGuardError, FVKConfigError, OSError, ValueError) as exc:
        error_stream.write("[FVK MCP] startup refused: {0}\n".format(str(exc)))
        return 2

    try:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            # The argv vector is passed unchanged; shell parsing/interpolation is never used.
            shell=False,  # nosec B603
        )
    except (OSError, ValueError) as exc:
        error_stream.write("[FVK MCP] upstream process could not be started ({0})\n".format(type(exc).__name__))
        return 127

    if process.stdin is None or process.stdout is None or process.stderr is None:
        process.kill()
        process.wait()
        error_stream.write("[FVK MCP] upstream process pipes could not be created\n")
        return 2
    upstream_stdin = cast(BinaryIO, process.stdin)
    upstream_stdout = cast(BinaryIO, process.stdout)
    upstream_stderr = cast(BinaryIO, process.stderr)

    # Bounded backpressure prevents a fast peer from accumulating unbounded 16 MiB frames.
    client_queue: "queue.Queue[Any]" = queue.Queue(maxsize=CLIENT_QUEUE_DEPTH)
    output_lock = threading.Lock()
    pending_lock = threading.Lock()
    pending: Dict[str, Dict[str, Any]] = {}
    upstream_done = threading.Event()
    fatal = threading.Event()
    fatal_messages: "queue.Queue[str]" = queue.Queue()
    stderr_state: Dict[str, Any] = {"overflow": False, "chunks": [], "size": 0}
    stopped = threading.Event()

    def log(message: str) -> None:
        error_stream.write("[FVK MCP] {0}\n".format(message))
        flush = getattr(error_stream, "flush", None)
        if callable(flush):
            flush()

    def client_reader() -> None:
        try:
            while not stopped.is_set():
                raw = input_stream.readline(MAX_MCP_LINE_BYTES + 1)
                client_queue.put(raw)
                if not raw:
                    return
                if len(raw) > MAX_MCP_LINE_BYTES or not raw.endswith(b"\n"):
                    return
        except BaseException:
            client_queue.put(MCPProxyError("MCP client input could not be read"))

    upstream_lines: "queue.Queue[Any]" = queue.Queue(maxsize=CLIENT_QUEUE_DEPTH)
    probe_id = "fvk-probe-" + uuid.uuid4().hex
    legacy_initialized = threading.Event()

    def upstream_pipe_reader() -> None:
        try:
            while True:
                raw = upstream_stdout.readline(MAX_MCP_LINE_BYTES + 1)
                if not raw:
                    break
                upstream_lines.put(raw)
        except BaseException:
            upstream_lines.put(MCPProxyError("MCP upstream stdout could not be read"))
        finally:
            upstream_lines.put(None)

    def upstream_stdout_reader() -> None:
        try:
            while True:
                raw = upstream_lines.get()
                if raw is None:
                    break
                if isinstance(raw, MCPProxyError):
                    raise raw
                message = _parse_message(raw, "upstream")
                if message.get("id") == probe_id and "method" not in message:
                    # A discover response may arrive after the fallback timeout.
                    continue
                if "id" in message and "method" not in message:
                    try:
                        key = _id_key(message["id"])
                    except (TypeError, ValueError):
                        key = ""
                    with pending_lock:
                        request = pending.pop(key, None) if key else None
                    if request is not None:
                        changed = False
                        if request.get("initialize") and "result" in message:
                            initialize_result = message.get("result")
                            if (
                                not isinstance(initialize_result, dict)
                                or initialize_result.get("protocolVersion") != request.get("requested_protocol")
                                or not isinstance(initialize_result.get("capabilities"), dict)
                                or not isinstance(initialize_result.get("serverInfo"), dict)
                                or not isinstance(initialize_result["serverInfo"].get("name"), str)
                                or not isinstance(initialize_result["serverInfo"].get("version"), str)
                            ):
                                message = _json_rpc_error(
                                    message["id"], -32603,
                                    "FVK rejected an invalid legacy MCP initialize result.",
                                )
                                changed = True
                            else:
                                legacy_initialized.set()
                        if request.get("modern") and "result" in message:
                            result_obj = message.get("result")
                            valid_result = False
                            if isinstance(result_obj, dict):
                                result_type = result_obj.get("resultType")
                                valid_result = result_type in {"complete", "input_required"}
                                if valid_result and request.get("tools_call") and result_type == "complete":
                                    valid_result = (
                                        isinstance(result_obj.get("content"), list)
                                        and type(result_obj.get("isError")) is bool
                                    )
                                if valid_result and result_type == "input_required":
                                    valid_result = isinstance(result_obj.get("inputRequests"), dict)
                                if valid_result and request.get("method") in {
                                    "server/discover", "tools/list", "prompts/list", "resources/list",
                                    "resources/read", "resources/templates/list",
                                }:
                                    ttl_ms = result_obj.get("ttlMs")
                                    valid_result = (
                                        isinstance(ttl_ms, int)
                                        and not isinstance(ttl_ms, bool)
                                        and ttl_ms >= 0
                                        and result_obj.get("cacheScope") in {"public", "private"}
                                    )
                            if not valid_result:
                                if request.get("tools_call"):
                                    try:
                                        record_mcp_tool_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            request["tool_name"], "deny", "res_error",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _tool_execution_error(
                                        message["id"], True,
                                        "FVK rejected an invalid modern MCP tool result.",
                                    )
                                else:
                                    message = _json_rpc_error(
                                        message["id"], -32603,
                                        "FVK rejected an invalid modern MCP result.",
                                    )
                                changed = True
                        if request.get("tools_call"):
                            if "result" in message and not changed:
                                try:
                                    guard.enforce("tool_result", _scan_result_payload(message["result"]))
                                except AgentGuardBlockedError:
                                    try:
                                        record_mcp_tool_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            request["tool_name"], "deny", "res_block",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _tool_execution_error(
                                        message["id"], request["modern"],
                                        "FVK blocked this upstream tool result at the tool-result boundary.",
                                    )
                                    changed = True
                                except AgentGuardError:
                                    try:
                                        record_mcp_tool_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            request["tool_name"], "deny", "res_error",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _tool_execution_error(
                                        message["id"], request["modern"],
                                        "FVK could not verify this upstream tool result; it was not released.",
                                    )
                                    changed = True
                            elif "error" in message:
                                try:
                                    guard.enforce("tool_result", {"upstream_rpc_error": message["error"]})
                                except (AgentGuardBlockedError, AgentGuardError):
                                    try:
                                        record_mcp_tool_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            request["tool_name"], "deny", "res_error",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _json_rpc_error(
                                        message["id"], -32001,
                                        "FVK blocked an unsafe upstream tool error response.",
                                    )
                                    changed = True
                        payload = _encode_message(message) if changed else raw
                    else:
                        payload = raw
                else:
                    payload = raw
                _write_all(output_stream, payload, output_lock)
        except BaseException as exc:
            fatal.set()
            if isinstance(exc, MCPProxyError):
                fatal_messages.put(str(exc))
            else:
                fatal_messages.put("MCP upstream output failed validation or delivery")
        finally:
            upstream_done.set()

    def startup_probe() -> List[str]:
        """Detect the upstream protocol era using the MCP stdio server/discover probe."""
        request = {
            "jsonrpc": "2.0",
            "id": probe_id,
            "method": "server/discover",
            "params": {},
            "_meta": {
                _PROTOCOL_VERSION_KEY: CURRENT_MCP_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "ForgottenVaultKeys", "version": "1.6.0"},
            },
        }
        _write_process_input(upstream_stdin, _encode_message(request))
        try:
            item = upstream_lines.get(timeout=DISCOVERY_TIMEOUT_SECONDS)
        except queue.Empty:
            # The stdio binding explicitly permits timeout as a legacy-era signal.
            return [LEGACY_MCP_VERSION]
        if item is None:
            raise MCPProxyError("MCP upstream exited before completing the server/discover probe")
        if isinstance(item, MCPProxyError):
            raise item
        message = _parse_message(item, "upstream discovery")
        if message.get("id") != probe_id or "method" in message:
            raise MCPProxyError("MCP upstream sent an unexpected frame during server/discover")
        if "error" in message:
            error = message.get("error")
            if isinstance(error, dict) and error.get("code") == -32022:
                data = error.get("data")
                error_supported = data.get("supported") if isinstance(data, dict) else None
                if not isinstance(error_supported, list) or not all(isinstance(value, str) for value in error_supported):
                    raise MCPProxyError("Modern MCP UnsupportedProtocolVersionError omitted its supported version list")
                supported = [value for value in error_supported if value in {CURRENT_MCP_VERSION, LEGACY_MCP_VERSION}]
                if not supported:
                    raise MCPProxyError("MCP upstream supports no protocol version implemented by FVK")
                return supported
            # Any other JSON-RPC error is the specified legacy fallback signal.
            return [LEGACY_MCP_VERSION]
        result = message.get("result")
        if not isinstance(result, dict):
            raise MCPProxyError("MCP server/discover returned a non-object result")
        result_versions = result.get("supportedVersions")
        capabilities = result.get("capabilities")
        if (
            result.get("resultType") != "complete"
            or not isinstance(result_versions, list)
            or not result_versions
            or not all(isinstance(value, str) for value in result_versions)
            or not isinstance(capabilities, dict)
            or isinstance(result.get("ttlMs"), bool)
            or not isinstance(result.get("ttlMs"), int)
            or result["ttlMs"] < 0
            or result.get("cacheScope") not in {"public", "private"}
        ):
            raise MCPProxyError("MCP server/discover response is malformed")
        supported = [value for value in result_versions if value in {CURRENT_MCP_VERSION, LEGACY_MCP_VERSION}]
        if not supported:
            raise MCPProxyError("MCP upstream supports no protocol version implemented by FVK")
        return supported

    def upstream_stderr_reader() -> None:
        try:
            while True:
                chunk = upstream_stderr.read(STDERR_BUFFER_CHUNK)
                if not chunk:
                    break
                if not stderr_state["overflow"]:
                    stderr_state["size"] += len(chunk)
                    if stderr_state["size"] > profile["max_payload_bytes"]:
                        stderr_state["overflow"] = True
                        stderr_state["chunks"].clear()
                    else:
                        stderr_state["chunks"].append(chunk)
        except BaseException:
            stderr_state["overflow"] = True
            stderr_state["chunks"].clear()

    raw_stdout_thread = threading.Thread(target=upstream_pipe_reader, name="fvk-mcp-upstream-pipe-reader", daemon=True)
    stderr_thread = threading.Thread(target=upstream_stderr_reader, name="fvk-mcp-upstream-stderr", daemon=True)
    raw_stdout_thread.start()
    stderr_thread.start()
    try:
        upstream_versions = startup_probe()
    except (MCPProxyError, BrokenPipeError, OSError, ValueError) as exc:
        log("upstream protocol discovery failed: {0}".format(str(exc)))
        stopped.set()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=shutdown_timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        upstream_stdin.close()
        raw_stdout_thread.join(timeout=shutdown_timeout)
        stderr_thread.join(timeout=shutdown_timeout)
        return 2

    stdout_thread = threading.Thread(target=upstream_stdout_reader, name="fvk-mcp-upstream-stdout", daemon=True)
    stdout_thread.start()
    reader_thread = threading.Thread(target=client_reader, name="fvk-mcp-client-reader", daemon=True)
    reader_thread.start()

    legacy_initialized = threading.Event()

    client_era: Optional[str] = None
    exit_status = 0
    try:
        while True:
            if fatal.is_set():
                exit_status = 2
                break
            if upstream_done.is_set():
                break
            try:
                item = client_queue.get(timeout=0.1)
            except queue.Empty:
                if process.poll() is not None and upstream_done.is_set():
                    break
                continue
            if isinstance(item, MCPProxyError):
                fatal_messages.put(str(item))
                fatal.set()
                exit_status = 2
                break
            if item == b"":
                break
            try:
                message = _parse_message(item, "client")
            except MCPProxyError as exc:
                fatal_messages.put(str(exc))
                fatal.set()
                exit_status = 2
                break

            method = message.get("method")
            request_meta = message.get("_meta")
            modern_request = isinstance(request_meta, dict) and _PROTOCOL_VERSION_KEY in request_meta
            if method == "initialize":
                params = message.get("params")
                requested_legacy = params.get("protocolVersion") if isinstance(params, dict) else None
                if client_era == "modern" or "id" not in message:
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(
                            message.get("id"), -32600,
                            "Legacy initialize cannot be mixed with modern per-request MCP requests.",
                        )),
                        output_lock,
                    )
                    continue
                if requested_legacy != LEGACY_MCP_VERSION or LEGACY_MCP_VERSION not in upstream_versions:
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(
                            message.get("id"), -32022,
                            "The upstream MCP server does not support the requested legacy protocol version.",
                        )),
                        output_lock,
                    )
                    continue
                client_era = "legacy"
            elif modern_request:
                modern_meta = cast(Dict[str, Any], request_meta)
                protocol_version = modern_meta.get(_PROTOCOL_VERSION_KEY)
                client_capabilities = modern_meta.get("io.modelcontextprotocol/clientCapabilities")
                client_info = modern_meta.get("io.modelcontextprotocol/clientInfo")
                if client_era == "legacy":
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(
                            message.get("id"), -32600,
                            "Modern per-request metadata cannot be mixed with a legacy initialize session.",
                        )),
                        output_lock,
                    )
                    continue
                if (
                    protocol_version != CURRENT_MCP_VERSION
                    or not isinstance(client_capabilities, dict)
                    or not isinstance(client_info, dict)
                    or not isinstance(client_info.get("name"), str)
                    or not client_info.get("name")
                    or not isinstance(client_info.get("version"), str)
                    or not client_info.get("version")
                    or CURRENT_MCP_VERSION not in upstream_versions
                ):
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(
                            message.get("id"), -32022,
                            "The upstream/FVK MCP bridge does not support the requested protocol version or metadata.",
                        )),
                        output_lock,
                    )
                    continue
                client_era = "modern"
            elif isinstance(method, str) and client_era != "legacy":
                _write_all(
                    output_stream,
                    _encode_message(_json_rpc_error(
                        message.get("id"), -32602,
                        "MCP request must use modern per-request metadata or a legacy initialize handshake.",
                    )),
                    output_lock,
                )
                continue

            legacy_peer = client_era == "legacy"
            if legacy_peer and method not in {"initialize", "notifications/initialized", "notifications/cancelled"} and not legacy_initialized.is_set():
                _write_all(
                    output_stream,
                    _encode_message(_json_rpc_error(
                        message.get("id"), -32002,
                        "Legacy MCP requests require a completed initialize handshake.",
                    )),
                    output_lock,
                )
                continue

            method = message.get("method")
            request_id = message.get("id")
            request_key: Optional[str] = None
            if isinstance(method, str) and "id" in message:
                if not _valid_request_id(request_id):
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(None, -32600, "Invalid JSON-RPC request ID.")),
                        output_lock,
                    )
                    continue
                request_key = _id_key(request_id)
                with pending_lock:
                    duplicate_id = request_key in pending
                    pending_full = len(pending) >= MAX_PENDING_REQUESTS
                if pending_full:
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32000, "FVK pending request limit reached.")),
                        output_lock,
                    )
                    continue
                if duplicate_id:
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32600, "A request with this ID is already in flight.")),
                        output_lock,
                    )
                    continue

            if method == "tools/call":
                if "id" not in message:
                    log("dropped a tools/call notification without a request ID")
                    continue
                params = message.get("params")
                if not isinstance(params, dict):
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32602, "Invalid tools/call parameters.")),
                        output_lock,
                    )
                    continue
                tool_name = params.get("name")
                arguments = params.get("arguments", {})
                if (
                    not isinstance(tool_name, str)
                    or not tool_name
                    or len(tool_name) > 128
                    or any(ord(char) < 32 or ord(char) == 127 for char in tool_name)
                    or not isinstance(arguments, dict)
                ):
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32602, "Invalid tools/call name or arguments.")),
                        output_lock,
                    )
                    continue
                try:
                    guard.enforce("tool_arguments", {"tool_name": tool_name, "arguments": arguments})
                except AgentGuardBlockedError:
                    try:
                        record_mcp_tool_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            tool_name, "deny", "agent_guard_block",
                        )
                    except AgentGuardError:
                        log("MCP tool call blocked; policy decision could not be recorded")
                    _write_all(
                        output_stream,
                        _encode_message(
                            _tool_execution_error(
                                request_id,
                                _request_is_modern(message, legacy_peer),
                                "FVK blocked this tool call at the tool-arguments boundary.",
                            )
                        ),
                        output_lock,
                    )
                    continue
                except AgentGuardError:
                    try:
                        record_mcp_tool_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            tool_name, "deny", "agent_guard_error",
                        )
                    except AgentGuardError:
                        pass
                    _write_all(
                        output_stream,
                        _encode_message(
                            _tool_execution_error(
                                request_id,
                                _request_is_modern(message, legacy_peer),
                                "FVK could not verify this tool call; it was not forwarded.",
                            )
                        ),
                        output_lock,
                    )
                    continue

                if not _profile_allows_tool(profile, tool_name):
                    reason = _profile_deny_reason(profile, tool_name)
                    try:
                        record_mcp_tool_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            tool_name, "deny", reason,
                        )
                    except AgentGuardError:
                        log("MCP tool call denied; policy decision could not be recorded")
                    _write_all(
                        output_stream,
                        _encode_message(
                            _tool_execution_error(
                                request_id,
                                _request_is_modern(message, legacy_peer),
                                "FVK policy profile denied this tool call.",
                            )
                        ),
                        output_lock,
                    )
                    continue

                try:
                    record_mcp_tool_policy_decision(
                        root, guard.agent_id, guard.session_id, selected_profile_name,
                        tool_name, "allow", "profile_allow",
                    )
                except AgentGuardError:
                    _write_all(
                        output_stream,
                        _encode_message(
                            _tool_execution_error(
                                request_id,
                                _request_is_modern(message, legacy_peer),
                                "FVK could not record the policy decision; the tool call was not forwarded.",
                            )
                        ),
                        output_lock,
                    )
                    continue

                if request_key is None:
                    raise MCPProxyError("Internal MCP request ID tracking error")
                with pending_lock:
                    pending[request_key] = {
                        "tools_call": True,
                        "tool_name": tool_name,
                        "method": method,
                        "modern": _request_is_modern(message, legacy_peer),
                    }
            elif request_key is not None:
                with pending_lock:
                    pending[request_key] = {
                        "tools_call": False,
                        "modern": _request_is_modern(message, legacy_peer),
                        "initialize": method == "initialize",
                        "requested_protocol": (
                            message.get("params", {}).get("protocolVersion")
                            if method == "initialize" and isinstance(message.get("params"), dict)
                            else None
                        ),
                        "method": method,
                    }

            try:
                _write_process_input(upstream_stdin, item)
            except (BrokenPipeError, OSError, ValueError):
                if isinstance(message.get("method"), str) and "id" in message:
                    with pending_lock:
                        pending.pop(_id_key(message["id"]), None)
                log("upstream process closed its input stream")
                exit_status = process.poll() or 1
                break

        try:
            upstream_stdin.close()
        except OSError:
            pass
        try:
            process.wait(timeout=shutdown_timeout)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=shutdown_timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        stdout_thread.join(timeout=shutdown_timeout)
        stderr_thread.join(timeout=shutdown_timeout)
    except KeyboardInterrupt:
        exit_status = 130
        try:
            process.terminate()
            process.wait(timeout=shutdown_timeout)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
            process.wait()
    finally:
        stopped.set()
        try:
            if process.stdin and not process.stdin.closed:
                upstream_stdin.close()
        except OSError:
            pass
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=shutdown_timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    if fatal.is_set():
        try:
            log(fatal_messages.get_nowait())
        except queue.Empty:
            log("MCP bridge stopped after a protocol or upstream I/O failure")
        return 2

    # Upstream stderr is buffered to a bounded size, inspected as a whole (so a
    # credential split across log chunks cannot leak), then either forwarded or
    # replaced with a generic message. Nothing from upstream reaches stdout.
    if stderr_state["overflow"]:
        log("upstream stderr was suppressed because it exceeded the profile byte limit")
    elif stderr_state["chunks"]:
        raw_stderr = b"".join(stderr_state["chunks"])
        try:
            text = raw_stderr.decode("utf-8")
            if text:
                guard.enforce("command_output", text)
            if raw_stderr:
                error_stream.write(text)
                flush = getattr(error_stream, "flush", None)
                if callable(flush):
                    flush()
        except (UnicodeDecodeError, AgentGuardBlockedError, AgentGuardError):
            log("upstream stderr was suppressed by Agent Guard")

    return exit_status if exit_status else (process.returncode or 0)


__all__ = ["MCPProxyError", "run_stdio_proxy"]
