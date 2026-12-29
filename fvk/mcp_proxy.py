"""Zero-dependency MCP stdio bridge with Agent Guard tool-boundary enforcement."""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import math
import os
import queue
import re

# The CLI launches only the explicitly configured MCP server using a discrete argv list.
import subprocess  # nosec B404
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import (
    Any,
    BinaryIO,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)
from urllib.parse import urlsplit

from fvk.action_ledger import ActionLedgerClient, ActionLedgerError, capability_manifest_digest
from fvk.agent_adapter import AgentGuardAdapter, AgentGuardBlockedError
from fvk.agent_guard import AgentGuardError
from fvk.agent_policy import record_mcp_tool_policy_decision
from fvk.capability_leases import (
    CapabilityLeaseContext,
    CapabilityLeaseError,
    authorize_capability_invocation,
    load_capability_lease_context,
    release_capability_registry_lock,
    subscription_capability_target,
)
from fvk.config import FVKConfigError, load_config
from fvk.policy_engine import ProfilePolicyEngine
from fvk.policy_store import PolicyStoreError, load_policy_store
from fvk.tool_descriptors import (
    TOOL_DESCRIPTOR_PROTOCOL_VERSION,
    ToolDescriptorError,
    list_tool_descriptor_pins,
    tool_descriptor_digest,
    verify_tool_descriptor_pin,
    verify_tool_descriptor_store,
)

MAX_MCP_LINE_BYTES = 16 * 1024 * 1024
CURRENT_MCP_VERSION = "2026-07-28"
LEGACY_MCP_VERSION = "2025-11-25"
DISCOVERY_TIMEOUT_SECONDS = 1.5
MAX_PENDING_REQUESTS = 1024
CLIENT_QUEUE_DEPTH = 4
STDERR_BUFFER_CHUNK = 64 * 1024
DEFAULT_MCP_REQUEST_TIMEOUT_SECONDS = 300.0
DEFAULT_MCP_MAX_REQUEST_TIMEOUT_SECONDS = 1800.0
MCP_PROGRESS_MIN_INTERVAL_SECONDS = 0.1
MCP_CANCELLED_TOMBSTONE_TTL_SECONDS = 30.0
_PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
MCP_CONTENT_RESPONSE_METHODS = frozenset({
    "tools/list",
    "resources/read",
    "resources/list",
    "resources/templates/list",
    "prompts/get",
    "prompts/list",
    "completion/complete",
    "subscriptions/listen",
})
_FVK_UPSTREAM_ENV_RE = re.compile(r"^FVK_UPSTREAM_[A-Z0-9_]{1,48}$")
_FVK_UPSTREAM_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/-]+=*$")
_UPSTREAM_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
DEFAULT_UPSTREAM_ENV_ALLOWLIST = (
    "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
)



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


def _progress_token_key(value: Any) -> str:
    """Hash an opaque progress token so it is never retained in pending metadata."""
    if type(value) is int:
        material = b"i\x00" + str(value).encode("ascii")
    elif isinstance(value, str):
        material = b"s\x00" + value.encode("utf-8", errors="surrogatepass")
    else:
        raise TypeError("invalid MCP progress token")
    return hashlib.sha256(material).hexdigest()


def _valid_progress_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        number = float(value)
    except (OverflowError, TypeError, ValueError):
        return False
    return math.isfinite(number) and number >= 0.0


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


MCP_MRTR_REQUEST_METHODS = frozenset({"prompts/get", "resources/read", "tools/call"})
MCP_MRTR_INPUT_METHODS = frozenset({"elicitation/create", "roots/list", "sampling/createMessage"})


def _request_metadata(message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the per-request metadata from the standard MCP params._meta field."""
    params = message.get("params")
    metadata = params.get("_meta") if isinstance(params, dict) else None
    return metadata if isinstance(metadata, dict) else None


def _request_client_capabilities(message: Dict[str, Any]) -> Dict[str, Any]:
    metadata = _request_metadata(message)
    capabilities = metadata.get("io.modelcontextprotocol/clientCapabilities") if metadata else None
    return capabilities if isinstance(capabilities, dict) else {}


def _request_is_modern(message: Dict[str, Any], legacy_peer: bool) -> bool:
    metadata = _request_metadata(message)
    version = metadata.get(_PROTOCOL_VERSION_KEY) if metadata is not None else None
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


def _mcp_request_inspection_view(params: Dict[str, Any]) -> Dict[str, Any]:
    """Exclude opaque server state and the protocol's opaque progress correlation token."""
    inspected: Dict[str, Any] = {}
    for key, value in params.items():
        if key == "requestState":
            continue
        if key == "_meta" and isinstance(value, dict):
            inspected[key] = {meta_key: meta_value for meta_key, meta_value in value.items() if meta_key != "progressToken"}
        else:
            inspected[key] = value
    return inspected


def _validate_subscription_filter(value: Any) -> Dict[str, Any]:
    """Validate the bounded MCP 2026-07-28 subscriptions/listen filter."""
    if not isinstance(value, dict):
        raise MCPProxyError("subscriptions/listen requires a notifications filter object")
    allowed = {"toolsListChanged", "promptsListChanged", "resourcesListChanged", "resourceSubscriptions"}
    if set(value) - allowed:
        raise MCPProxyError("subscriptions/listen filter contains unknown fields")
    clean: Dict[str, Any] = {}
    for key in ("toolsListChanged", "promptsListChanged", "resourcesListChanged"):
        if key in value:
            if not isinstance(value[key], bool):
                raise MCPProxyError("subscription list-change flags must be booleans")
            if value[key]:
                clean[key] = True
    if "resourceSubscriptions" in value:
        resources = value["resourceSubscriptions"]
        if (
            not isinstance(resources, list) or not 1 <= len(resources) <= 64
            or not all(
                isinstance(uri, str) and 1 <= len(uri) <= 8192
                and not any(ord(char) < 33 or ord(char) == 127 for char in uri)
                for uri in resources
            )
            or len(resources) != len(set(resources))
        ):
            raise MCPProxyError("resourceSubscriptions must contain 1..64 unique bounded resource URIs")
        clean["resourceSubscriptions"] = sorted(resources)
    return clean


def _subscription_acknowledgement_subset(
    value: Any, requested: Mapping[str, Any]
) -> Optional[Dict[str, Any]]:
    """Validate that the upstream only acknowledges requested notification types."""
    if not isinstance(value, dict):
        return None
    allowed = {"toolsListChanged", "promptsListChanged", "resourcesListChanged", "resourceSubscriptions"}
    if set(value) - allowed:
        return None
    clean: Dict[str, Any] = {}
    for key in ("toolsListChanged", "promptsListChanged", "resourcesListChanged"):
        if key in value:
            if value[key] is not True or requested.get(key) is not True:
                return None
            clean[key] = True
    if "resourceSubscriptions" in value:
        resources = value["resourceSubscriptions"]
        requested_resources = requested.get("resourceSubscriptions", [])
        if (
            not isinstance(resources, list) or len(resources) > 64
            or not all(isinstance(uri, str) for uri in resources)
            or len(resources) != len(set(resources))
            or not set(resources).issubset(set(requested_resources))
        ):
            return None
        if resources:
            clean["resourceSubscriptions"] = sorted(resources)
    return clean


def _subscription_resource_matches(uri: str, subscriptions: Sequence[str]) -> bool:
    """Match an exact subscribed resource or a path-segment descendant URI."""
    try:
        observed = urlsplit(uri)
        for subscribed in subscriptions:
            base = urlsplit(subscribed)
            if (observed.scheme, observed.netloc) != (base.scheme, base.netloc):
                continue
            base_path = base.path.rstrip("/")
            if uri == subscribed or (
                base_path and observed.path.startswith(base_path + "/")
                and not observed.query and not observed.fragment
            ):
                return True
    except (TypeError, ValueError):
        return False
    return False


def _approval_request_context(params: Dict[str, Any]) -> Dict[str, Any]:
    """Return every semantic MCP param for approval binding, except progressToken.

    In particular, keep opaque requestState, inputResponses and vendor extensions
    in the digest even though content inspection intentionally treats requestState
    as opaque. None of these agent-originated fields can satisfy the approval
    provider; they only make the approved invocation exact.
    """
    if not isinstance(params, dict):
        raise MCPProxyError("approval context requires an MCP params object")
    context = dict(params)
    metadata = context.get("_meta")
    if isinstance(metadata, dict) and "progressToken" in metadata:
        context["_meta"] = {key: value for key, value in metadata.items() if key != "progressToken"}
    return context


def _mcp_result_inspection_view(result: Any) -> Any:
    """Exclude only the top-level opaque MRTR requestState from response inspection."""
    if isinstance(result, dict) and result.get("resultType") == "input_required":
        return {key: value for key, value in result.items() if key != "requestState"}
    return result


def _valid_input_responses(value: Any) -> bool:
    """Validate the MRTR response-map container while preserving schema-defined any values."""
    return isinstance(value, dict)


def _valid_elicitation_form_schema(schema: Any) -> bool:
    """Validate the restricted, top-level-only MCP elicitation form schema."""
    if (
        not isinstance(schema, dict)
        or schema.get("type") != "object"
        or not isinstance(schema.get("properties"), dict)
        or ("required" in schema and (
            not isinstance(schema["required"], list)
            or not all(isinstance(item, str) for item in schema["required"])
        ))
        or ("$schema" in schema and not isinstance(schema["$schema"], str))
    ):
        return False

    for definition in schema["properties"].values():
        if not isinstance(definition, dict):
            return False
        field_type = definition.get("type")
        if not isinstance(field_type, str):
            return False
        if field_type == "string":
            if "enum" in definition and (
                not isinstance(definition["enum"], list)
                or not all(isinstance(item, str) for item in definition["enum"])
            ):
                return False
            if "oneOf" in definition and (
                not isinstance(definition["oneOf"], list)
                or any(
                    not isinstance(item, dict)
                    or not isinstance(item.get("const"), str)
                    or not isinstance(item.get("title"), str)
                    for item in definition["oneOf"]
                )
            ):
                return False
        elif field_type in {"number", "integer"}:
            for key in ("minimum", "maximum", "default"):
                value = definition.get(key)
                if key in definition and (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or (isinstance(value, float) and not math.isfinite(value))
                ):
                    return False
        elif field_type == "boolean":
            if "default" in definition and not isinstance(definition["default"], bool):
                return False
        elif field_type == "array":
            items = definition.get("items")
            if not isinstance(items, dict):
                return False
            simple_enum = (
                items.get("type") == "string"
                and isinstance(items.get("enum"), list)
                and all(isinstance(item, str) for item in items["enum"])
            )
            titled_enum = (
                isinstance(items.get("anyOf"), list)
                and all(
                    isinstance(item, dict)
                    and isinstance(item.get("const"), str)
                    and isinstance(item.get("title"), str)
                    for item in items["anyOf"]
                )
            )
            if not (simple_enum or titled_enum):
                return False
        else:
            return False
    return True


def _valid_mcp_common_request_params(params: Dict[str, Any]) -> bool:
    """Validate MRTR common fields while leaving requestState opaque."""
    if "requestState" in params and not isinstance(params["requestState"], str):
        return False
    if "inputResponses" in params and not _valid_input_responses(params["inputResponses"]):
        return False
    return True


def _valid_mcp_input_required_result(
    method: str,
    result: Any,
    client_capabilities: Any,
) -> bool:
    """Validate a modern InputRequiredResult and its per-request capability gates."""
    if method not in MCP_MRTR_REQUEST_METHODS or not isinstance(result, dict):
        return False
    if "inputRequests" not in result and "requestState" not in result:
        return False
    if "requestState" in result and not isinstance(result["requestState"], str):
        return False
    if "inputRequests" not in result:
        return True
    requests = result["inputRequests"]
    if not isinstance(requests, dict) or not isinstance(client_capabilities, dict):
        return False

    for request in requests.values():
        if not isinstance(request, dict):
            return False
        request_method = request.get("method")
        request_params = request.get("params", {})
        if not isinstance(request_method, str) or request_method not in MCP_MRTR_INPUT_METHODS:
            return False

        if request_method == "elicitation/create":
            if not isinstance(request_params, dict):
                return False
            capability = client_capabilities.get("elicitation")
            mode = request_params.get("mode", "form")
            message = request_params.get("message")
            if not isinstance(capability, dict) or not isinstance(message, str):
                return False
            if mode == "form":
                schema = request_params.get("requestedSchema")
                if "form" in capability:
                    if not isinstance(capability["form"], dict):
                        return False
                elif "url" in capability:
                    return False
                if not _valid_elicitation_form_schema(schema):
                    return False
            elif mode == "url":
                if not isinstance(capability.get("url"), dict):
                    return False
                if not isinstance(request_params.get("url"), str):
                    return False
            else:
                return False
        elif request_method == "sampling/createMessage":
            if not isinstance(request_params, dict) or not isinstance(client_capabilities.get("sampling"), dict):
                return False
            messages = request_params.get("messages")
            max_tokens = request_params.get("maxTokens")
            if (
                not isinstance(messages, list)
                or isinstance(max_tokens, bool)
                or not isinstance(max_tokens, (int, float))
                or (isinstance(max_tokens, float) and not math.isfinite(max_tokens))
            ):
                return False
            for item in messages:
                role = item.get("role") if isinstance(item, dict) else None
                if not isinstance(role, str) or role not in {"user", "assistant"}:
                    return False
                content = item.get("content")
                if isinstance(content, dict):
                    if not isinstance(content.get("type"), str):
                        return False
                elif isinstance(content, list):
                    if any(not isinstance(block, dict) or not isinstance(block.get("type"), str) for block in content):
                        return False
                else:
                    return False
            sampling_capability = client_capabilities["sampling"]
            if (
                ("tools" in request_params or "toolChoice" in request_params)
                and not isinstance(sampling_capability.get("tools"), dict)
            ):
                return False
            if "includeContext" in request_params:
                include_context = request_params["includeContext"]
                if not isinstance(include_context, str) or include_context not in {"none", "thisServer", "allServers"}:
                    return False
                if include_context != "none" and not isinstance(sampling_capability.get("context"), dict):
                    return False
        elif request_method == "roots/list":
            if request_params is None:
                request_params = {}
            if not isinstance(request_params, dict) or not isinstance(client_capabilities.get("roots"), dict):
                return False
    return True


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


def _valid_mcp_content_result(method: str, result: Any, request_id: Any = None) -> bool:
    """Validate the required shape of content-bearing MCP result objects."""
    if not isinstance(result, dict):
        return False
    if method == "subscriptions/listen":
        metadata = result.get("_meta")
        return (
            result.get("resultType") == "complete"
            and isinstance(metadata, dict)
            and metadata.get("io.modelcontextprotocol/subscriptionId") == request_id
        )
    if method == "resources/read":
        contents = result.get("contents")
        if not isinstance(contents, list):
            return False
        for item in contents:
            if not isinstance(item, dict) or not isinstance(item.get("uri"), str) or not item["uri"]:
                return False
            text_content = isinstance(item.get("text"), str)
            blob_content = isinstance(item.get("blob"), str)
            if text_content == blob_content:
                return False
        return True
    if method == "prompts/get":
        messages = result.get("messages")
        if not isinstance(messages, list):
            return False
        for item in messages:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("role"), str)
                or item.get("role") not in {"user", "assistant"}
                or not isinstance(item.get("content"), dict)
                or not isinstance(item["content"].get("type"), str)
            ):
                return False
        return True
    list_fields = {
        "tools/list": "tools",
        "resources/list": "resources",
        "resources/templates/list": "resourceTemplates",
        "prompts/list": "prompts",
    }
    if method in list_fields:
        return isinstance(result.get(list_fields[method]), list)
    if method == "completion/complete":
        completion = result.get("completion")
        return isinstance(completion, dict) and isinstance(completion.get("values"), list)
    return True


def _scan_result_payload(result: Any) -> Any:
    """Preserve structured content while scanning all textual blocks across containers.

    Text blocks, MRTR elicitation messages, sampling system prompts, descriptions and
    free-form input request/response values are inspected as text. Only the top-level
    MRTR requestState transport field is opaque and must be removed by its caller.
    Opaque base64 image/audio blocks and non-UTF-8 resource blobs remain
    metadata-free binary placeholders so entropy detection does not mistake media bytes
    for secrets.
    """
    parts: List[str] = []

    def collect_content(value: Any) -> Any:
        """Scan free-form values returned in ElicitResult.content without assuming field names."""
        if isinstance(value, str):
            parts.append(value)
            return value
        if isinstance(value, list):
            return [collect_content(item) for item in value]
        if isinstance(value, dict):
            # MRTR response values are arbitrary JSON objects. Inspect every string
            # value, including roots URIs and nested values named requestState.
            return {key: collect_content(child) for key, child in value.items()}
        return value

    def collect(value: Any) -> Any:
        if isinstance(value, dict):
            block_type = value.get("type")
            sanitized: Dict[str, Any] = {}
            for key, child in value.items():
                if key == "text":
                    if isinstance(child, str):
                        parts.append(child)
                    sanitized[key] = child
                elif key in {"message", "systemPrompt", "description", "title", "url", "uri"}:
                    if isinstance(child, str):
                        parts.append(child)
                    sanitized[key] = child
                elif key in {"inputResponses", "inputRequests"}:
                    sanitized[key] = collect_content(child)
                elif key == "content":
                    if isinstance(value.get("action"), str) and value.get("action") in {"accept", "decline", "cancel"}:
                        sanitized[key] = collect_content(child)
                    else:
                        sanitized[key] = collect(child)
                elif key == "blob":
                    if not isinstance(child, str):
                        raise MCPProxyError("MCP resource blob must be a base64 string")
                    try:
                        decoded = base64.b64decode(child, validate=True)
                    except (binascii.Error, ValueError) as exc:
                        raise MCPProxyError("MCP resource blob is not valid base64") from exc
                    try:
                        decoded_text = decoded.decode("utf-8")
                    except UnicodeDecodeError:
                        decoded_text = None
                    if decoded_text:
                        parts.append(decoded_text)
                    sanitized["opaque_binary_blob_bytes"] = len(decoded)
                elif key == "data" and isinstance(block_type, str) and block_type in {"image", "audio"}:
                    if not isinstance(child, str):
                        raise MCPProxyError("MCP image/audio data must be a base64 string")
                    try:
                        decoded_length = len(base64.b64decode(child, validate=True))
                    except (binascii.Error, ValueError) as exc:
                        raise MCPProxyError("MCP image/audio data is not valid base64") from exc
                    sanitized["opaque_{0}_bytes".format(block_type)] = decoded_length
                else:
                    sanitized[key] = collect(child)
            return sanitized
        if isinstance(value, list):
            return [collect(child) for child in value]
        return value

    sanitized_result = collect(result)
    if not parts:
        return sanitized_result
    # The scanner receives the original JSON structure with opaque binary fields
    # replaced by byte-count metadata. The joined view detects secrets split across
    # resource contents, prompt messages and embedded text resource blocks.
    return {"mcp_result": sanitized_result, "joined_text_content": "".join(parts)}


def _policy_target_id(kind: str, identifier: str) -> str:
    """Create a bounded, method-scoped value before the policy ledger HMACs it."""
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
    return "{0}:{1}".format(kind, digest)


def _embedded_resource_targets(value: Any) -> List[str]:
    """Return resource URIs represented by EmbeddedResource/ResourceLink blocks."""
    found = set()

    def visit(item: Any) -> None:
        if isinstance(item, dict):
            block_type = item.get("type")
            if block_type == "resource_link":
                uri = item.get("uri")
                if isinstance(uri, str) and uri:
                    found.add(uri)
            # ResourceContents inside a ReadResourceResult or EmbeddedResource.
            if "uri" in item and ("text" in item or "blob" in item):
                uri = item.get("uri")
                if isinstance(uri, str) and uri:
                    found.add(uri)
            for child in item.values():
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)

    visit(value)
    return sorted(found)


def _denied_embedded_resource_targets(
    value: Any, policy_engine: ProfilePolicyEngine
) -> List[Tuple[str, str, str]]:
    denied = []
    for uri in _embedded_resource_targets(value):
        decision = policy_engine.evaluate_resource(uri)
        if not decision.allowed:
            denied.append(("resource", uri, decision.reason))
    return denied


def _filter_mcp_list_result(
    method: str, result: Dict[str, Any], policy_engine: ProfilePolicyEngine
) -> Tuple[Dict[str, Any], List[Tuple[str, str, str]]]:
    """Filter resource/prompt catalogue entries against the selected profile.

    Return a shallow-copied result plus payload-free deny metadata. Malformed entries
    fail closed because a target that cannot be identified cannot be authorized.
    """
    fields = {
        "tools/list": ("tools", "tool", "name"),
        "resources/list": ("resources", "resource", "uri"),
        "prompts/list": ("prompts", "prompt", "name"),
        "resources/templates/list": ("resourceTemplates", "resource", "uriTemplate"),
    }
    if method not in fields:
        return result, []
    collection_name, kind, identifier_field = fields[method]
    entries = result.get(collection_name)
    if not isinstance(entries, list):
        raise MCPProxyError("MCP {0} result omitted its {1} list".format(method, collection_name))
    kept = []
    denied: List[Tuple[str, str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise MCPProxyError("MCP {0} returned a malformed {1} entry".format(method, collection_name))
        identifier = entry.get(identifier_field)
        if (
            not isinstance(identifier, str)
            or not identifier
            or len(identifier) > (8192 if kind == "resource" else 256 if kind == "prompt" else 128)
            or any(ord(char) < 32 or ord(char) == 127 for char in identifier)
        ):
            raise MCPProxyError("MCP {0} returned an invalid target identifier".format(method))
        decision = policy_engine.evaluate_target(kind, identifier)
        if decision.allowed:
            kept.append(entry)
        else:
            denied.append((kind, identifier, decision.reason))
    if not denied:
        return result, []
    filtered = dict(result)
    filtered[collection_name] = kept
    return filtered, denied


def _resolve_profile(
    project_root: Path,
    agent_id: str,
    profile_name: Optional[str],
    config_override: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, str], str]:
    config = copy.deepcopy(config_override) if config_override is not None else load_config(project_root)
    agent_guard = config["agent_guard"]
    selected_name = profile_name if profile_name is not None else agent_guard["default_profile"]
    profiles = agent_guard["profiles"]
    if selected_name not in profiles:
        raise FVKConfigError("Unknown Agent Guard policy profile: {0}".format(selected_name))
    profile = profiles[selected_name]
    if not ProfilePolicyEngine(profile).evaluate_agent(agent_id).allowed:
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
    if profile.get("mcp_request_mode") is not None:
        stage_modes["mcp_request"] = profile["mcp_request_mode"]
    if profile.get("mcp_response_mode") is not None:
        stage_modes["mcp_response"] = profile["mcp_response_mode"]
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


def _build_upstream_child_environment(
    upstream_env: Mapping[str, str],
    clear_upstream_credential_env: bool,
    parent_environment: Optional[Mapping[str, str]] = None,
    clean_upstream_environment: bool = False,
    upstream_env_allowlist: Sequence[str] = (),
) -> Optional[Dict[str, str]]:
    """Build a child-only environment, optionally from an explicit HTTP allowlist."""
    if not clear_upstream_credential_env:
        if upstream_env or clean_upstream_environment or upstream_env_allowlist:
            raise MCPProxyError("upstream credential isolation requires explicit HTTP environment mode")
        return None
    if upstream_env_allowlist and not clean_upstream_environment:
        raise MCPProxyError("upstream environment allowlist requires clean child environment mode")
    seen_names: Set[str] = set()
    for name in upstream_env_allowlist:
        if (
            not isinstance(name, str)
            or _UPSTREAM_ENV_NAME_RE.fullmatch(name) is None
            or name.upper().startswith("FVK_UPSTREAM_")
            or name.upper() in seen_names
        ):
            raise MCPProxyError("upstream environment allowlist contains an invalid or duplicate variable name")
        seen_names.add(name.upper())
    parent = os.environ if parent_environment is None else parent_environment
    if clean_upstream_environment:
        result = {name: parent[name] for name in upstream_env_allowlist if name in parent}
    else:
        result = dict(parent)
    for name in tuple(result):
        if name.upper().startswith("FVK_UPSTREAM_"):
            result.pop(name, None)
    result.update(upstream_env)
    return result


def _contains_upstream_credential(payload: bytes, credential_values: Sequence[bytes]) -> bool:
    return any(secret and secret in payload for secret in credential_values)


def _redact_upstream_credentials(text: str, credential_values: Sequence[bytes]) -> str:
    for secret in sorted(credential_values, key=len, reverse=True):
        try:
            value = secret.decode("utf-8")
        except UnicodeDecodeError:
            continue
        text = text.replace(value, "[REDACTED_UPSTREAM_CREDENTIAL]")
    return text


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
    request_timeout: float = DEFAULT_MCP_REQUEST_TIMEOUT_SECONDS,
    max_request_timeout: float = DEFAULT_MCP_MAX_REQUEST_TIMEOUT_SECONDS,
    trusted_policy_store: Optional[Path] = None,
    trusted_policy_sha256: Optional[str] = None,
    require_trusted_policy: bool = False,
    capability_store: Optional[Path] = None,
    capability_lease_id: Optional[str] = None,
    capability_state_dir: Optional[Path] = None,
    task_id: Optional[str] = None,
    server_id: Optional[str] = None,
    agent_uid: Optional[int] = None,
    server_uid: Optional[int] = None,
    approval_store: Optional[Path] = None,
    approval_timeout_seconds: int = 120,
    action_ledger_socket: Optional[Path] = None,
    tool_descriptor_store: Optional[Path] = None,
    require_tool_descriptors: bool = False,
    cancel_event: Optional[threading.Event] = None,
    keep_upstream_stdin_open: bool = False,
    action_transport: str = "mcp-stdio",
    require_current_mcp_peer: bool = False,
    expected_descriptor_sha256: Optional[str] = None,
    upstream_env: Optional[Mapping[str, str]] = None,
    clear_upstream_credential_env: bool = False,
    credential_provider_id: Optional[str] = None,
    credential_audience: Optional[str] = None,
    downstream_caller_subject: Optional[str] = None,
    downstream_caller_client_id: Optional[str] = None,
    clean_upstream_environment: bool = False,
    upstream_env_allowlist: Sequence[str] = (),
) -> int:
    """Run an upstream MCP stdio server and guard tool, resource and prompt boundaries."""
    input_stream = cast(BinaryIO, stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin))
    output_stream = cast(BinaryIO, stdout if stdout is not None else getattr(sys.stdout, "buffer", sys.stdout))
    error_stream = stderr if stderr is not None else sys.stderr

    if not command or any(not isinstance(item, str) or not item for item in command):
        error_stream.write("[FVK MCP] an upstream command is required after '--'\n")
        return 2
    if not 0.1 <= shutdown_timeout <= 60.0:
        error_stream.write("[FVK MCP] shutdown timeout must be between 0.1 and 60 seconds\n")
        return 2
    if not isinstance(keep_upstream_stdin_open, bool):
        error_stream.write("[FVK MCP] keep-upstream-stdin-open must be a boolean\n")
        return 2
    if not isinstance(require_current_mcp_peer, bool):
        error_stream.write("[FVK MCP] require-current-mcp-peer must be a boolean\n")
        return 2
    if expected_descriptor_sha256 is not None and (
        not isinstance(expected_descriptor_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_descriptor_sha256) is None
        or not require_tool_descriptors
    ):
        error_stream.write("[FVK MCP] expected descriptor digest requires strict descriptor pin enforcement and a SHA-256 value\n")
        return 2
    if not isinstance(action_transport, str) or action_transport not in {"mcp-stdio", "mcp-streamable-http"}:
        error_stream.write("[FVK MCP] unsupported action receipt transport\n")
        return 2
    if not isinstance(clear_upstream_credential_env, bool):
        error_stream.write("[FVK MCP] clear_upstream_credential_env must be a boolean\n")
        return 2
    if not isinstance(clean_upstream_environment, bool):
        error_stream.write("[FVK MCP] clean_upstream_environment must be a boolean\n")
        return 2
    if isinstance(upstream_env_allowlist, (str, bytes)) or not isinstance(upstream_env_allowlist, Sequence) or len(upstream_env_allowlist) > 128:
        error_stream.write("[FVK MCP] upstream_env_allowlist must be a bounded sequence of variable names\n")
        return 2
    clean_allowlist: List[str] = []
    for name in upstream_env_allowlist:
        if (
            not isinstance(name, str)
            or _UPSTREAM_ENV_NAME_RE.fullmatch(name) is None
            or name.upper().startswith("FVK_UPSTREAM_")
            or name in clean_allowlist
        ):
            error_stream.write("[FVK MCP] upstream environment allowlist contains an invalid or duplicate variable name\n")
            return 2
        clean_allowlist.append(name)
    if clean_upstream_environment and not clear_upstream_credential_env:
        error_stream.write("[FVK MCP] clean HTTP environment requires isolated credential environment mode\n")
        return 2
    if action_transport == "mcp-streamable-http" and not clean_upstream_environment:
        error_stream.write("[FVK MCP] Streamable HTTP requires an isolated upstream child environment\n")
        return 2
    if clean_allowlist and not clean_upstream_environment:
        error_stream.write("[FVK MCP] upstream environment allowlist requires clean child environment mode\n")
        return 2
    if upstream_env is not None and not isinstance(upstream_env, Mapping):
        error_stream.write("[FVK MCP] upstream_env must be a mapping\n")
        return 2
    clean_upstream_env: Dict[str, str] = {}
    if upstream_env:
        if not clear_upstream_credential_env or len(upstream_env) != 1:
            error_stream.write("[FVK MCP] HTTP upstream credential injection requires one isolated FVK environment variable\n")
            return 2
        for key, value in upstream_env.items():
            if (
                not isinstance(key, str) or _FVK_UPSTREAM_ENV_RE.fullmatch(key) is None
                or not isinstance(value, str) or not value or len(value.encode("utf-8")) > 16 * 1024
                or _FVK_UPSTREAM_TOKEN_RE.fullmatch(value) is None
            ):
                error_stream.write("[FVK MCP] upstream credential environment entry is invalid\n")
                return 2
            clean_upstream_env[key] = value
    if bool(clean_upstream_env) != (credential_provider_id is not None and credential_audience is not None):
        error_stream.write("[FVK MCP] an upstream token requires its provider identity and exact audience metadata\n")
        return 2
    if (credential_provider_id is None) != (credential_audience is None):
        error_stream.write("[FVK MCP] upstream credential provider identity and audience must be supplied together\n")
        return 2
    if (downstream_caller_subject is None) != (downstream_caller_client_id is None):
        error_stream.write("[FVK MCP] downstream caller subject and client identity must be supplied together\n")
        return 2
    if downstream_caller_subject is not None and (
        not isinstance(downstream_caller_subject, str) or not downstream_caller_subject
        or len(downstream_caller_subject) > 256 or any(ord(char) < 33 or ord(char) == 127 for char in downstream_caller_subject)
        or not isinstance(downstream_caller_client_id, str) or not downstream_caller_client_id
        or len(downstream_caller_client_id) > 256 or any(ord(char) < 33 or ord(char) == 127 for char in downstream_caller_client_id)
    ):
        error_stream.write("[FVK MCP] downstream caller identity metadata is invalid\n")
        return 2
    if credential_provider_id is not None:
        if (
            not isinstance(credential_provider_id, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}", credential_provider_id) is None
            or not isinstance(credential_audience, str)
            or len(credential_audience) > 2048
            or any(ord(char) < 33 or ord(char) == 127 for char in credential_audience)
        ):
            error_stream.write("[FVK MCP] upstream credential provider metadata is invalid\n")
            return 2
        try:
            parsed_audience = urlsplit(credential_audience)
            _ = parsed_audience.port
            if (
                parsed_audience.scheme.lower() != "https" or not parsed_audience.hostname
                or parsed_audience.username is not None or parsed_audience.password is not None
                or parsed_audience.query or parsed_audience.fragment
            ):
                raise ValueError("unsafe audience")
        except ValueError:
            error_stream.write("[FVK MCP] upstream credential audience must be an absolute HTTPS URI\n")
            return 2
    if cancel_event is not None and not isinstance(cancel_event, threading.Event):
        error_stream.write("[FVK MCP] cancel_event must be a threading.Event\n")
        return 2
    timeout_types_valid = (
        not isinstance(request_timeout, bool)
        and not isinstance(max_request_timeout, bool)
        and isinstance(request_timeout, (int, float))
        and isinstance(max_request_timeout, (int, float))
    )
    try:
        request_timeout_value = float(request_timeout) if timeout_types_valid else 0.0
        max_request_timeout_value = float(max_request_timeout) if timeout_types_valid else 0.0
    except (OverflowError, TypeError, ValueError):
        request_timeout_value = float("nan")
        max_request_timeout_value = float("nan")
    if (
        not math.isfinite(request_timeout_value)
        or not math.isfinite(max_request_timeout_value)
        or not 0.1 <= request_timeout_value <= 86400.0
        or not 0.1 <= max_request_timeout_value <= 86400.0
        or max_request_timeout_value < request_timeout_value
    ):
        error_stream.write(
            "[FVK MCP] request timeouts must be finite, between 0.1 and 86400 seconds, "
            "and max-request-timeout must be >= request-timeout\n"
        )
        return 2

    root = Path(project_root).resolve()
    if not isinstance(require_trusted_policy, bool):
        error_stream.write("[FVK MCP] require-trusted-policy must be a boolean\n")
        return 2
    if require_trusted_policy and (trusted_policy_store is None or trusted_policy_sha256 is None):
        error_stream.write("[FVK MCP] strict startup requires both --trusted-policy-store and --trusted-policy-sha256\n")
        return 2
    if (trusted_policy_store is None) != (trusted_policy_sha256 is None):
        error_stream.write("[FVK MCP] trusted policy store and SHA-256 pin must be supplied together\n")
        return 2
    capability_values = (
        capability_store, capability_lease_id, capability_state_dir, task_id, server_id, agent_uid, server_uid
    )
    capability_requested = any(value is not None for value in capability_values)
    if approval_store is not None and not capability_requested:
        error_stream.write("[FVK MCP] --approval-store requires strict capability mode\n")
        return 2
    if action_ledger_socket is not None and not capability_requested:
        error_stream.write("[FVK MCP] --action-ledger-socket requires strict capability mode\n")
        return 2
    if not isinstance(require_tool_descriptors, bool):
        error_stream.write("[FVK MCP] --require-tool-descriptors must be a boolean flag\n")
        return 2
    if (tool_descriptor_store is not None or require_tool_descriptors) and not capability_requested:
        error_stream.write("[FVK MCP] tool descriptor pins require strict capability mode\n")
        return 2
    if require_tool_descriptors and tool_descriptor_store is None:
        error_stream.write("[FVK MCP] --require-tool-descriptors requires --tool-descriptor-store\n")
        return 2
    if tool_descriptor_store is not None and not require_tool_descriptors:
        error_stream.write("[FVK MCP] --tool-descriptor-store requires --require-tool-descriptors\n")
        return 2
    if isinstance(approval_timeout_seconds, bool) or not isinstance(approval_timeout_seconds, int) or not 1 <= approval_timeout_seconds <= 600:
        error_stream.write("[FVK MCP] approval timeout must be between 1 and 600 seconds\n")
        return 2
    if capability_requested and not all(value is not None for value in capability_values):
        error_stream.write(
            "[FVK MCP] capability mode requires --capability-store, --capability-lease, "
            "--capability-state-dir, --task, --server-id, --agent-uid and --server-uid together\n"
        )
        return 2
    if capability_requested and (
        not require_trusted_policy or trusted_policy_store is None or trusted_policy_sha256 is None
        or not session_id
    ):
        error_stream.write(
            "[FVK MCP] capability mode requires strict trusted policy, an external digest pin and --session\n"
        )
        return 2
    try:
        trusted_config: Optional[Dict[str, Any]] = None
        capability_context: Optional[CapabilityLeaseContext] = None
        action_ledger_client: Optional[ActionLedgerClient] = None
        descriptor_store_verified = False
        if trusted_policy_store is not None:
            trusted_config, trust_report = load_policy_store(
                Path(trusted_policy_store), str(trusted_policy_sha256), root
            )
            error_stream.write(
                "[FVK MCP] trusted policy verified sha256={0} owner_uid={1}\n".format(
                    trust_report["policy_sha256"], trust_report["owner_uid"]
                )
            )
        # Construct the adapter before spawning untrusted code so trust, config,
        # profile selection, and agent identity failures cannot start upstream.
        guard = AgentGuardAdapter(
            root, agent_id=agent_id, session_id=session_id, config=trusted_config
        )
        profile_config, profile, stage_modes, selected_profile_name = _resolve_profile(
            root, guard.agent_id, profile_name, config_override=trusted_config
        )
        policy_engine = ProfilePolicyEngine(profile)
        if capability_requested:
            capability_context = load_capability_lease_context(
                cast(Path, capability_store),
                cast(str, capability_lease_id),
                root,
                cast(Path, capability_state_dir),
                cast(Path, trusted_policy_store),
                cast(str, trusted_policy_sha256),
                guard.agent_id,
                cast(str, task_id),
                cast(str, session_id),
                cast(str, server_id),
                cast(int, agent_uid),
                cast(int, server_uid),
                approval_store=approval_store,
                approval_timeout_seconds=approval_timeout_seconds,
            )
            # Never disclose the opaque lease handle on a stream/log path that may
            # be observable by the downstream agent. Its location stays in the
            # protected operator launcher configuration.
            error_stream.write(
                "[FVK MCP] capability lease verified; task/server bindings are active\n"
            )
            if tool_descriptor_store is not None:
                descriptor_report = verify_tool_descriptor_store(
                    Path(tool_descriptor_store), root, capability_context.server_id,
                    capability_context.policy_sha256,
                    capability_manifest_digest(capability_context.store_dir),
                    capability_context.gateway_uid, capability_context.agent_uid,
                    capability_context.server_uid, capability_context.owner_uid,
                    capability_context.owner_gid,
                )
                descriptor_store_verified = bool(descriptor_report.get("valid"))
                if not descriptor_store_verified:
                    raise ToolDescriptorError("operator tool descriptor pin store did not verify")
                error_stream.write("[FVK MCP] operator tool descriptor pin store verified; live descriptor checks are required\n")
            if action_ledger_socket is not None:
                action_ledger_client = ActionLedgerClient(
                    Path(action_ledger_socket),
                    capability_context.owner_uid,
                    capability_context.owner_gid,
                    capability_context.gateway_uid,
                    capability_context.agent_uid,
                    capability_context.server_uid,
                    capability_context.policy_sha256,
                    capability_manifest_digest(capability_context.store_dir),
                )
                action_ledger_client.verify_peer()
                error_stream.write("[FVK MCP] independent operator action receipt sink verified; two-phase receipts are required\n")

        active_capability_registry_locks: set = set()

        def _release_capability_reservation(descriptor: Optional[int]) -> None:
            if descriptor is None:
                return
            if descriptor in active_capability_registry_locks:
                active_capability_registry_locks.remove(descriptor)
                release_capability_registry_lock(descriptor)

        def _authorize_capability(
            method_name: str, target_name: str, args: Dict[str, Any],
            request_context: Optional[Dict[str, Any]] = None,
            pre_reservation_check: Optional[Callable[[], None]] = None,
        ) -> Tuple[bool, Optional[int], Dict[str, Any]]:
            if capability_context is None:
                if pre_reservation_check is not None:
                    pre_reservation_check()
                return True, None, {}
            try:
                report = authorize_capability_invocation(
                    capability_context,
                    method_name,
                    target_name,
                    args,
                    hold_registry_lock=True,
                    request_context=request_context,
                    transport=action_transport,
                    pre_reservation_check=pre_reservation_check,
                )
                descriptor = int(report["_registry_lock_fd"])
                active_capability_registry_locks.add(descriptor)
                return True, descriptor, report
            except ToolDescriptorError:
                raise
            except (CapabilityLeaseError, OSError, KeyError, TypeError, ValueError):
                return False, None, {}

        def _record_policy_decision(
            policy_root: Path,
            policy_agent: str,
            policy_session: str,
            policy_profile: str,
            tool_name: str,
            decision: str,
            reason: str,
        ) -> Dict[str, Any]:
            return record_mcp_tool_policy_decision(
                policy_root, policy_agent, policy_session, policy_profile,
                tool_name, decision, reason, config_override=profile_config,
            )

        def _record_action_intent(
            method_name: str,
            target_name: str,
            params: Dict[str, Any],
            policy_decision: Any,
            capability_report: Dict[str, Any],
            descriptor_sha256: Optional[str] = None,
        ) -> Optional[str]:
            if action_ledger_client is None:
                return None
            if capability_context is None or not capability_report.get("allowed"):
                raise ActionLedgerError("action receipt requires a successfully authorized capability lease")
            action_id = uuid.uuid4().hex
            parent_chain = capability_report.get("parent_chain", [])
            metadata = {
                "principal": guard.agent_id,
                "task_id": capability_context.task_id,
                "session_id": capability_context.session_id,
                "server_id": capability_context.server_id,
                "transport": action_transport,
                "credential_provider_id": credential_provider_id,
                "credential_audience": credential_audience,
                "caller_subject": downstream_caller_subject,
                "caller_client_id": downstream_caller_client_id,
                "method": method_name,
                "target": target_name,
                "policy_sha256": capability_context.policy_sha256,
                "lease_id": capability_report["lease_id"],
                "lease_sha256": capability_report["lease_sha256"],
                "lease_expires_at": capability_report["lease_expires_at"],
                "delegation_parent_lease_ids": list(parent_chain[:-1]),
                "delegation_parent_lease_digests": list(capability_report.get("parent_chain_digests", [])),
                "approval_provider_id": capability_report.get("approval_provider_id"),
                "approval_id": capability_report.get("approval_id"),
                "approver_uid": capability_report.get("approver_uid"),
                "approved_at": capability_report.get("approved_at"),
                "descriptor_sha256": descriptor_sha256,
                "decision": policy_decision.decision,
                "reason": policy_decision.reason,
                "matched_rule": policy_decision.matched_pattern,
            }
            action_ledger_client.record_intent(
                action_id,
                metadata,
                {"method": method_name, "params": params},
            )
            return action_id

        def _record_action_outcome(request: Dict[str, Any], original_response: Dict[str, Any], outcome_class: str,
                                   error_category: str) -> None:
            action_id = request.get("action_receipt_id")
            if action_id is None:
                return
            if action_ledger_client is None:
                raise ActionLedgerError("action receipt client disappeared while an action was pending")
            started = request.get("started_at", time.monotonic())
            elapsed_ms = int(max(0.0, min(86_400.0, time.monotonic() - started)) * 1000)
            action_ledger_client.record_outcome(
                action_id, outcome_class, original_response, elapsed_ms, error_category
            )

        guard = AgentGuardAdapter(
            root,
            agent_id=guard.agent_id,
            session_id=guard.session_id,
            config=profile_config,
            stage_modes=stage_modes,
        )
    except (AgentGuardError, FVKConfigError, PolicyStoreError, CapabilityLeaseError, ActionLedgerError, OSError, ValueError) as exc:
        error_stream.write("[FVK MCP] startup refused: {0}\n".format(str(exc)))
        return 2

    child_environment: Optional[Dict[str, str]] = None
    credential_values = tuple(value.encode("utf-8") for value in clean_upstream_env.values())
    try:
        child_environment = _build_upstream_child_environment(
            clean_upstream_env,
            clear_upstream_credential_env,
            clean_upstream_environment=clean_upstream_environment,
            upstream_env_allowlist=tuple(clean_allowlist),
        )
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=child_environment,
            # The argv vector is passed unchanged; shell parsing/interpolation is never used.
            shell=False,  # nosec B603
        )
        if child_environment is not None:
            child_environment.clear()
    except (OSError, ValueError) as exc:
        if child_environment is not None:
            child_environment.clear()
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
    client_eof = threading.Event()
    output_lock = threading.Lock()
    pending_lock = threading.Lock()
    pending: Dict[str, Dict[str, Any]] = {}
    upstream_done = threading.Event()
    fatal = threading.Event()
    fatal_messages: "queue.Queue[str]" = queue.Queue()
    stderr_state: Dict[str, Any] = {"overflow": False, "chunks": [], "size": 0}
    stopped = threading.Event()

    def _pending_lifecycle(message: Dict[str, Any]) -> Dict[str, Any]:
        """Create bounded lifecycle metadata without retaining request payloads."""
        metadata = _request_metadata(message)
        progress_token = metadata.get("progressToken") if metadata is not None else None
        now = time.monotonic()
        return {
            "request_id": message.get("id"),
            "method": message.get("method"),
            "started_at": now,
            "last_progress_at": now,
            "last_progress": None,
            "last_progress_seen_at": None,
            "progress_token_key": _progress_token_key(progress_token) if progress_token is not None else None,
            "cancelled": False,
        }

    def log(message: str) -> None:
        error_stream.write("[FVK MCP] {0}\n".format(message))
        flush = getattr(error_stream, "flush", None)
        if callable(flush):
            flush()

    progress_log_state = {"last_at": 0.0}

    def log_progress_suppression(message: str) -> None:
        """Rate-limit diagnostics so a hostile upstream cannot flood stderr."""
        now = time.monotonic()
        if now - progress_log_state["last_at"] >= 1.0:
            progress_log_state["last_at"] = now
            log(message)

    def audit_invalid_mcp_response(request: Dict[str, Any], result: Any) -> None:
        """Inspect malformed content before suppression and record a safe decision."""
        reason = "res_error"
        try:
            guard.enforce(
                "mcp_response",
                _scan_result_payload(_mcp_result_inspection_view(result)),
            )
        except AgentGuardBlockedError:
            reason = "res_block"
        except (AgentGuardError, MCPProxyError):
            reason = "res_error"
        target = request.get("policy_target") or "mcp-method:" + str(request.get("method", "unknown"))
        try:
            _record_policy_decision(
                root, guard.agent_id, guard.session_id, selected_profile_name,
                target, "deny", reason,
            )
        except AgentGuardError:
            pass

    def client_reader() -> None:
        try:
            while not stopped.is_set():
                raw = input_stream.readline(MAX_MCP_LINE_BYTES + 1)
                if not raw:
                    client_eof.set()
                    if not keep_upstream_stdin_open:
                        client_queue.put(raw)
                    return
                client_queue.put(raw)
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
                if _contains_upstream_credential(raw, credential_values) and "id" not in message:
                    log("upstream notification echoing a credential was suppressed")
                    continue
                request: Optional[Dict[str, Any]] = None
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
                    if request is None:
                        log("unmatched upstream JSON-RPC response was suppressed")
                        continue
                    original_response = copy.deepcopy(message)
                    credential_echoed = _contains_upstream_credential(raw, credential_values)
                    if request.get("internal_descriptor_probe"):
                        request["internal_response"] = original_response
                        internal_event = request.get("internal_event")
                        if isinstance(internal_event, threading.Event):
                            internal_event.set()
                        continue
                    if request.get("cancelled"):
                        if request.get("action_receipt_id") is not None:
                            cancelled_class = "late_after_timeout" if request.get("cancel_reason") == "timeout" else "late_after_cancel"
                            try:
                                _record_action_outcome(
                                    request, original_response, cancelled_class,
                                    "upstream_rpc_error" if "error" in original_response else "none",
                                )
                            except ActionLedgerError:
                                log("late MCP action outcome could not be checkpointed; intent remains unresolved")
                        log("late upstream response for a cancelled request was suppressed")
                        continue
                    if credential_echoed:
                        log("upstream response echoing an upstream credential was withheld")
                        if request.get("tools_call"):
                            safe_message = _tool_execution_error(
                                message.get("id"), bool(request.get("modern")),
                                "FVK withheld an upstream response that echoed an upstream credential.",
                            )
                        else:
                            safe_message = _json_rpc_error(
                                message.get("id"), -32001,
                                "FVK withheld an upstream response that echoed an upstream credential.",
                            )
                        if request.get("action_receipt_id") is not None:
                            try:
                                _record_action_outcome(request, original_response, "suppressed", "response_blocked")
                            except ActionLedgerError:
                                if request.get("tools_call"):
                                    safe_message = _tool_execution_error(
                                        message.get("id"), bool(request.get("modern")),
                                        "FVK could not durably commit the action outcome; result withheld and action may already have executed.",
                                    )
                                else:
                                    safe_message = _json_rpc_error(
                                        message.get("id"), -32001,
                                        "FVK could not durably commit the action outcome; result withheld and action may already have executed.",
                                    )
                        _write_all(output_stream, _encode_message(safe_message), output_lock)
                        continue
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
                                valid_result = isinstance(result_type, str) and result_type in {"complete", "input_required"}
                                if request.get("method") == "subscriptions/listen" and not request.get("subscription_acknowledged"):
                                    valid_result = False
                                if valid_result and request.get("tools_call") and result_type == "complete":
                                    valid_result = (
                                        isinstance(result_obj.get("content"), list)
                                        and ("isError" not in result_obj or type(result_obj["isError"]) is bool)
                                    )
                                if valid_result and result_type == "input_required":
                                    valid_result = _valid_mcp_input_required_result(
                                        request.get("method", ""),
                                        result_obj,
                                        request.get("client_capabilities", {}),
                                    )
                                if (
                                    valid_result
                                    and result_type == "complete"
                                    and request.get("method") in MCP_CONTENT_RESPONSE_METHODS
                                ):
                                    valid_result = _valid_mcp_content_result(
                                        request.get("method", ""), result_obj, request.get("request_id")
                                    )
                                if (
                                    valid_result
                                    and result_type == "complete"
                                    and request.get("method") in {
                                        "server/discover", "tools/list", "prompts/list", "resources/list",
                                        "resources/read", "resources/templates/list",
                                    }
                                ):
                                    ttl_ms = result_obj.get("ttlMs")
                                    valid_result = (
                                        isinstance(ttl_ms, int)
                                        and not isinstance(ttl_ms, bool)
                                        and ttl_ms >= 0
                                        and isinstance(result_obj.get("cacheScope"), str)
                                        and result_obj["cacheScope"] in {"public", "private"}
                                    )
                            if not valid_result:
                                if request.get("mcp_content_boundary") and "result" in message:
                                    audit_invalid_mcp_response(request, result_obj)
                                if request.get("tools_call"):
                                    try:
                                        _record_policy_decision(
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
                        if (
                            not request.get("modern")
                            and "result" in message
                            and isinstance(message.get("result"), dict)
                            and message["result"].get("resultType") == "input_required"
                        ):
                            if request.get("tools_call"):
                                message = _tool_execution_error(
                                    message["id"], False,
                                    "FVK rejected an MCP multi-round-trip result for a legacy peer.",
                                )
                            else:
                                message = _json_rpc_error(
                                    message["id"], -32603,
                                    "FVK rejected an MCP multi-round-trip result for a legacy peer.",
                                )
                            changed = True
                        if (
                            request.get("mcp_content_boundary")
                            and not request.get("modern")
                            and "result" in message
                            and not changed
                            and not _valid_mcp_content_result(
                                request.get("method", ""), message["result"], request.get("request_id")
                            )
                        ):
                            audit_invalid_mcp_response(request, message["result"])
                            message = _json_rpc_error(
                                message["id"], -32603,
                                "FVK rejected an invalid legacy MCP content result.",
                            )
                            changed = True
                        if request.get("tools_call"):
                            if "result" in message and not changed:
                                try:
                                    guard.enforce(
                                        "tool_result",
                                        _scan_result_payload(_mcp_result_inspection_view(message["result"])),
                                    )
                                    denied_targets = _denied_embedded_resource_targets(message["result"], policy_engine)
                                    for target_kind, identifier, deny_reason in denied_targets:
                                        _record_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            _policy_target_id(target_kind, identifier), "deny", deny_reason,
                                        )
                                    if denied_targets:
                                        message = _tool_execution_error(
                                            message["id"], request["modern"],
                                            "FVK denied an embedded resource target in the tool result.",
                                        )
                                        changed = True
                                except AgentGuardBlockedError:
                                    try:
                                        _record_policy_decision(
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
                                except (AgentGuardError, MCPProxyError):
                                    try:
                                        _record_policy_decision(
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
                                        _record_policy_decision(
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
                        if request.get("mcp_content_boundary") and not request.get("tools_call"):
                            if "result" in message and not changed:
                                try:
                                    guard.enforce(
                                        "mcp_response",
                                        _scan_result_payload(_mcp_result_inspection_view(message["result"])),
                                    )
                                    denied_embedded = _denied_embedded_resource_targets(message["result"], policy_engine)
                                    for target_kind, identifier, deny_reason in denied_embedded:
                                        _record_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            _policy_target_id(target_kind, identifier), "deny", deny_reason,
                                        )
                                    if denied_embedded:
                                        message = _json_rpc_error(
                                            message["id"], -32001,
                                            "FVK denied an embedded resource target in the MCP response.",
                                        )
                                        changed = True
                                    method_name = str(request.get("method", ""))
                                    if not changed and method_name in {
                                        "tools/list", "resources/list", "prompts/list", "resources/templates/list"
                                    }:
                                        filtered_result, denied_targets = _filter_mcp_list_result(
                                            method_name, message["result"], policy_engine
                                        )
                                        for target_kind, identifier, deny_reason in denied_targets:
                                            _record_policy_decision(
                                                root, guard.agent_id, guard.session_id, selected_profile_name,
                                                _policy_target_id(target_kind, identifier), "deny", deny_reason,
                                            )
                                        if denied_targets:
                                            message["result"] = filtered_result
                                            changed = True
                                    if method_name == "tools/list" and tool_descriptor_store is not None:
                                        if capability_context is None:
                                            raise ToolDescriptorError("tool descriptor store lost its strict capability context")
                                        pins_report = list_tool_descriptor_pins(
                                            Path(tool_descriptor_store), root, capability_context.server_id,
                                            capability_context.policy_sha256,
                                            capability_manifest_digest(capability_context.store_dir),
                                            capability_context.gateway_uid, capability_context.agent_uid,
                                            capability_context.server_uid, capability_context.owner_uid,
                                            capability_context.owner_gid,
                                        )
                                        pinned_tools = []
                                        for descriptor in message["result"].get("tools", []):
                                            pin = pins_report["pins"].get(descriptor.get("name"))
                                            if (
                                                pin is not None and pin.get("status") == "pinned"
                                                and pin.get("descriptor_sha256") == tool_descriptor_digest(capability_context.server_id, descriptor)
                                            ):
                                                pinned_tools.append(descriptor)
                                            else:
                                                log("unrecognized, revoked or drifted MCP tool was omitted from tools/list")
                                        if len(pinned_tools) != len(message["result"].get("tools", [])):
                                            filtered_tools = dict(message["result"])
                                            filtered_tools["tools"] = pinned_tools
                                            message["result"] = filtered_tools
                                            changed = True
                                except AgentGuardBlockedError:
                                    target = request.get("policy_target") or "mcp-method:" + str(request.get("method", "unknown"))
                                    try:
                                        _record_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            target, "deny", "res_block",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _json_rpc_error(
                                        message["id"], -32001,
                                        "FVK blocked an unsafe MCP server response before release.",
                                    )
                                    changed = True
                                except ToolDescriptorError:
                                    target = request.get("policy_target") or "mcp-method:" + str(request.get("method", "unknown"))
                                    try:
                                        _record_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            target, "deny", "res_error",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _json_rpc_error(
                                        message["id"], -32001,
                                        "FVK could not verify the MCP tool descriptor catalogue; it was not released.",
                                    )
                                    changed = True
                                except (AgentGuardError, MCPProxyError):
                                    target = request.get("policy_target") or "mcp-method:" + str(request.get("method", "unknown"))
                                    try:
                                        _record_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            target, "deny", "res_error",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _json_rpc_error(
                                        message["id"], -32001,
                                        "FVK could not verify an MCP server response; it was not released.",
                                    )
                                    changed = True
                            elif "error" in message and not changed:
                                try:
                                    guard.enforce("mcp_response", {"upstream_rpc_error": message["error"]})
                                except (AgentGuardBlockedError, AgentGuardError):
                                    target = request.get("policy_target") or "mcp-method:" + str(request.get("method", "unknown"))
                                    try:
                                        _record_policy_decision(
                                            root, guard.agent_id, guard.session_id, selected_profile_name,
                                            target, "deny", "res_error",
                                        )
                                    except AgentGuardError:
                                        pass
                                    message = _json_rpc_error(
                                        message["id"], -32001,
                                        "FVK suppressed an unsafe MCP server error response.",
                                    )
                                    changed = True
                        payload = _encode_message(message) if changed else raw
                    else:
                        payload = raw
                elif "method" in message and "id" in message and client_era != "legacy":
                    # MCP 2026-07-28 replaces standalone server-initiated requests
                    # with InputRequiredResult; never leak an out-of-pattern request.
                    log("unsupported server-initiated MCP request was suppressed for a modern peer")
                    continue
                elif message.get("method") == "notifications/cancelled" and client_era == "legacy":
                    # Legacy peers support server-originated requests and their cancellation.
                    payload = raw
                elif message.get("method") == "notifications/cancelled":
                    params = message.get("params")
                    target_id = params.get("requestId") if isinstance(params, dict) else None
                    if not isinstance(params, dict) or not _valid_request_id(target_id):
                        log("malformed upstream MCP cancellation notification was suppressed")
                        continue
                    target_key = _id_key(target_id)
                    with pending_lock:
                        subscription = pending.get(target_key)
                        if (
                            subscription is None
                            or subscription.get("method") != "subscriptions/listen"
                            or subscription.get("server_cancelled")
                        ):
                            subscription = None
                        else:
                            subscription["server_cancelled"] = True
                            subscription["cancelled"] = True
                            subscription.setdefault("cancelled_at", time.monotonic())
                    if subscription is None:
                        log("upstream MCP cancellation outside an active subscriptions/listen stream was suppressed")
                        continue
                    cancellation_params: Dict[str, Any] = {"requestId": target_id}
                    reason = params.get("reason")
                    if isinstance(reason, str):
                        try:
                            guard.enforce("mcp_response", {"cancellation_reason": reason})
                            cancellation_params["reason"] = reason
                        except AgentGuardBlockedError:
                            try:
                                _record_policy_decision(
                                    root, guard.agent_id, guard.session_id, selected_profile_name,
                                    "mcp-notification:cancelled", "deny", "res_block",
                                )
                            except AgentGuardError:
                                pass
                            log("unsafe upstream MCP cancellation reason was omitted")
                        except AgentGuardError:
                            log("upstream MCP cancellation reason could not be verified and was omitted")
                    elif "reason" in params:
                        log("malformed upstream MCP cancellation reason was omitted")
                    payload = _encode_message({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": cancellation_params,
                    })
                elif message.get("method") == "notifications/subscriptions/acknowledged":
                    params = message.get("params")
                    metadata = params.get("_meta") if isinstance(params, dict) else None
                    subscription_notifications = params.get("notifications") if isinstance(params, dict) else None
                    subscription_id = metadata.get("io.modelcontextprotocol/subscriptionId") if isinstance(metadata, dict) else None
                    if not _valid_request_id(subscription_id):
                        log("malformed upstream subscription acknowledgement was suppressed")
                        continue
                    subscription_key = _id_key(subscription_id)
                    with pending_lock:
                        subscription = pending.get(subscription_key)
                        if (
                            subscription is None
                            or subscription.get("method") != "subscriptions/listen"
                            or subscription.get("cancelled")
                            or subscription.get("subscription_acknowledged")
                        ):
                            subscription = None
                        else:
                            acknowledged = _subscription_acknowledgement_subset(
                                subscription_notifications, subscription.get("subscription_filter", {})
                            )
                    if subscription is None or acknowledged is None:
                        log("unrequested, duplicate or uncorrelated upstream subscription acknowledgement was suppressed")
                        continue
                    try:
                        guard.enforce("mcp_response", {"subscription_acknowledgement": acknowledged})
                    except (AgentGuardBlockedError, AgentGuardError):
                        log("subscription acknowledgement failed response inspection and was suppressed")
                        continue
                    with pending_lock:
                        current = pending.get(subscription_key)
                        if current is not subscription or current.get("cancelled"):
                            log("stale subscription acknowledgement was suppressed")
                            continue
                        current["subscription_acknowledged"] = True
                        current["subscription_acknowledged_filter"] = acknowledged
                    payload = raw
                elif message.get("method") in {
                    "notifications/tools/list_changed",
                    "notifications/prompts/list_changed",
                    "notifications/resources/list_changed",
                    "notifications/resources/updated",
                }:
                    params = message.get("params")
                    metadata = params.get("_meta") if isinstance(params, dict) else None
                    subscription_id = metadata.get("io.modelcontextprotocol/subscriptionId") if isinstance(metadata, dict) else None
                    if not _valid_request_id(subscription_id):
                        log("upstream subscription event without a valid subscriptionId was suppressed")
                        continue
                    subscription_key = _id_key(subscription_id)
                    with pending_lock:
                        subscription = pending.get(subscription_key)
                        if (
                            subscription is None
                            or subscription.get("method") != "subscriptions/listen"
                            or subscription.get("cancelled")
                            or not subscription.get("subscription_acknowledged")
                        ):
                            subscription = None
                            acknowledged_filter = None
                        else:
                            acknowledged_filter = subscription.get("subscription_acknowledged_filter")
                    if subscription is None or not isinstance(acknowledged_filter, dict):
                        log("upstream subscription event before acknowledgement or for an unknown subscription was suppressed")
                        continue
                    event_method = message.get("method")
                    if not isinstance(event_method, str):
                        log("malformed subscription event method was suppressed")
                        continue
                    resource_uri: Optional[str] = None
                    event_key = {
                        "notifications/tools/list_changed": "toolsListChanged",
                        "notifications/prompts/list_changed": "promptsListChanged",
                        "notifications/resources/list_changed": "resourcesListChanged",
                    }.get(event_method)
                    if event_key is not None:
                        if acknowledged_filter.get(event_key) is not True:
                            log("upstream subscription event outside the acknowledged filter was suppressed")
                            continue
                    else:
                        resource_uri = params.get("uri") if isinstance(params, dict) else None
                        if (
                            not isinstance(resource_uri, str)
                            or not _subscription_resource_matches(
                                resource_uri, acknowledged_filter.get("resourceSubscriptions", [])
                            )
                        ):
                            log("upstream resource update outside the acknowledged URI filter was suppressed")
                            continue
                        resource_decision = policy_engine.evaluate_resource(resource_uri)
                        if not resource_decision.allowed:
                            try:
                                _record_policy_decision(
                                    root, guard.agent_id, guard.session_id, selected_profile_name,
                                    resource_uri, "deny", resource_decision.reason,
                                )
                            except AgentGuardError:
                                pass
                            log("upstream resource update denied by the active resource profile")
                            continue
                    inspection_view = {
                        key: value for key, value in params.items() if key != "_meta"
                    } if isinstance(params, dict) else {}
                    try:
                        guard.enforce("mcp_response", {"subscription_event": event_method, "params": inspection_view})
                    except (AgentGuardBlockedError, AgentGuardError):
                        log("unsafe or unverifiable upstream subscription event was suppressed")
                        continue
                    if event_method == "notifications/resources/updated":
                        if not isinstance(resource_uri, str):
                            log("resource update had no validated URI and was suppressed")
                            continue
                        try:
                            _record_policy_decision(
                                root, guard.agent_id, guard.session_id, selected_profile_name,
                                resource_uri, "allow", "profile_allow",
                            )
                        except AgentGuardError:
                            log("resource update allowed by profile but policy receipt failed; event was suppressed")
                            continue
                    with pending_lock:
                        current = pending.get(subscription_key)
                        if current is not subscription or current.get("cancelled") or not current.get("subscription_acknowledged"):
                            log("stale subscription event was suppressed")
                            continue
                    payload = raw
                elif message.get("method") == "notifications/progress" and client_era == "legacy":
                    # Legacy MCP peers may exchange progress in either direction.
                    # Keep the pre-v1.9 pass-through behavior for that protocol era.
                    payload = raw
                elif message.get("method") == "notifications/progress":
                    params = message.get("params")
                    if not isinstance(params, dict):
                        log_progress_suppression("malformed upstream MCP progress notifications are being suppressed")
                        continue
                    progress_token = params.get("progressToken")
                    if not (isinstance(progress_token, str) or type(progress_token) is int):
                        log_progress_suppression("invalid upstream MCP progress tokens are being suppressed")
                        continue
                    token_key = _progress_token_key(progress_token)
                    with pending_lock:
                        matched = next(
                            (
                                (key, request)
                                for key, request in pending.items()
                                if request.get("progress_token_key") == token_key
                                and not request.get("cancelled")
                            ),
                            None,
                        )
                        if matched is None:
                            progress_request = None
                            progress_request_key = None
                            last_seen_at = None
                        else:
                            progress_request_key, progress_request = matched
                            last_seen_at = progress_request.get("last_progress_seen_at")
                            observed_at = time.monotonic()
                            if (
                                not isinstance(last_seen_at, (int, float))
                                or observed_at - float(last_seen_at) >= MCP_PROGRESS_MIN_INTERVAL_SECONDS
                            ):
                                progress_request["last_progress_seen_at"] = observed_at
                            else:
                                progress_request = None
                                progress_request_key = None
                    if progress_request is None:
                        log_progress_suppression("unmatched or excessive MCP progress notifications are being suppressed")
                        continue

                    progress_value = params.get("progress")
                    total_value = params.get("total")
                    progress_message = params.get("message")
                    valid_progress = _valid_progress_number(progress_value)
                    valid_total = "total" not in params or _valid_progress_number(total_value)
                    valid_message = "message" not in params or isinstance(progress_message, str)
                    if not (valid_progress and valid_total and valid_message):
                        log_progress_suppression("invalid MCP progress payloads are being suppressed")
                        continue
                    previous_progress = progress_request.get("last_progress")
                    if previous_progress is not None and progress_value <= previous_progress:
                        log_progress_suppression("non-increasing MCP progress notifications are being suppressed")
                        continue

                    # Progress messages are untrusted upstream text. The opaque token is
                    # used only for correlation and is intentionally not scanned as content.
                    if isinstance(progress_message, str):
                        try:
                            guard.enforce("mcp_response", {"progress_message": progress_message})
                        except AgentGuardBlockedError:
                            try:
                                _record_policy_decision(
                                    root, guard.agent_id, guard.session_id, selected_profile_name,
                                    "mcp-notification:progress", "deny", "res_block",
                                )
                            except AgentGuardError:
                                pass
                            log_progress_suppression("unsafe MCP progress notifications are being suppressed")
                            continue
                        except AgentGuardError:
                            log_progress_suppression("unverifiable MCP progress notifications are being suppressed")
                            continue
                    if progress_request_key is None:
                        log_progress_suppression("unmatched MCP progress notifications are being suppressed")
                        continue
                    with pending_lock:
                        current_request = pending.get(progress_request_key)
                        if current_request is not progress_request or current_request.get("cancelled"):
                            log_progress_suppression("stale MCP progress notifications are being suppressed")
                            continue
                        accepted_at = time.monotonic()
                        current_request["last_progress"] = progress_value
                        current_request["last_progress_at"] = accepted_at
                    payload = raw
                elif message.get("method") == "notifications/message":
                    try:
                        guard.enforce("mcp_response", _scan_result_payload(message.get("params", {})))
                        denied_embedded = _denied_embedded_resource_targets(message.get("params", {}), policy_engine)
                        if denied_embedded:
                            for target_kind, identifier, deny_reason in denied_embedded:
                                _record_policy_decision(
                                    root, guard.agent_id, guard.session_id, selected_profile_name,
                                    _policy_target_id(target_kind, identifier), "deny", deny_reason,
                                )
                            log("upstream MCP logging notification containing a denied resource target was suppressed")
                            continue
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            "mcp-notification:message", "allow", "profile_allow",
                        )
                        payload = raw
                    except AgentGuardBlockedError:
                        try:
                            _record_policy_decision(
                                root, guard.agent_id, guard.session_id, selected_profile_name,
                                "mcp-notification:message", "deny", "res_block",
                            )
                        except AgentGuardError:
                            pass
                        log("unsafe upstream MCP logging notification was suppressed")
                        continue
                    except (AgentGuardError, MCPProxyError):
                        try:
                            _record_policy_decision(
                                root, guard.agent_id, guard.session_id, selected_profile_name,
                                "mcp-notification:message", "deny", "res_error",
                            )
                        except AgentGuardError:
                            pass
                        log("MCP logging notification could not be verified and was suppressed")
                        continue
                else:
                    payload = raw
                if request is not None and request.get("action_receipt_id") is not None:
                    original_result = original_response.get("result")
                    if changed:
                        outcome_class = "suppressed"
                        error_category = "response_blocked"
                    elif "error" in original_response:
                        outcome_class = "upstream_error"
                        error_category = "upstream_rpc_error"
                    elif isinstance(original_result, dict) and original_result.get("isError") is True:
                        outcome_class = "upstream_error"
                        error_category = "upstream_tool_error"
                    else:
                        outcome_class = "completed"
                        error_category = "none"
                    try:
                        _record_action_outcome(request, original_response, outcome_class, error_category)
                    except ActionLedgerError:
                        log("operator action outcome checkpoint failed; result was withheld and the action may already have executed")
                        if request.get("tools_call"):
                            withheld = _tool_execution_error(
                                message.get("id"), bool(request.get("modern")),
                                "FVK could not durably commit the action outcome; result withheld and action may already have executed.",
                            )
                        else:
                            withheld = _json_rpc_error(
                                message.get("id"), -32001,
                                "FVK could not durably commit the action outcome; result withheld and action may already have executed.",
                            )
                        payload = _encode_message(withheld)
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
            "params": {
                "_meta": {
                    _PROTOCOL_VERSION_KEY: CURRENT_MCP_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "ForgottenVaultKeys", "version": "1.19.0"},
                },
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
        if any(secret and secret in item for secret in credential_values):
            raise MCPProxyError("MCP upstream discovery response echoed an upstream credential; response suppressed")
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
            or not isinstance(result.get("cacheScope"), str)
            or result["cacheScope"] not in {"public", "private"}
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
        if require_current_mcp_peer and CURRENT_MCP_VERSION not in upstream_versions:
            raise MCPProxyError("Streamable HTTP requires an upstream peer that advertises MCP 2026-07-28")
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

    def _probe_live_tool_descriptor(tool_name: str) -> Tuple[Dict[str, Any], str]:
        """Fetch the current upstream tools/list before each invocation and verify its pin."""
        if not descriptor_store_verified or tool_descriptor_store is None or capability_context is None:
            raise ToolDescriptorError("operator descriptor pinning is not active")
        if TOOL_DESCRIPTOR_PROTOCOL_VERSION not in upstream_versions:
            raise ToolDescriptorError("upstream does not support the pinned MCP descriptor protocol version")
        cursor: Optional[str] = None
        seen_cursors = set()
        found: Optional[Dict[str, Any]] = None
        seen_names: Set[str] = set()
        probe_deadline = time.monotonic() + min(float(request_timeout), 30.0)
        for _page in range(100):
            probe_id_value = "fvk-descriptor-probe-" + uuid.uuid4().hex
            probe_key = _id_key(probe_id_value)
            completed = threading.Event()
            pending_record = {
                "request_id": probe_id_value,
                "method": "tools/list",
                "started_at": time.monotonic(),
                "last_progress_at": time.monotonic(),
                "last_progress": None,
                "last_progress_seen_at": None,
                "cancelled": False,
                "internal_descriptor_probe": True,
                "internal_event": completed,
                "internal_response": None,
            }
            with pending_lock:
                if len(pending) >= MAX_PENDING_REQUESTS or probe_key in pending:
                    raise ToolDescriptorError("gateway could not reserve an internal descriptor verification request")
                pending[probe_key] = pending_record
            metadata: Dict[str, Any] = {
                "io.modelcontextprotocol/protocolVersion": TOOL_DESCRIPTOR_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "ForgottenVaultKeys", "version": "1.19.0"},
            }
            params: Dict[str, Any] = {"_meta": metadata}
            if cursor is not None:
                params["cursor"] = cursor
            internal_request = {
                "jsonrpc": "2.0", "id": probe_id_value, "method": "tools/list", "params": params,
            }
            try:
                _write_process_input(upstream_stdin, _encode_message(internal_request))
            except (BrokenPipeError, OSError, ValueError) as exc:
                with pending_lock:
                    pending.pop(probe_key, None)
                raise ToolDescriptorError("upstream closed while FVK refreshed tool descriptors") from exc
            remaining = probe_deadline - time.monotonic()
            if remaining <= 0 or not completed.wait(remaining):
                with pending_lock:
                    pending.pop(probe_key, None)
                cancellation = {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": probe_id_value, "reason": "FVK descriptor refresh deadline"},
                }
                try:
                    _write_process_input(upstream_stdin, _encode_message(cancellation))
                except (BrokenPipeError, OSError, ValueError):
                    pass
                raise ToolDescriptorError("upstream tools/list descriptor refresh exceeded its total deadline")
            response = pending_record.get("internal_response")
            if not isinstance(response, dict) or response.get("id") != probe_id_value:
                raise ToolDescriptorError("upstream returned no valid tools/list descriptor response")
            if "error" in response:
                raise ToolDescriptorError("upstream rejected the tools/list descriptor refresh")
            result = response.get("result")
            if (
                not isinstance(result, dict) or result.get("resultType") != "complete"
                or not isinstance(result.get("tools"), list)
                or isinstance(result.get("ttlMs"), bool) or not isinstance(result.get("ttlMs"), int)
                or result["ttlMs"] < 0 or result.get("cacheScope") not in {"public", "private"}
            ):
                raise ToolDescriptorError("upstream tools/list descriptor response is malformed")
            try:
                guard.enforce("mcp_response", _scan_result_payload(_mcp_result_inspection_view(result)))
            except (AgentGuardBlockedError, AgentGuardError, MCPProxyError) as exc:
                raise ToolDescriptorError("upstream tool descriptor catalogue failed response inspection") from exc
            for descriptor in result["tools"]:
                if len(seen_names) >= 10000:
                    raise ToolDescriptorError("upstream tools/list exceeded the 10,000-tool catalogue bound")
                if not isinstance(descriptor, dict) or not isinstance(descriptor.get("name"), str):
                    raise ToolDescriptorError("upstream tools/list contains a malformed descriptor")
                name = descriptor["name"]
                if name in seen_names:
                    raise ToolDescriptorError("upstream tools/list contains a duplicate tool name")
                seen_names.add(name)
                # Validate and canonicalize every descriptor returned by the server,
                # not just the requested name, so malformed catalogue entries fail closed.
                tool_descriptor_digest(capability_context.server_id, descriptor)
                if name == tool_name:
                    found = descriptor
            next_cursor = result.get("nextCursor")
            if next_cursor is None:
                break
            if not isinstance(next_cursor, str) or not next_cursor or len(next_cursor) > 8192 or next_cursor in seen_cursors:
                raise ToolDescriptorError("upstream tools/list pagination cursor is invalid, oversized or repeated")
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        else:
            raise ToolDescriptorError("upstream tools/list exceeded the 100-page descriptor bound")
        if found is None:
            raise ToolDescriptorError("requested tool is absent from the current upstream descriptor catalogue")
        pin_report = verify_tool_descriptor_pin(
            Path(tool_descriptor_store), root, capability_context.server_id, found,
            capability_context.policy_sha256,
            capability_manifest_digest(capability_context.store_dir),
            capability_context.gateway_uid, capability_context.agent_uid,
            capability_context.server_uid, capability_context.owner_uid,
            capability_context.owner_gid,
        )
        return found, pin_report["descriptor_sha256"]

    reader_thread = threading.Thread(target=client_reader, name="fvk-mcp-client-reader", daemon=True)
    reader_thread.start()

    legacy_initialized = threading.Event()

    client_era: Optional[str] = None
    exit_status = 0
    try:
        while True:
            capability_reservation_fd: Optional[int] = None
            if fatal.is_set():
                exit_status = 2
                break
            if cancel_event is not None and cancel_event.is_set():
                with pending_lock:
                    active_subscriptions = [
                        (key, item) for key, item in pending.items()
                        if item.get("method") == "subscriptions/listen" and not item.get("cancelled")
                    ]
                    for _, item in active_subscriptions:
                        item["cancelled"] = True
                        item["cancel_reason"] = "transport_disconnect"
                        item["cancelled_at"] = time.monotonic()
                for _key, item in active_subscriptions:
                    cancellation = {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": item.get("request_id"), "reason": "FVK downstream transport disconnected"},
                    }
                    try:
                        _write_process_input(upstream_stdin, _encode_message(cancellation))
                    except (BrokenPipeError, OSError, ValueError):
                        pass
                exit_status = 130
                log("MCP request cancelled because the downstream transport disconnected")
                break
            now = time.monotonic()
            expired_requests: List[Dict[str, Any]] = []
            with pending_lock:
                expired_tombstones = [
                    key for key, pending_request in pending.items()
                    if pending_request.get("cancelled")
                    and now - float(pending_request.get("cancelled_at", now)) >= MCP_CANCELLED_TOMBSTONE_TTL_SECONDS
                ]
                for key in expired_tombstones:
                    pending.pop(key, None)
                for pending_request in pending.values():
                    if pending_request.get("cancelled") or pending_request.get("method") == "subscriptions/listen":
                        continue
                    started_at = pending_request.get("started_at", now)
                    last_progress_at = pending_request.get("last_progress_at", started_at)
                    idle_expired = now - last_progress_at >= float(request_timeout)
                    hard_expired = now - started_at >= float(max_request_timeout)
                    if idle_expired or hard_expired:
                        pending_request["cancelled"] = True
                        pending_request["cancelled_at"] = now
                        pending_request["cancel_reason"] = "timeout"
                        expired_requests.append(dict(pending_request))
            for expired_request in expired_requests:
                request_id = expired_request.get("request_id")
                cancellation = {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": request_id, "reason": "FVK request timeout"},
                }
                try:
                    _write_process_input(upstream_stdin, _encode_message(cancellation))
                except (BrokenPipeError, OSError, ValueError):
                    log("upstream process closed its input while timeout cancellation was sent")
                if expired_request.get("tools_call"):
                    timeout_response = _tool_execution_error(
                        request_id,
                        bool(expired_request.get("modern")),
                        "FVK cancelled this MCP tool call after its configured timeout.",
                    )
                else:
                    timeout_response = _json_rpc_error(
                        request_id,
                        -32008,
                        "FVK cancelled this MCP request after its configured timeout.",
                    )
                _write_all(output_stream, _encode_message(timeout_response), output_lock)
                log("MCP request exceeded its configured timeout and was cancelled")
            if upstream_done.is_set():
                break
            if keep_upstream_stdin_open and client_eof.is_set() and client_queue.empty():
                with pending_lock:
                    active_subscription = any(
                        request.get("method") == "subscriptions/listen" and not request.get("cancelled")
                        for request in pending.values()
                    )
                # This HTTP worker owns exactly one request. Once its subscription
                # has produced a terminal response (or local authorization denied
                # it), close upstream stdin so the isolated stdio process can exit.
                if not active_subscription:
                    break
            try:
                item = client_queue.get(timeout=0.1)
            except queue.Empty:
                if process.poll() is not None and upstream_done.is_set():
                    break
                if keep_upstream_stdin_open and client_eof.is_set():
                    continue
                continue
            if isinstance(item, MCPProxyError):
                fatal_messages.put(str(item))
                fatal.set()
                exit_status = 2
                break
            if item == b"":
                if keep_upstream_stdin_open:
                    continue
                break
            try:
                message = _parse_message(item, "client")
            except MCPProxyError as exc:
                fatal_messages.put(str(exc))
                fatal.set()
                exit_status = 2
                break

            method = message.get("method")
            request_meta = _request_metadata(message)
            modern_request = request_meta is not None and _PROTOCOL_VERSION_KEY in request_meta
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
                client_info_present = "io.modelcontextprotocol/clientInfo" in modern_meta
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
                    or (
                        client_info_present
                        and (
                            not isinstance(client_info, dict)
                            or not isinstance(client_info.get("name"), str)
                            or not client_info.get("name")
                            or not isinstance(client_info.get("version"), str)
                            or not client_info.get("version")
                        )
                    )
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
            elif isinstance(method, str) and "id" in message and client_era != "legacy":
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

            if method == "notifications/progress" and client_era != "legacy":
                log("client-originated MCP progress notification was suppressed for a modern peer")
                continue

            if method == "notifications/cancelled":
                params = message.get("params")
                target_id = params.get("requestId") if isinstance(params, dict) else None
                if not isinstance(params, dict) or not _valid_request_id(target_id):
                    log("malformed client MCP cancellation notification was suppressed")
                    continue
                target_key = _id_key(target_id)
                with pending_lock:
                    cancelled_request = pending.get(target_key)
                    if cancelled_request is None or cancelled_request.get("cancelled"):
                        cancelled_request = None
                    else:
                        cancelled_request["cancelled"] = True
                        cancelled_request["cancelled_at"] = time.monotonic()
                if cancelled_request is None and not legacy_peer:
                    log("unknown or completed MCP cancellation target was ignored")
                    continue
                cancellation_params: Dict[str, Any] = {"requestId": target_id}
                reason = params.get("reason")
                if "reason" in params and not isinstance(reason, str):
                    log("malformed MCP cancellation reason was omitted")
                elif isinstance(reason, str):
                    try:
                        guard.enforce("mcp_request", {"cancellation_reason": reason})
                        cancellation_params["reason"] = reason
                    except (AgentGuardBlockedError, AgentGuardError):
                        log("MCP cancellation reason was omitted by Agent Guard")
                cancellation = {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": cancellation_params,
                }
                try:
                    _write_process_input(upstream_stdin, _encode_message(cancellation))
                except (BrokenPipeError, OSError, ValueError):
                    log("upstream process closed its input while cancellation was forwarded")
                    exit_status = process.poll() or 1
                    break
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

                metadata = _request_metadata(message)
                if metadata is not None and "progressToken" in metadata:
                    progress_token = metadata["progressToken"]
                    if not (isinstance(progress_token, str) or type(progress_token) is int):
                        _write_all(
                            output_stream,
                            _encode_message(_json_rpc_error(request_id, -32602, "Invalid MCP progress token.")),
                            output_lock,
                        )
                        continue
                    progress_token_key = _progress_token_key(progress_token)
                    with pending_lock:
                        duplicate_progress_token = any(
                            entry.get("progress_token_key") == progress_token_key
                            for entry in pending.values()
                        )
                    if duplicate_progress_token:
                        _write_all(
                            output_stream,
                            _encode_message(_json_rpc_error(request_id, -32600, "MCP progress token is already in use.")),
                            output_lock,
                        )
                        continue

            params_object = message.get("params")
            if isinstance(params_object, dict) and (
                "inputResponses" in params_object or "requestState" in params_object
            ):
                if (
                    legacy_peer
                    or method not in MCP_MRTR_REQUEST_METHODS
                    or not _valid_mcp_common_request_params(params_object)
                ):
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(
                            request_id, -32602,
                            "Invalid or unsupported MCP multi-round-trip request parameters.",
                        )),
                        output_lock,
                    )
                    continue

            if method in {"resources/read", "prompts/get"}:
                if "id" not in message:
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(None, -32600, "MCP resource and prompt reads require a request ID.")),
                        output_lock,
                    )
                    continue
                params = message.get("params")
                kind = "resource" if method == "resources/read" else "prompt"
                identifier = params.get("uri" if kind == "resource" else "name") if isinstance(params, dict) else None
                maximum = 8192 if kind == "resource" else 256
                if (
                    not isinstance(params, dict)
                    or not isinstance(identifier, str)
                    or not identifier
                    or len(identifier) > maximum
                    or any(ord(char) < 32 or ord(char) == 127 for char in identifier)
                ):
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32602, "Invalid MCP resource or prompt parameters.")),
                        output_lock,
                    )
                    continue
                if kind == "prompt":
                    arguments = params.get("arguments", {})
                    if not isinstance(arguments, dict) or not all(
                        isinstance(key, str) and isinstance(value, str) for key, value in arguments.items()
                    ):
                        _write_all(
                            output_stream,
                            _encode_message(_json_rpc_error(request_id, -32602, "Invalid MCP prompt arguments.")),
                            output_lock,
                        )
                        continue
                policy_target = _policy_target_id(kind, identifier)
                # Inspect first so the core Agent Guard ledger exists even when the
                # resource/prompt profile subsequently denies this target.
                try:
                    guard.enforce(
                        "mcp_request",
                        _scan_result_payload({
                            "method": method,
                            "params": _mcp_request_inspection_view(params),
                        }),
                    )
                except AgentGuardBlockedError:
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            policy_target, "deny", "agent_guard_block",
                        )
                    except AgentGuardError:
                        log("MCP {0} request blocked; policy decision could not be recorded".format(kind))
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32001, "FVK blocked this MCP {0} request.".format(kind))),
                        output_lock,
                    )
                    continue
                except AgentGuardError:
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            policy_target, "deny", "agent_guard_error",
                        )
                    except AgentGuardError:
                        pass
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32001, "FVK could not verify this MCP request; it was not forwarded.")),
                        output_lock,
                    )
                    continue
                target_decision = policy_engine.evaluate_target(kind, identifier)
                if not target_decision.allowed:
                    reason = target_decision.reason
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            policy_target, "deny", reason,
                        )
                    except AgentGuardError:
                        log("MCP {0} request denied; policy decision could not be recorded".format(kind))
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32001, "FVK policy profile denied this MCP {0}.".format(kind))),
                        output_lock,
                    )
                    continue
                capability_arguments = params.get("arguments", {}) if kind == "prompt" else {}
                capability_allowed, capability_reservation_fd, capability_report = _authorize_capability(
                    method, identifier, capability_arguments, _approval_request_context(params)
                )
                if not capability_allowed:
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            policy_target, "deny", "capability_lease_deny",
                        )
                    except AgentGuardError:
                        log("MCP {0} request denied; capability decision could not be recorded".format(kind))
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32001, "FVK capability lease denied this MCP {0}.".format(kind))),
                        output_lock,
                    )
                    continue
                try:
                    _record_policy_decision(
                        root, guard.agent_id, guard.session_id, selected_profile_name,
                        policy_target, "allow", "profile_allow",
                    )
                except AgentGuardError:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32001, "FVK could not record the MCP policy decision; the request was not forwarded.")),
                        output_lock,
                    )
                    continue
                if request_key is None:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    raise MCPProxyError("Internal MCP request ID tracking error")
                try:
                    action_receipt_id = _record_action_intent(method, identifier, params, target_decision, capability_report)
                except ActionLedgerError:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    log("operator action intent checkpoint failed; MCP request was not forwarded")
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(request_id, -32001, "FVK could not durably record this action intent; the request was not forwarded.")),
                        output_lock,
                    )
                    continue
                pending_record = {
                    **_pending_lifecycle(message),
                    "tools_call": False,
                    "mcp_content_boundary": True,
                    "policy_target": policy_target,
                    "modern": _request_is_modern(message, legacy_peer),
                    "client_capabilities": _request_client_capabilities(message),
                }
                if action_receipt_id is not None:
                    pending_record["action_receipt_id"] = action_receipt_id
                with pending_lock:
                    pending[request_key] = pending_record
            elif method == "subscriptions/listen":
                if legacy_peer:
                    _write_all(
                        output_stream,
                        _encode_message(_json_rpc_error(
                            request_id, -32002,
                            "subscriptions/listen requires MCP 2026-07-28 per-request metadata and is unavailable to legacy clients.",
                        )),
                        output_lock,
                    )
                    continue
                if request_key is None:
                    raise MCPProxyError("subscriptions/listen request ID tracking error")
                params = message.get("params")
                if not isinstance(params, dict):
                    _write_all(output_stream, _encode_message(_json_rpc_error(request_id, -32602, "Invalid subscription parameters.")), output_lock)
                    continue
                try:
                    notification_filter = _validate_subscription_filter(params.get("notifications"))
                    subscription_target = subscription_capability_target(notification_filter)
                    subscription_arguments = {"filter_sha256": subscription_target.split(":", 1)[1]}
                    guard.enforce(
                        "mcp_request",
                        _scan_result_payload({"method": method, "notifications": notification_filter}),
                    )
                    target_decision = policy_engine.evaluate_tool("subscriptions/listen")
                    if not target_decision.allowed:
                        raise CapabilityLeaseError("profile does not allow subscriptions/listen")
                    for resource_uri in notification_filter.get("resourceSubscriptions", []):
                        resource_decision = policy_engine.evaluate_resource(resource_uri)
                        if not resource_decision.allowed:
                            raise CapabilityLeaseError("subscription resource URI is not allowed by the active profile")
                except AgentGuardBlockedError:
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            "subscriptions/listen", "deny", "agent_guard_block",
                        )
                    except AgentGuardError:
                        pass
                    _write_all(output_stream, _encode_message(_json_rpc_error(request_id, -32001, "FVK blocked this subscription filter.")), output_lock)
                    continue
                except (AgentGuardError, MCPProxyError, CapabilityLeaseError, KeyError, TypeError, ValueError):
                    _write_all(output_stream, _encode_message(_json_rpc_error(request_id, -32001, "FVK could not validate the subscription filter and policy.")), output_lock)
                    continue
                capability_allowed, capability_reservation_fd, capability_report = _authorize_capability(
                    method, subscription_target, subscription_arguments, _approval_request_context(params)
                )
                if not capability_allowed:
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            "subscriptions/listen", "deny", "capability_lease_deny",
                        )
                    except AgentGuardError:
                        pass
                    _write_all(output_stream, _encode_message(_json_rpc_error(request_id, -32001, "FVK capability lease denied this subscription filter.")), output_lock)
                    continue
                try:
                    _record_policy_decision(
                        root, guard.agent_id, guard.session_id, selected_profile_name,
                        "subscriptions/listen", "allow", "profile_allow",
                    )
                except AgentGuardError:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    _write_all(output_stream, _encode_message(_json_rpc_error(request_id, -32001, "FVK could not record the subscription policy decision.")), output_lock)
                    continue
                try:
                    action_receipt_id = _record_action_intent(
                        method, subscription_target, params,
                        target_decision,
                        capability_report,
                    )
                except ActionLedgerError:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    _write_all(output_stream, _encode_message(_json_rpc_error(request_id, -32001, "FVK could not durably record this subscription intent.")), output_lock)
                    continue
                pending_record = {
                    **_pending_lifecycle(message),
                    "tools_call": False,
                    "mcp_content_boundary": True,
                    "policy_target": "subscriptions/listen",
                    "modern": True,
                    "client_capabilities": _request_client_capabilities(message),
                    "subscription_filter": notification_filter,
                    "subscription_acknowledged": False,
                    "subscription_acknowledged_filter": None,
                }
                if action_receipt_id is not None:
                    pending_record["action_receipt_id"] = action_receipt_id
                with pending_lock:
                    pending[request_key] = pending_record
            elif method in MCP_CONTENT_RESPONSE_METHODS:
                if request_key is not None:
                    with pending_lock:
                        pending[request_key] = {
                            **_pending_lifecycle(message),
                            "tools_call": False,
                            "mcp_content_boundary": True,
                            "policy_target": "mcp-method:" + method,
                            "modern": _request_is_modern(message, legacy_peer),
                            "method": method,
                            "client_capabilities": _request_client_capabilities(message),
                        }
            elif method == "tools/call":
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
                    tool_payload = {"tool_name": tool_name, "arguments": arguments}
                    for key, value in _mcp_request_inspection_view(params).items():
                        if key not in {"name", "arguments"}:
                            tool_payload[key] = value
                    guard.enforce("tool_arguments", _scan_result_payload(tool_payload))
                except AgentGuardBlockedError:
                    try:
                        _record_policy_decision(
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
                        _record_policy_decision(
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

                tool_decision = policy_engine.evaluate_tool(tool_name)
                if not tool_decision.allowed:
                    reason = tool_decision.reason
                    try:
                        _record_policy_decision(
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

                descriptor_sha256: Optional[str] = None
                if require_tool_descriptors and legacy_peer:
                    _write_all(
                        output_stream,
                        _encode_message(_tool_execution_error(
                            request_id, False,
                            "FVK descriptor pin enforcement requires MCP 2026-07-28 per-request metadata; legacy initialize clients are not supported.",
                        )),
                        output_lock,
                    )
                    continue

                def verify_live_descriptor_before_reservation(tool_name: str = tool_name) -> None:
                    nonlocal descriptor_sha256
                    if not require_tool_descriptors:
                        return
                    _, live_digest = _probe_live_tool_descriptor(tool_name)
                    if (
                        expected_descriptor_sha256 is not None
                        and live_digest != expected_descriptor_sha256
                    ):
                        raise ToolDescriptorError(
                            "pinned descriptor changed after HTTP Mcp-Param header validation"
                        )
                    descriptor_sha256 = live_digest

                try:
                    capability_allowed, capability_reservation_fd, capability_report = _authorize_capability(
                        method, tool_name, arguments, _approval_request_context(params),
                        pre_reservation_check=(verify_live_descriptor_before_reservation if require_tool_descriptors else None),
                    )
                except ToolDescriptorError as exc:
                    log("MCP tool invocation blocked by descriptor pin enforcement: {0}".format(str(exc)[:240]))
                    _write_all(
                        output_stream,
                        _encode_message(_tool_execution_error(
                            request_id, _request_is_modern(message, legacy_peer),
                            "FVK blocked this tool call because its active descriptor changed or could not be verified. Operator review is required.",
                        )),
                        output_lock,
                    )
                    continue
                if not capability_allowed:
                    try:
                        _record_policy_decision(
                            root, guard.agent_id, guard.session_id, selected_profile_name,
                            tool_name, "deny", "capability_lease_deny",
                        )
                    except AgentGuardError:
                        log("MCP tool call denied; capability decision could not be recorded")
                    _write_all(
                        output_stream,
                        _encode_message(
                            _tool_execution_error(
                                request_id,
                                _request_is_modern(message, legacy_peer),
                                "FVK capability lease denied this tool call.",
                            )
                        ),
                        output_lock,
                    )
                    continue

                try:
                    _record_policy_decision(
                        root, guard.agent_id, guard.session_id, selected_profile_name,
                        tool_name, "allow", "profile_allow",
                    )
                except AgentGuardError:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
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
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    raise MCPProxyError("Internal MCP request ID tracking error")
                try:
                    action_receipt_id = _record_action_intent(
                        method, tool_name, params, tool_decision, capability_report,
                        descriptor_sha256=descriptor_sha256,
                    )
                except ActionLedgerError:
                    _release_capability_reservation(capability_reservation_fd)
                    capability_reservation_fd = None
                    log("operator action intent checkpoint failed; MCP tool call was not forwarded")
                    _write_all(
                        output_stream,
                        _encode_message(_tool_execution_error(
                            request_id, _request_is_modern(message, legacy_peer),
                            "FVK could not durably record this action intent; the tool call was not forwarded.",
                        )),
                        output_lock,
                    )
                    continue
                pending_record = {
                    **_pending_lifecycle(message),
                    "tools_call": True,
                    "tool_name": tool_name,
                    "method": method,
                    "modern": _request_is_modern(message, legacy_peer),
                    "client_capabilities": _request_client_capabilities(message),
                }
                if action_receipt_id is not None:
                    pending_record["action_receipt_id"] = action_receipt_id
                with pending_lock:
                    pending[request_key] = pending_record
            elif request_key is not None:
                with pending_lock:
                    pending[request_key] = {
                        **_pending_lifecycle(message),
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
            finally:
                _release_capability_reservation(capability_reservation_fd)
                capability_reservation_fd = None

        # Each Streamable HTTP worker owns exactly one request. The main loop only
        # exits while there is no active subscription, after a terminal upstream
        # response, cancellation, or a fatal condition. In every case close stdin
        # so the isolated upstream process can finish; an active listen remains in
        # the loop until its terminal response or disconnect cancellation arrives.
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
        for descriptor in list(active_capability_registry_locks):
            _release_capability_reservation(descriptor)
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
            text = _redact_upstream_credentials(raw_stderr.decode("utf-8"), credential_values)
            if text:
                guard.enforce("command_output", text)
            if raw_stderr:
                error_stream.write(text)
                flush = getattr(error_stream, "flush", None)
                if callable(flush):
                    flush()
        except (UnicodeDecodeError, AgentGuardBlockedError, AgentGuardError):
            log("upstream stderr was suppressed by Agent Guard")

    credential_values = ()
    clean_upstream_env.clear()
    if child_environment is not None:
        child_environment.clear()
    return exit_status if exit_status else (process.returncode or 0)


__all__ = ["MCPProxyError", "run_stdio_proxy"]
