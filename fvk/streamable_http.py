"""Stateless MCP 2026-07-28 Streamable HTTP ingress for the shared FVK gateway.

Each POST owns one stdio gateway invocation. The HTTP adapter does not create
MCP sessions, GET streams, SSE event IDs or replay state. Disconnecting an SSE
response cancels that invocation and terminates its upstream stdio process.
"""

from __future__ import annotations

import base64
import binascii
import io
import ipaddress
import json
import math
import os
import queue
import re
import socket
import threading
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from fvk.action_ledger import ActionLedgerClient, capability_manifest_digest
from fvk.capability_leases import load_capability_lease_context
from fvk.credentials import (
    AuthenticatedCaller,
    CredentialError,
    DownstreamAuthenticator,
    InsufficientScope,
    IntrospectionUnavailable,
    InvalidAccessToken,
    UpstreamCredentialError,
    UpstreamCredentialProvider,
    UpstreamCredentialRequest,
    create_server_tls_context,
    protected_resource_metadata_uri,
    validate_scopes,
)
from fvk.mcp_proxy import DEFAULT_UPSTREAM_ENV_ALLOWLIST, run_stdio_proxy
from fvk.policy_store import load_policy_store
from fvk.tool_descriptors import (
    ToolDescriptorError,
    list_tool_descriptor_pins,
    verify_tool_descriptor_store,
)

MCP_HTTP_PROTOCOL_VERSION = "2026-07-28"
MCP_HTTP_ENDPOINT = "/mcp"
HTTP_BODY_LIMIT = 16 * 1024 * 1024
MCP_HTTP_MAX_WORKERS = 16
MCP_HTTP_SSE_HEARTBEAT_SECONDS = 15.0
MCP_HTTP_JSONRPC_HEADER_MISMATCH = -32020
MCP_HTTP_ALLOWED_REQUEST_METHODS = frozenset({
    "server/discover",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "prompts/list",
    "prompts/get",
    "completion/complete",
    "subscriptions/listen",
})
MCP_HTTP_FORBIDDEN_NOTIFICATIONS = frozenset({
    "notifications/cancelled",
    "notifications/initialized",
    "notifications/progress",
    "notifications/message",
    "notifications/roots/list_changed",
    "notifications/tools/list_changed",
    "notifications/prompts/list_changed",
    "notifications/resources/list_changed",
    "notifications/resources/updated",
    "notifications/subscriptions/acknowledged",
})
MCP_HTTP_RESERVED_METHODS = MCP_HTTP_ALLOWED_REQUEST_METHODS | MCP_HTTP_FORBIDDEN_NOTIFICATIONS | frozenset({
    "initialize", "ping", "logging/setLevel", "sampling/createMessage", "roots/list",
    "elicitation/create", "resources/subscribe", "resources/unsubscribe",
    "tasks/list", "tasks/result", "tasks/get", "tasks/update",
})
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_HEX_DIGITS = "".join(("0123456789", "abcdef"))


class StreamableHTTPError(ValueError):
    """An invalid or unsupported Streamable HTTP request."""

class _NotAcceptableError(StreamableHTTPError):
    """The request did not advertise both mandatory response media types."""


class _UnsupportedProtocolVersion(StreamableHTTPError):
    """The client requested an MCP protocol revision not implemented by FVK."""

    def __init__(self, requested: str):
        super().__init__("unsupported MCP protocol version")
        self.requested = requested


@dataclass(frozen=True)
class StreamableHTTPConfig:
    command: Sequence[str]
    project_root: Path
    agent_id: str
    profile_name: Optional[str]
    session_id: str
    trusted_policy_store: Path
    trusted_policy_sha256: str
    capability_store: Path
    capability_lease_id: str
    capability_state_dir: Path
    task_id: str
    server_id: str
    agent_uid: int
    server_uid: int
    approval_store: Optional[Path]
    approval_timeout_seconds: int
    action_ledger_socket: Path
    tool_descriptor_store: Path
    bind: str = "127.0.0.1"
    port: int = 8765
    endpoint: str = MCP_HTTP_ENDPOINT
    allowed_origins: Tuple[str, ...] = ()
    allowed_hosts: Tuple[str, ...] = ("localhost", "127.0.0.1", "::1")
    allowed_notifications: Tuple[str, ...] = ()
    request_timeout: float = 300.0
    max_request_timeout: float = 1800.0
    shutdown_timeout: float = 5.0
    max_body_bytes: int = HTTP_BODY_LIMIT
    max_workers: int = MCP_HTTP_MAX_WORKERS
    socket_timeout_seconds: float = 30.0
    allow_remote_bind: bool = False
    downstream_authenticator: Optional[DownstreamAuthenticator] = None
    upstream_credential_provider: Optional[UpstreamCredentialProvider] = None
    upstream_audience: Optional[str] = None
    upstream_required_scopes: Tuple[str, ...] = ()
    upstream_token_env: str = "FVK_UPSTREAM_ACCESS_TOKEN"
    upstream_environment_allowlist: Tuple[str, ...] = DEFAULT_UPSTREAM_ENV_ALLOWLIST
    tls_certfile: Optional[Path] = None
    tls_keyfile: Optional[Path] = None

    def validate(self) -> None:
        if (
            isinstance(self.command, (str, bytes))
            or not isinstance(self.command, Sequence)
            or not self.command
            or any(not isinstance(item, str) or not item for item in self.command)
        ):
            raise StreamableHTTPError("an upstream stdio argument vector is required")
        if not self.session_id or not self.agent_id or not self.server_id or not self.task_id:
            raise StreamableHTTPError("agent, session, task and server identity labels are required")
        if not self.endpoint.startswith("/") or "?" in self.endpoint or "#" in self.endpoint:
            raise StreamableHTTPError("the MCP endpoint must be one absolute path without query or fragment")
        if type(self.max_workers) is not int or not 1 <= self.max_workers <= 128:
            raise StreamableHTTPError("HTTP worker limit must be between 1 and 128")
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            raise StreamableHTTPError("HTTP port must be between 0 and 65535")
        if not isinstance(self.socket_timeout_seconds, (int, float)) or isinstance(self.socket_timeout_seconds, bool) or not math.isfinite(self.socket_timeout_seconds) or not 1.0 <= self.socket_timeout_seconds <= 300.0:
            raise StreamableHTTPError("HTTP socket timeout must be finite and between 1 and 300 seconds")
        if type(self.max_body_bytes) is not int or not 1024 <= self.max_body_bytes <= HTTP_BODY_LIMIT:
            raise StreamableHTTPError("HTTP body limit must be between 1 KiB and 16 MiB")
        if isinstance(self.approval_timeout_seconds, bool) or not isinstance(self.approval_timeout_seconds, int) or not 1 <= self.approval_timeout_seconds <= 600:
            raise StreamableHTTPError("approval timeout must be between 1 and 600 seconds")
        if self.action_ledger_socket is None or self.tool_descriptor_store is None:
            raise StreamableHTTPError("Streamable HTTP requires an action receipt socket and an operator descriptor pin store")
        if not self.trusted_policy_store or not self.trusted_policy_sha256:
            raise StreamableHTTPError("Streamable HTTP requires an independently pinned trusted policy")
        if not self.capability_store or not self.capability_lease_id or not self.capability_state_dir:
            raise StreamableHTTPError("Streamable HTTP requires a strict capability lease and persistent gateway state")
        if not isinstance(self.allow_remote_bind, bool):
            raise StreamableHTTPError("allow_remote_bind must be a boolean")
        for name, value, minimum, maximum in (
            ("request timeout", self.request_timeout, 0.1, 86400.0),
            ("maximum request timeout", self.max_request_timeout, 0.1, 86400.0),
            ("shutdown timeout", self.shutdown_timeout, 0.1, 60.0),
        ):
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value) or not minimum <= value <= maximum:
                raise StreamableHTTPError("HTTP {0} must be finite and between {1} and {2} seconds".format(name, minimum, maximum))
        if self.max_request_timeout < self.request_timeout:
            raise StreamableHTTPError("maximum request timeout must not be smaller than request timeout")
        if (self.tls_certfile is None) != (self.tls_keyfile is None):
            raise StreamableHTTPError("TLS certificate and private key must be configured together")
        if self.tls_certfile is not None and self.tls_keyfile is not None:
            try:
                create_server_tls_context(self.tls_certfile, self.tls_keyfile)
            except CredentialError as exc:
                raise StreamableHTTPError("TLS server identity failed protected validation") from exc
        if self.downstream_authenticator is not None:
            if (
                not callable(getattr(self.downstream_authenticator, "authenticate", None))
                or not callable(getattr(self.downstream_authenticator, "protected_resource_metadata", None))
                or not callable(getattr(self.downstream_authenticator, "challenge", None))
                or not isinstance(getattr(self.downstream_authenticator, "metadata_uri", None), str)
            ):
                raise StreamableHTTPError("downstream authenticator does not implement the protected-resource contract")
            if getattr(self.downstream_authenticator, "expected_" + "subject", None) != self.agent_id:
                raise StreamableHTTPError("downstream OAuth subject must map exactly to the configured FVK agent principal")
            resource_uri = getattr(self.downstream_authenticator, "resource_uri", None)
            try:
                if not isinstance(resource_uri, str):
                    raise ValueError("resource URI is missing")
                resource = urlsplit(resource_uri)
                if not isinstance(resource.hostname, str):
                    raise ValueError("resource host is invalid")
                resource_host = _normalize_host(resource.hostname)
                resource_port = resource.port if resource.port is not None else (443 if resource.scheme.lower() == "https" else 80)
            except (TypeError, ValueError, StreamableHTTPError) as exc:
                raise StreamableHTTPError("downstream authenticator resource URI is invalid") from exc
            if self.tls_certfile is None:
                raise StreamableHTTPError("downstream OAuth requires TLS even on a loopback listener")
            if (
                resource.scheme.lower() != "https"
                or resource.path != self.endpoint
                or resource.query or resource.fragment
                or resource.username is not None or resource.password is not None
                or resource_port != self.port
                or self.downstream_authenticator.metadata_uri != protected_resource_metadata_uri(resource_uri)
            ):
                raise StreamableHTTPError("downstream protected resource URI must match listener scheme, port and endpoint")
            if not ipaddress.ip_address(self.bind).is_loopback and resource_host not in {
                _normalize_host(host) for host in self.allowed_hosts
            }:
                raise StreamableHTTPError("remote protected resource host must appear in the explicit Host allowlist")
            if ipaddress.ip_address(self.bind).is_loopback and resource_host not in {
                "localhost", _normalize_host(self.bind), "127.0.0.1", "::1"
            }:
                raise StreamableHTTPError("local protected resource URI must identify the loopback listener")
        if self.upstream_credential_provider is None:
            if self.upstream_audience is not None or self.upstream_required_scopes:
                raise StreamableHTTPError("upstream audience/scopes require an upstream credential provider")
        else:
            provider_id = getattr(self.upstream_credential_provider, "provider_id", None)
            if not callable(getattr(self.upstream_credential_provider, "acquire", None)):
                raise StreamableHTTPError("upstream credential provider does not implement acquire()")
            if not isinstance(provider_id, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}", provider_id) is None:
                raise StreamableHTTPError("upstream credential provider must expose a stable bounded provider_id")
            try:
                parsed_audience = urlsplit(self.upstream_audience or "")
                audience_port = parsed_audience.port
                if audience_port is not None and not 1 <= audience_port <= 65535:
                    raise ValueError("upstream audience port is outside the valid range")
            except ValueError as exc:
                raise StreamableHTTPError("upstream audience URI is malformed") from exc
            if (
                parsed_audience.scheme.lower() != "https" or not parsed_audience.hostname
                or parsed_audience.username is not None or parsed_audience.password is not None
                or parsed_audience.query or parsed_audience.fragment
            ):
                raise StreamableHTTPError("upstream credential audience must be an absolute HTTPS URI without credentials/query/fragment")
            try:
                validate_scopes(self.upstream_required_scopes, "upstream required scopes")
            except CredentialError as exc:
                raise StreamableHTTPError("upstream required scope list is invalid") from exc
        if not isinstance(self.upstream_token_env, str) or re.fullmatch(r"FVK_UPSTREAM_[A-Z0-9_]{1,48}", self.upstream_token_env) is None:
            raise StreamableHTTPError("upstream token environment name must use the reserved FVK_UPSTREAM_ namespace")
        if (
            isinstance(self.upstream_environment_allowlist, (str, bytes))
            or not isinstance(self.upstream_environment_allowlist, Sequence)
            or len(self.upstream_environment_allowlist) > 128
        ):
            raise StreamableHTTPError("upstream child environment allowlist must be a bounded sequence")
        seen_environment_names: Set[str] = set()
        for environment_name in self.upstream_environment_allowlist:
            if (
                not isinstance(environment_name, str)
                or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", environment_name) is None
                or environment_name.upper().startswith("FVK_UPSTREAM_")
                or environment_name.upper() in seen_environment_names
            ):
                raise StreamableHTTPError("upstream child environment allowlist contains an invalid or duplicate name")
            seen_environment_names.add(environment_name.upper())
        try:
            bind_ip = ipaddress.ip_address(self.bind)
        except ValueError as exc:
            raise StreamableHTTPError("HTTP bind must be a numeric IP address; hostname binds are not accepted") from exc
        if not bind_ip.is_loopback and not self.allow_remote_bind:
            raise StreamableHTTPError("non-loopback binds require the explicit --allow-remote-bind operator override")
        if not bind_ip.is_loopback:
            explicit_hosts = {
                _normalize_host(host) for host in self.allowed_hosts
                if _normalize_host(host) not in {"localhost", "127.0.0.1", "::1"}
            }
            if not explicit_hosts:
                raise StreamableHTTPError("remote binds require an explicit non-loopback Host allowlist entry")
            if not self.allowed_origins:
                raise StreamableHTTPError("remote binds require an explicit Origin allowlist")
            if self.tls_certfile is None or self.downstream_authenticator is None:
                raise StreamableHTTPError("remote binds require listener TLS and downstream OAuth resource authentication")
            if self.upstream_credential_provider is None or self.upstream_audience is None:
                raise StreamableHTTPError("remote binds require an audience-bound upstream credential provider")
        for origin in self.allowed_origins:
            _normalize_origin(origin)
        for host in self.allowed_hosts:
            _normalize_host(host)
        if any(not _valid_extension_notification(item) for item in self.allowed_notifications):
            raise StreamableHTTPError("allowed notifications must be explicit extension notification method names")


def _reject_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StreamableHTTPError("JSON body contains a duplicate object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise StreamableHTTPError("JSON body contains a non-finite number")


def _parse_finite_float(value: str) -> float:
    try:
        parsed = float(value)
    except (OverflowError, ValueError) as exc:
        raise StreamableHTTPError("JSON body contains an invalid floating-point number") from exc
    if not math.isfinite(parsed):
        raise StreamableHTTPError("JSON body contains a non-finite number")
    return parsed


def _decode_json_request(raw: bytes) -> Dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except StreamableHTTPError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise StreamableHTTPError("request body must be one bounded UTF-8 JSON object") from exc
    if not isinstance(value, dict):
        raise StreamableHTTPError("request body must contain one JSON-RPC object, not a batch or scalar")
    if value.get("jsonrpc") != "2.0" or not isinstance(value.get("method"), str) or not value.get("method"):
        raise StreamableHTTPError("request body is not a valid JSON-RPC 2.0 request or notification")
    if "result" in value or "error" in value:
        raise StreamableHTTPError("clients must not send JSON-RPC response messages")
    if "id" in value:
        request_id = value["id"]
        if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
            raise StreamableHTTPError("JSON-RPC request ID must be a string or integer")
    return value


def _valid_extension_notification(method: str) -> bool:
    return (
        isinstance(method, str)
        and len(method) <= 128
        and "/" in method
        and not method.startswith("notifications/")
        and all(ord(char) >= 33 and ord(char) != 127 for char in method)
        and method not in MCP_HTTP_RESERVED_METHODS
    )


def _normalize_origin(value: str) -> str:
    if not isinstance(value, str) or not value or value == "null":
        raise StreamableHTTPError("Origin must be a concrete http(s) origin")
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.path != "" or parsed.query or parsed.fragment
        ):
            raise ValueError("not an origin tuple")
        host = parsed.hostname.lower()
        port = parsed.port
    except ValueError as exc:
        raise StreamableHTTPError("Origin header is malformed") from exc
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    suffix = "" if port is None or port == default_port else ":{0}".format(port)
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    return parsed.scheme.lower() + "://" + host + suffix


def _normalize_host(value: str) -> str:
    if not isinstance(value, str) or not value or any(char.isspace() for char in value):
        raise StreamableHTTPError("Host allowlist contains an invalid entry")
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass
    try:
        parsed = urlsplit("//" + value)
        if (
            not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or parsed.fragment or parsed.port is not None
        ):
            raise ValueError("Host allowlist entries must contain only a host name or address")
        host = parsed.hostname.lower()
    except ValueError as exc:
        raise StreamableHTTPError("Host allowlist contains an invalid authority") from exc
    return host


def _decode_mcp_name(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise StreamableHTTPError("Mcp-Name must not be empty")
    starts = value.startswith("=?base64?")
    ends = value.endswith("?=")
    if starts or ends:
        if not (starts and ends) or len(value) < len("=?base64??="):
            raise StreamableHTTPError("Mcp-Name Base64 sentinel is malformed")
        encoded = value[len("=?base64?"):-2]
        try:
            decoded = base64.b64decode(encoded.encode("ascii"), validate=True).decode("utf-8")
        except (UnicodeEncodeError, binascii.Error, UnicodeDecodeError) as exc:
            raise StreamableHTTPError("Mcp-Name Base64 value is invalid") from exc
        if not decoded:
            raise StreamableHTTPError("Mcp-Name must not decode to an empty value")
        return decoded
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise StreamableHTTPError("Mcp-Name with non-ASCII characters must use the Base64 sentinel") from exc
    if any(byte < 0x20 or byte > 0x7E for byte in raw) or value != value.strip():
        raise StreamableHTTPError("Mcp-Name with unsafe header characters must use the Base64 sentinel")
    return value


def _mcp_param_semantic_value(value: Any, primitive: str) -> str:
    if primitive == "string":
        if not isinstance(value, str):
            raise StreamableHTTPError("Mcp-Param value type does not match the pinned tool schema")
        return value
    if primitive == "integer":
        if type(value) is not int or not -(2 ** 53 - 1) <= value <= 2 ** 53 - 1:
            raise StreamableHTTPError("Mcp-Param integer must be a safe JSON integer")
        return str(value)
    if primitive == "boolean":
        if not isinstance(value, bool):
            raise StreamableHTTPError("Mcp-Param boolean does not match the pinned tool schema")
        return "true" if value else "false"
    raise StreamableHTTPError("unsupported x-mcp-header primitive type")


def _decode_mcp_param(value: str) -> str:
    starts = value.startswith("=?base64?")
    ends = value.endswith("?=")
    if starts or ends:
        if not (starts and ends):
            raise StreamableHTTPError("Mcp-Param Base64 sentinel is malformed")
        try:
            return base64.b64decode(value[len("=?base64?"):-2].encode("ascii"), validate=True).decode("utf-8")
        except (UnicodeEncodeError, binascii.Error, UnicodeDecodeError) as exc:
            raise StreamableHTTPError("Mcp-Param Base64 value is invalid") from exc
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise StreamableHTTPError("non-ASCII Mcp-Param values must use the Base64 sentinel") from exc
    if any(byte < 0x20 or byte > 0x7E for byte in raw) or value != value.strip():
        raise StreamableHTTPError("unsafe Mcp-Param value must use the Base64 sentinel")
    return value


def _mcp_header_specs(input_schema: Any) -> List[Tuple[str, Tuple[str, ...], str]]:
    """Validate x-mcp-header annotations and return (name, property path, primitive type)."""
    result: List[Tuple[str, Tuple[str, ...], str]] = []
    names: Set[str] = set()

    def walk(value: Any, path: Tuple[str, ...], in_properties: bool) -> None:
        if isinstance(value, list):
            for item in value:
                walk(item, path, False)
            return
        if not isinstance(value, dict):
            return
        if "x-mcp-header" in value:
            header_name = value["x-mcp-header"]
            primitive = value.get("type")
            if (
                not in_properties or not path or not isinstance(header_name, str)
                or not _HEADER_TOKEN.fullmatch(header_name)
                or primitive not in {"string", "integer", "boolean"}
            ):
                raise StreamableHTTPError("pinned tool has an invalid x-mcp-header annotation")
            lowered = header_name.lower()
            if lowered in names:
                raise StreamableHTTPError("pinned tool contains duplicate case-insensitive x-mcp-header names")
            names.add(lowered)
            result.append((header_name, path, primitive))
        properties = value.get("properties")
        if isinstance(properties, dict):
            declared_type = value.get("type")
            object_reachable = (
                declared_type is None
                or declared_type == "object"
                or (isinstance(declared_type, list) and "object" in declared_type)
            )
            for property_name, child in properties.items():
                if not isinstance(property_name, str):
                    raise StreamableHTTPError("pinned tool schema contains a non-string property name")
                walk(child, path + (property_name,), in_properties and object_reachable)
        schema_keywords = {
            "patternProperties", "additionalProperties", "unevaluatedProperties",
            "propertyNames", "items", "prefixItems", "contains", "additionalItems", "unevaluatedItems",
            "allOf", "anyOf", "oneOf", "not", "if", "then", "else", "dependentSchemas",
            "$defs", "definitions", "contentSchema",
        }
        for key, child in value.items():
            if key not in schema_keywords or not isinstance(child, (dict, list)):
                continue
            if key in {"$defs", "definitions", "patternProperties", "dependentSchemas"} and isinstance(child, dict):
                for nested_schema in child.values():
                    walk(nested_schema, path, False)
            else:
                walk(child, path, False)

    if not isinstance(input_schema, dict) or input_schema.get("type") != "object":
        raise StreamableHTTPError("pinned tool inputSchema must be an object schema")
    walk(input_schema, (), True)
    return result


def _validate_mcp_param_headers(handler: BaseHTTPRequestHandler, descriptor: Mapping[str, Any], arguments: Any) -> None:
    if not isinstance(arguments, dict):
        raise StreamableHTTPError("tools/call arguments must be a JSON object")
    specs = _mcp_header_specs(descriptor.get("inputSchema"))
    for header_name, path, primitive in specs:
        value: Any = arguments
        present = True
        for key in path:
            if not isinstance(value, dict) or key not in value:
                present = False
                break
            value = value[key]
        header_key = "Mcp-Param-" + header_name
        received = handler.headers.get_all(header_key, failobj=[])
        if not present or value is None:
            if received:
                raise StreamableHTTPError("Mcp-Param-{0} must be omitted when its body value is absent or null".format(header_name))
            continue
        if len(received) != 1:
            raise StreamableHTTPError("Mcp-Param-{0} must appear exactly once for a provided body value".format(header_name))
        observed = _decode_mcp_param(received[0])
        expected = _mcp_param_semantic_value(value, primitive)
        matches = observed == expected
        if primitive == "integer":
            try:
                observed_number = Decimal(observed)
                expected_number = Decimal(expected)
                matches = observed_number.is_finite() and observed_number == expected_number
            except (InvalidOperation, TypeError, ValueError):
                matches = False
        if not matches:
            raise StreamableHTTPError("Mcp-Param-{0} does not match the pinned tool argument".format(header_name))
    # Unknown Mcp-Param extensions are intentionally ignored by this gateway.


def _filter_server_discover(payload: bytes) -> bytes:
    """Advertise only the protocol revision implemented by this HTTP ingress."""
    try:
        message = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, StreamableHTTPError, RecursionError):
        return payload
    if not isinstance(message, dict) or not isinstance(message.get("result"), dict):
        return payload
    result = message["result"]
    versions = result.get("supportedVersions")
    if not isinstance(versions, list):
        return payload
    if MCP_HTTP_PROTOCOL_VERSION not in versions:
        failure = {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {
                "code": -32603,
                "message": "FVK upstream no longer advertises the required MCP protocol version.",
            },
        }
        return (json.dumps(failure, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    cloned_message = dict(message)
    cloned_result = dict(result)
    cloned_result["supportedVersions"] = [MCP_HTTP_PROTOCOL_VERSION]
    cloned_message["result"] = cloned_result
    return (json.dumps(cloned_message, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _filter_protocol_response(payload: bytes, method: str) -> bytes:
    if method == "tools/list":
        return _filter_tool_catalogue(payload)
    if method == "server/discover":
        return _filter_server_discover(payload)
    return payload


def _filter_tool_catalogue(payload: bytes) -> bytes:
    """Remove tool descriptors whose x-mcp-header declarations are not valid for HTTP."""
    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return payload
    if not isinstance(message, dict) or not isinstance(message.get("result"), dict):
        return payload
    result = message["result"]
    tools = result.get("tools")
    if not isinstance(tools, list):
        return payload
    filtered = []
    for descriptor in tools:
        if not isinstance(descriptor, dict):
            continue
        try:
            _mcp_header_specs(descriptor.get("inputSchema"))
        except StreamableHTTPError:
            continue
        filtered.append(descriptor)
    if len(filtered) == len(tools):
        return payload
    message = dict(message)
    cloned_result = dict(result)
    cloned_result["tools"] = filtered
    message["result"] = cloned_result
    return (json.dumps(message, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _accepted_media_types(header_values: Sequence[str]) -> Tuple[float, float]:
    if not header_values:
        raise _NotAcceptableError("Accept must list application/json and text/event-stream")
    qualities: Dict[str, float] = {}
    for header_value in header_values:
        for item in header_value.split(","):
            pieces = item.strip().split(";")
            media = pieces[0].strip().lower()
            quality = 1.0
            for parameter in pieces[1:]:
                key, separator, raw = parameter.strip().partition("=")
                if separator and key.lower() == "q":
                    try:
                        quality = float(raw)
                    except ValueError as exc:
                        raise StreamableHTTPError("Accept contains an invalid q value") from exc
            if not 0.0 <= quality <= 1.0:
                raise StreamableHTTPError("Accept q values must be between 0 and 1")
            if media in {"application/json", "text/event-stream"}:
                qualities[media] = max(qualities.get(media, 0.0), quality)
    json_q = qualities.get("application/json", 0.0)
    sse_q = qualities.get("text/event-stream", 0.0)
    if json_q <= 0.0 or sse_q <= 0.0:
        raise _NotAcceptableError("Accept must list both application/json and text/event-stream with q greater than zero")
    return json_q, sse_q


class _QueueingSSEOutput:
    """Binary stream adapter that converts each MCP JSON line into one SSE data event."""

    def __init__(self, output_queue: "queue.Queue[Optional[bytes]]", cancelled: threading.Event, method: str):
        self.output_queue = output_queue
        self.cancelled = cancelled
        self.method = method
        self.buffer = bytearray()

    def write(self, data: bytes) -> int:
        if self.cancelled.is_set():
            raise BrokenPipeError("HTTP client disconnected from the MCP SSE response")
        if not isinstance(data, bytes):
            raise TypeError("MCP HTTP output stream requires bytes")
        self.buffer.extend(data)
        while b"\n" in self.buffer:
            line, _, rest = self.buffer.partition(b"\n")
            self.buffer = bytearray(rest)
            line_bytes = bytes(line).rstrip(b"\r")
            if not line_bytes:
                continue
            line_bytes = _filter_protocol_response(line_bytes, self.method)
            framed = b"data: " + line_bytes + b"\r\n\r\n"
            while not self.cancelled.is_set():
                try:
                    self.output_queue.put(framed, timeout=0.1)
                    break
                except queue.Full:
                    continue
            if self.cancelled.is_set():
                raise BrokenPipeError("HTTP client disconnected from the MCP SSE response")
        return len(data)

    def flush(self) -> None:
        if not self.buffer or self.cancelled.is_set():
            return
        line = bytes(self.buffer).rstrip(b"\r")
        self.buffer.clear()
        if not line:
            return
        line = _filter_protocol_response(line, self.method)
        framed = b"data: " + line + b"\r\n\r\n"
        while not self.cancelled.is_set():
            try:
                self.output_queue.put(framed, timeout=0.1)
                break
            except queue.Full:
                continue


@dataclass
class _ValidatedRequest:
    message: Dict[str, Any]
    is_notification: bool
    request_id: Any
    method: str
    params: Dict[str, Any]
    wants_sse: bool
    keep_stream_open: bool
    expected_descriptor_sha256: Optional[str] = None
    upstream_env: Optional[Dict[str, str]] = None
    credential_provider_id: Optional[str] = None
    credential_audience: Optional[str] = None
    caller_subject: Optional[str] = None
    caller_client_id: Optional[str] = None
    upstream_credential_expires_at: Optional[int] = None
    downstream_caller_expires_at: Optional[int] = None


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_class: Any,
        config: StreamableHTTPConfig,
        bind_and_activate: bool = True,
    ):
        self.config = config
        self._worker_slots = threading.BoundedSemaphore(config.max_workers)
        self.address_family = socket.AF_INET6 if ":" in config.bind else socket.AF_INET
        super().__init__(server_address, handler_class, bind_and_activate=bind_and_activate)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._worker_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


class StreamableHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ForgottenVaultKeys/1.17"
    sys_version = ""

    @property
    def config(self) -> StreamableHTTPConfig:
        return self.server.config  # type: ignore[attr-defined,no-any-return]

    def setup(self) -> None:
        super().setup()
        self._cors_origin: Optional[str] = None
        self._authenticated_caller: Optional[AuthenticatedCaller] = None
        self.connection.settimeout(self.config.socket_timeout_seconds)

    def log_message(self, format_string: str, *args: Any) -> None:
        # Avoid writing request arguments, headers or query data to stdout/stderr.
        return

    def handle_expect_100(self) -> bool:
        if not self._validate_origin() or not self._validate_host():
            self._send_empty(403)
        else:
            self._send_empty(417)
        return False

    def _single_header(self, name: str, required: bool = True, trim: bool = True) -> Optional[str]:
        values = self.headers.get_all(name, failobj=[])
        if len(values) > 1 or (required and len(values) != 1):
            raise StreamableHTTPError("HTTP header {0} must appear exactly once".format(name))
        if not values:
            return None
        return values[0].strip() if trim else values[0]

    def _validate_origin(self) -> bool:
        self._cors_origin = None
        values = self.headers.get_all("Origin", failobj=[])
        if not values:
            return True
        if len(values) != 1:
            return False
        try:
            origin = _normalize_origin(values[0].strip())
        except StreamableHTTPError:
            return False
        allowed = {_normalize_origin(item) for item in self.config.allowed_origins}
        if origin not in allowed:
            return False
        self._cors_origin = origin
        return True

    def _cors_headers(self) -> Dict[str, str]:
        origin = getattr(self, "_cors_origin", None)
        if origin is None:
            return {}
        return {
            "Access-Control-Allow-Origin": origin,
            "Vary": "Origin",
        }

    def _validate_host(self) -> bool:
        values = self.headers.get_all("Host", failobj=[])
        if len(values) != 1:
            return False
        try:
            raw = values[0].strip()
            parsed = urlsplit("//" + raw)
            host = parsed.hostname.lower() if parsed.hostname else ""
            port = parsed.port
            if parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
                return False
            actual_port = self.server.server_port  # type: ignore[attr-defined]
            default_port = 443 if self.config.tls_certfile is not None else 80
            if (port is None and actual_port != default_port) or (port is not None and port != actual_port):
                return False
            allowed = {_normalize_host(item) for item in self.config.allowed_hosts}
            bind_ip = ipaddress.ip_address(self.config.bind)
            bind_host = _normalize_host(self.config.bind)
            if not bind_ip.is_unspecified:
                allowed.add(bind_host)
            return host in allowed
        except (ValueError, StreamableHTTPError):
            return False

    def _send_empty(self, status: int, extra_headers: Optional[Mapping[str, str]] = None) -> None:
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        for name, value in self._cors_headers().items():
            self.send_header(name, value)
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.close_connection = True

    def _send_json(self, status: int, payload: Mapping[str, Any], extra_headers: Optional[Mapping[str, str]] = None) -> None:
        raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        for name, value in self._cors_headers().items():
            self.send_header(name, value)
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        self.wfile.write(raw)
        self.wfile.flush()

    def _send_rpc_error(self, status: int, code: int, message: str, request_id: Any = None, extra: Optional[Mapping[str, Any]] = None) -> None:
        error: Dict[str, Any] = {"code": code, "message": message}
        if extra:
            error.update(extra)
        self._send_json(status, {"jsonrpc": "2.0", "id": request_id, "error": error})

    def _reject_method(self) -> None:
        if not self._validate_origin():
            self._send_empty(403)
            return
        if not self._validate_host():
            self._send_empty(403)
            return
        self._send_empty(405, {"Allow": "POST"})

    def do_GET(self) -> None:
        if not self._validate_origin() or not self._validate_host():
            self._send_empty(403)
            return
        authenticator = self.config.downstream_authenticator
        if authenticator is not None:
            metadata_uri = urlsplit(authenticator.metadata_uri)
            if self.path == metadata_uri.path:
                payload = (
                    json.dumps(
                        authenticator.protected_resource_metadata(),
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ) + "\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "public, max-age=300")
                self.send_header("Connection", "close")
                for name, value in self._cors_headers().items():
                    self.send_header(name, value)
                self.end_headers()
                self.close_connection = True
                self.wfile.write(payload)
                self.wfile.flush()
                return
        self._send_empty(405, {"Allow": "POST"})

    def do_HEAD(self) -> None:
        self._reject_method()

    def do_DELETE(self) -> None:
        self._reject_method()

    def do_OPTIONS(self) -> None:
        if not self._validate_origin() or not self._validate_host():
            self._send_empty(403)
            return
        requested_method = self.headers.get("Access-Control-Request-Method", "").strip().upper()
        if requested_method != "POST" or self._cors_origin is None:
            self._send_empty(405, {"Allow": "POST"})
            return
        requested_header_value = self.headers.get("Access-Control-Request-Headers", "")
        canonical_headers = {
            "content-type": "Content-Type",
            "accept": "Accept",
            "mcp-protocol-version": "MCP-Protocol-Version",
            "mcp-method": "Mcp-Method",
            "mcp-name": "Mcp-Name",
        }
        if self.config.downstream_authenticator is not None:
            canonical_headers["authorization"] = "Authorization"
        requested: List[str] = []
        seen: Set[str] = set()
        if requested_header_value.strip():
            for raw_name in requested_header_value.split(","):
                name = raw_name.strip()
                lowered = name.lower()
                if not name or not _HEADER_TOKEN.fullmatch(name) or lowered in seen:
                    self._send_empty(403)
                    return
                seen.add(lowered)
                if lowered in canonical_headers:
                    requested.append(canonical_headers[lowered])
                elif lowered.startswith("mcp-param-") and _HEADER_TOKEN.fullmatch(name[len("mcp-param-"):]):
                    requested.append("Mcp-Param-" + name[len("mcp-param-"):])
                else:
                    self._send_empty(403)
                    return
        response_headers = {
            "Allow": "POST, OPTIONS",
            "Access-Control-Allow-Methods": "POST",
            "Access-Control-Max-Age": "600",
        }
        if requested:
            response_headers["Access-Control-Allow-Headers"] = ", ".join(requested)
        self._send_empty(204, response_headers)

    def do_PUT(self) -> None:
        self._reject_method()

    def do_PATCH(self) -> None:
        self._reject_method()

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        # BaseHTTPRequestHandler emits 501 before reaching do_* for an unknown
        # verb. Route that case through the same Origin/Host gate as known verbs.
        if code == 501:
            self._reject_method()
            return
        super().send_error(code, message, explain)

    def _validate_notification(self, message: Dict[str, Any]) -> _ValidatedRequest:
        method = message["method"]
        if "id" in message:
            raise StreamableHTTPError("notification body must not contain a JSON-RPC id")
        if not _valid_extension_notification(method) or method not in self.config.allowed_notifications:
            raise StreamableHTTPError("MCP 2026-07-28 defines no client-to-server core notifications; extension method is not allowlisted")
        params = message.get("params", {})
        if not isinstance(params, dict):
            raise StreamableHTTPError("notification params must be an object")
        # This revision does not define standard mirrored headers for notification POSTs.
        return _ValidatedRequest(message, True, None, method, params, False, False)

    def _validate_request(self, message: Dict[str, Any]) -> _ValidatedRequest:
        method = message["method"]
        # Mcp-Session-Id and Last-Event-ID belonged to the previous transport
        # model. The current stateless protocol requires intermediaries to ignore
        # them; FVK never mints, stores, forwards or echoes either header.
        if "id" not in message:
            return self._validate_notification(message)
        params = message.get("params", {})
        if not isinstance(params, dict):
            raise StreamableHTTPError("request params must be an object")
        metadata = params.get("_meta")
        if not isinstance(metadata, dict):
            raise StreamableHTTPError("every MCP 2026-07-28 request must include per-request params._meta")
        requested_version = metadata.get("io.modelcontextprotocol/protocolVersion")
        if not isinstance(metadata.get("io.modelcontextprotocol/clientCapabilities"), dict):
            raise StreamableHTTPError("params._meta clientCapabilities must be an object")
        version_header = self._single_header("MCP-Protocol-Version")
        method_header = self._single_header("Mcp-Method")
        if version_header != MCP_HTTP_PROTOCOL_VERSION:
            raise _UnsupportedProtocolVersion(version_header or "")
        if requested_version != version_header:
            raise StreamableHTTPError("params._meta protocolVersion does not match MCP-Protocol-Version")
        if method_header != method:
            raise StreamableHTTPError("Mcp-Method does not match the JSON-RPC method")
        if method not in MCP_HTTP_ALLOWED_REQUEST_METHODS:
            raise LookupError(method)
        name_field: Optional[str] = None
        if method == "tools/call" or method == "prompts/get":
            name_field = "name"
        elif method == "resources/read":
            name_field = "uri"
        if name_field is not None:
            body_name = params.get(name_field)
            if not isinstance(body_name, str) or not body_name:
                raise StreamableHTTPError("request params.{0} must be a non-empty string".format(name_field))
            # Preserve trailing OWS so unsafe names must use the Base64 sentinel.
            name_header = self._single_header("Mcp-Name", trim=False)
            if _decode_mcp_name(name_header or "") != body_name:
                raise StreamableHTTPError("Mcp-Name does not match the JSON-RPC params.{0}".format(name_field))
        elif self.headers.get_all("Mcp-Name", failobj=[]):
            raise StreamableHTTPError("Mcp-Name is only valid for tools/call, resources/read and prompts/get")
        return _ValidatedRequest(
            message, False, message["id"], method, params,
            wants_sse=False, keep_stream_open=(method == "subscriptions/listen"),
        )

    def _read_body(self) -> bytes:
        content_types = self.headers.get_all("Content-Type", failobj=[])
        if len(content_types) != 1:
            raise StreamableHTTPError("Content-Type must appear exactly once")
        content_type = content_types[0].split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise TypeError("Content-Type must be application/json")
        if self.headers.get_all("Transfer-Encoding", failobj=[]):
            raise StreamableHTTPError("Transfer-Encoding is not supported; use a bounded Content-Length")
        lengths = self.headers.get_all("Content-Length", failobj=[])
        if len(lengths) != 1:
            raise StreamableHTTPError("Content-Length must appear exactly once")
        raw_length = lengths[0].strip()
        if not raw_length or any(char not in "0123456789" for char in raw_length):
            raise StreamableHTTPError("Content-Length is invalid")
        try:
            length = int(raw_length, 10)
        except ValueError as exc:
            raise StreamableHTTPError("Content-Length is invalid") from exc
        if length <= 0 or length > self.config.max_body_bytes:
            raise OverflowError("request Content-Length is outside the configured size bound")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise StreamableHTTPError("request body ended before Content-Length bytes were received")
        return raw

    def _descriptor_for_tool(self, tool_name: str) -> Tuple[Dict[str, Any], str]:
        report = list_tool_descriptor_pins(
            self.config.tool_descriptor_store,
            self.config.project_root,
            self.config.server_id,
            self.config.trusted_policy_sha256,
            capability_manifest_digest(self.config.capability_store),
            gateway_uid=os.geteuid(),
            agent_uid=self.config.agent_uid,
            server_uid=self.config.server_uid,
        )
        entry = report["pins"].get(tool_name)
        if not isinstance(entry, dict) or entry.get("status") != "pinned":
            raise StreamableHTTPError("tool has no active operator descriptor pin")
        descriptor = entry.get("descriptor")
        descriptor_sha256 = entry.get("descriptor_sha256")
        if (
            not isinstance(descriptor, dict)
            or not isinstance(descriptor_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", descriptor_sha256) is None
        ):
            raise StreamableHTTPError("pinned tool descriptor record is malformed")
        return descriptor, descriptor_sha256

    def _authenticate_downstream(self) -> bool:
        authenticator = self.config.downstream_authenticator
        authorization_values = self.headers.get_all("Authorization", failobj=[])
        if authenticator is None:
            if authorization_values:
                self._send_empty(400)
                return False
            self._authenticated_caller = None
            return True
        if not authorization_values:
            self._send_empty(401, {"WWW-Authenticate": authenticator.challenge()})
            return False
        try:
            self._authenticated_caller = authenticator.authenticate(authorization_values)
            return True
        except InvalidAccessToken:
            self._send_empty(401, {"WWW-Authenticate": authenticator.challenge("invalid_token")})
            return False
        except InsufficientScope:
            self._send_empty(403, {"WWW-Authenticate": authenticator.challenge("insufficient_scope")})
            return False
        except IntrospectionUnavailable:
            self._send_empty(503, {"Retry-After": "1"})
            return False
        except Exception:
            # An injected authenticator is operator code; its exception details
            # must never be reflected to the network or into an HTTP access log.
            self._send_empty(503, {"Retry-After": "1"})
            return False

    def _prepare_upstream_credentials(self, request: _ValidatedRequest) -> bool:
        provider = self.config.upstream_credential_provider
        caller = self._authenticated_caller
        if self.config.downstream_authenticator is not None:
            if caller is None:
                return False
            request.caller_subject = caller.subject
            request.caller_client_id = caller.client_id
            request.downstream_caller_expires_at = caller.expires_at
        if provider is None:
            request.upstream_env = {}
            request.credential_provider_id = None
            request.credential_audience = None
            return True
        if caller is None:
            caller = AuthenticatedCaller(
                subject=self.config.agent_id,
                client_id="fvk-local-launcher",
                issuer="local",
                audience=self.config.upstream_audience or "",
                scopes=(),
                expires_at=0,
            )
        try:
            credential = provider.acquire(
                UpstreamCredentialRequest(
                    server_id=self.config.server_id,
                    audience=self.config.upstream_audience or "",
                    subject=caller.subject,
                    client_id=caller.client_id,
                    required_scopes=self.config.upstream_required_scopes,
                )
            )
            provider_id = getattr(provider, "provider_id", None)
            now = int(time.time())
            token = getattr(credential, "access_token", None)
            granted_scopes = getattr(credential, "scopes", ())
            if (
                getattr(credential, "provider_id", None) != provider_id
                or getattr(credential, "audience", None) != self.config.upstream_audience
                or getattr(credential, "token_type", None) != "Bearer"
                or not isinstance(token, str)
                or not token
                or len(token.encode("utf-8")) > 16 * 1024
                or re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token) is None
                or isinstance(getattr(credential, "expires_at", None), bool)
                or not isinstance(getattr(credential, "expires_at", None), int)
                or not now < credential.expires_at <= now + 3600
                or not set(self.config.upstream_required_scopes).issubset(set(granted_scopes))
            ):
                raise UpstreamCredentialError("upstream credential grant failed local contract validation")
            request.upstream_env = {self.config.upstream_token_env: token}
            request.credential_provider_id = provider_id
            request.credential_audience = self.config.upstream_audience
            request.upstream_credential_expires_at = credential.expires_at
            return True
        except Exception as exc:
            if isinstance(exc, UpstreamCredentialError):
                return False
            return False

    def do_POST(self) -> None:
        if not self._validate_origin():
            self._send_empty(403)
            return
        if not self._validate_host():
            self._send_empty(403)
            return
        if self.request_version != "HTTP/1.1":
            self._send_empty(505)
            return
        if self.path != self.config.endpoint:
            self._send_empty(404)
            return
        # Cookies and proxy credentials are never part of the MCP OAuth contract.
        if any(self.headers.get_all(name, failobj=[]) for name in ("Proxy-Authorization", "Cookie")):
            self._send_empty(400)
            return
        if not self._authenticate_downstream():
            return
        try:
            if self._single_header("Expect", required=False) is not None:
                raise StreamableHTTPError("Expect request headers are not supported")
            json_quality, sse_quality = _accepted_media_types(self.headers.get_all("Accept", failobj=[]))
            body = self._read_body()
            message = _decode_json_request(body)
            request = self._validate_request(message)
        except _NotAcceptableError:
            # There is no acceptable representation for an error response.
            # -32020 is reserved for a standard header/body mismatch.
            self._send_empty(406)
            return
        except _UnsupportedProtocolVersion as exc:
            self._send_rpc_error(
                400, -32022, str(exc),
                message.get("id") if "message" in locals() else None,
                {"data": {"supported": [MCP_HTTP_PROTOCOL_VERSION], "requested": exc.requested}},
            )
            return
        except TypeError:
            self._send_empty(415)
            return
        except socket.timeout:
            self._send_empty(408)
            return
        except OverflowError:
            self._send_empty(413)
            return
        except LookupError as exc:
            request_id = message.get("id") if "message" in locals() else None
            self._send_rpc_error(404, -32601, "Method not found: {0}".format(exc), request_id)
            return
        except StreamableHTTPError as exc:
            request_id = message.get("id") if "message" in locals() else None
            self._send_rpc_error(400, MCP_HTTP_JSONRPC_HEADER_MISMATCH, str(exc), request_id)
            return

        try:
            if request.method == "tools/call":
                descriptor, descriptor_sha256 = self._descriptor_for_tool(request.params["name"])
                _validate_mcp_param_headers(self, descriptor, request.params.get("arguments", {}))
                request.expected_descriptor_sha256 = descriptor_sha256
        except (StreamableHTTPError, ToolDescriptorError, OSError, ValueError) as exc:
            self._send_rpc_error(400, MCP_HTTP_JSONRPC_HEADER_MISMATCH, str(exc), request.request_id)
            return

        if not self._prepare_upstream_credentials(request):
            if request.is_notification:
                self._send_empty(503, {"Retry-After": "1"})
            else:
                self._send_json(
                    503,
                    {"jsonrpc": "2.0", "id": request.request_id, "error": {
                        "code": -32003,
                        "message": "FVK could not obtain a credential for the configured upstream resource.",
                    }},
                    {"Retry-After": "1"},
                )
            return

        if request.is_notification:
            stdout = io.BytesIO()
            status = self._run_proxy(request, stdout, None)
            if status != 0 or stdout.getvalue():
                self._send_empty(400)
                return
            self._send_empty(202)
            return

        wants_sse = request.keep_stream_open or (sse_quality > json_quality)
        # A server may choose either advertised response form. Long-lived listen
        # requests are always request-scoped SSE streams.
        if wants_sse:
            self._serve_sse(request)
            return
        stdout = io.BytesIO()
        status = self._run_proxy(request, stdout, None)
        output = stdout.getvalue()
        if status != 0 and not output:
            self._send_empty(502)
            return
        lines = [line for line in output.splitlines() if line.strip()]
        if not lines:
            self._send_empty(502)
            return
        lines = [_filter_protocol_response(line, request.method) for line in lines]
        if len(lines) == 1:
            try:
                response = json.loads(lines[0].decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs, parse_constant=_reject_nonfinite)
            except (UnicodeDecodeError, json.JSONDecodeError, StreamableHTTPError, RecursionError):
                self._send_empty(502)
                return
            if not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or response.get("id") != request.request_id:
                self._send_empty(502)
                return
            self._send_json(200, response)
            return
        # Request-scoped notifications followed by a response require SSE rather
        # than collapsing multiple messages into a single JSON body.
        self._serve_buffered_sse(lines)

    def _run_proxy(self, request: _ValidatedRequest, stdout: Any,
                   cancel_event: Optional[threading.Event]) -> int:
        payload = (json.dumps(request.message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        upstream_environment = getattr(request, "upstream_env", None)
        if upstream_environment is None:
            if self.config.upstream_credential_provider is not None:
                raise UpstreamCredentialError("request has no validated upstream credential lease")
            upstream_environment = {}
        request_timeout = self.config.request_timeout
        max_request_timeout = self.config.max_request_timeout
        credential_expiries = [
            expiry for expiry in (
                getattr(request, "upstream_credential_expires_at", None),
                getattr(request, "downstream_caller_expires_at", None),
            ) if expiry is not None
        ]
        if credential_expiries:
            remaining = min(float(expiry) - time.time() for expiry in credential_expiries)
            if remaining < 0.1:
                raise UpstreamCredentialError("downstream or upstream credential expired before the MCP request could start")
            max_request_timeout = min(max_request_timeout, remaining)
            request_timeout = min(request_timeout, max_request_timeout)
        try:
            return run_stdio_proxy(
                list(self.config.command),
                self.config.project_root,
                agent_id=self.config.agent_id,
                session_id=self.config.session_id,
                stdin=io.BytesIO(payload),
                stdout=stdout,
                stderr=io.StringIO(),
                shutdown_timeout=self.config.shutdown_timeout,
                request_timeout=request_timeout,
                max_request_timeout=max_request_timeout,
                trusted_policy_store=self.config.trusted_policy_store,
                trusted_policy_sha256=self.config.trusted_policy_sha256,
                require_trusted_policy=True,
                capability_store=self.config.capability_store,
                capability_lease_id=self.config.capability_lease_id,
                capability_state_dir=self.config.capability_state_dir,
                task_id=self.config.task_id,
                server_id=self.config.server_id,
                agent_uid=self.config.agent_uid,
                server_uid=self.config.server_uid,
                approval_store=self.config.approval_store,
                approval_timeout_seconds=self.config.approval_timeout_seconds,
                action_ledger_socket=self.config.action_ledger_socket,
                tool_descriptor_store=self.config.tool_descriptor_store,
                require_tool_descriptors=True,
                cancel_event=cancel_event,
                keep_upstream_stdin_open=request.keep_stream_open,
                action_transport="mcp-streamable-http",
                require_current_mcp_peer=True,
                expected_descriptor_sha256=request.expected_descriptor_sha256,
                upstream_env=upstream_environment,
                clear_upstream_credential_env=True,
                clean_upstream_environment=True,
                upstream_env_allowlist=self.config.upstream_environment_allowlist,
                credential_provider_id=getattr(request, "credential_provider_id", None),
                credential_audience=getattr(request, "credential_audience", None),
                downstream_caller_subject=getattr(request, "caller_subject", None),
                downstream_caller_client_id=getattr(request, "caller_client_id", None),
            )
        finally:
            request_environment = getattr(request, "upstream_env", None)
            if request_environment is not None:
                request_environment.clear()
                request.upstream_env = None

    def _send_sse_headers(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        for name, value in self._cors_headers().items():
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True

    def _serve_buffered_sse(self, lines: Sequence[bytes]) -> None:
        self._send_sse_headers()
        for line in lines:
            try:
                self.wfile.write(b"data: " + line.rstrip(b"\r\n") + b"\r\n\r\n")
                self.wfile.flush()
            except OSError:
                break

    def _serve_sse(self, request: _ValidatedRequest) -> None:
        output_queue: "queue.Queue[Optional[bytes]]" = queue.Queue(maxsize=128)
        cancelled = threading.Event()
        output = _QueueingSSEOutput(output_queue, cancelled, request.method)
        result: Dict[str, Any] = {"status": None}

        def run() -> None:
            try:
                result["status"] = self._run_proxy(request, output, cancelled)
            except BaseException as exc:
                result["error"] = exc
            finally:
                try:
                    output.flush()
                except BaseException:
                    pass
                while not cancelled.is_set():
                    try:
                        output_queue.put(None, timeout=0.1)
                        break
                    except queue.Full:
                        continue

        worker = threading.Thread(target=run, name="fvk-http-mcp-request", daemon=True)
        worker.start()
        self._send_sse_headers()
        sent_response = False
        try:
            while True:
                try:
                    frame = output_queue.get(timeout=MCP_HTTP_SSE_HEARTBEAT_SECONDS)
                except queue.Empty:
                    self.wfile.write(b": keep-alive\r\n\r\n")
                    self.wfile.flush()
                    continue
                if frame is None:
                    break
                self.wfile.write(frame)
                self.wfile.flush()
                try:
                    data = frame.split(b"data: ", 1)[1].split(b"\r\n\r\n", 1)[0]
                    message = json.loads(
                        data.decode("utf-8"),
                        object_pairs_hook=_reject_duplicate_pairs,
                        parse_constant=_reject_nonfinite,
                        parse_float=_parse_finite_float,
                    )
                    if (
                        isinstance(message, dict)
                        and message.get("id") == request.request_id
                        and ("result" in message or "error" in message)
                    ):
                        sent_response = True
                except (IndexError, UnicodeDecodeError, json.JSONDecodeError, StreamableHTTPError, RecursionError):
                    continue
            if not sent_response:
                # Headers are already committed. Return a generic, payload-free
                # JSON-RPC failure when the upstream closed without a terminal response.
                failure = {
                    "jsonrpc": "2.0",
                    "id": request.request_id,
                    "error": {"code": -32001, "message": "FVK could not complete this MCP request."},
                }
                raw = (json.dumps(failure, separators=(",", ":")) + "\n").encode("utf-8")
                self.wfile.write(b"data: " + raw.rstrip(b"\r\n") + b"\r\n\r\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            cancelled.set()
        finally:
            if cancelled.is_set() and not output_queue.full():
                output_queue.put_nowait(None)
            worker.join(timeout=self.config.shutdown_timeout + 1.0)
            if worker.is_alive():
                cancelled.set()
                worker.join(timeout=self.config.shutdown_timeout + 1.0)



def _verify_operator_boundary(config: StreamableHTTPConfig) -> None:
    """Verify every operator-owned dependency before binding the HTTP listener."""
    project_root = Path(config.project_root).resolve(strict=True)
    _, policy_report = load_policy_store(
        config.trusted_policy_store,
        config.trusted_policy_sha256,
        project_root,
    )
    capability_context = load_capability_lease_context(
        config.capability_store,
        config.capability_lease_id,
        project_root,
        config.capability_state_dir,
        config.trusted_policy_store,
        config.trusted_policy_sha256,
        config.agent_id,
        config.task_id,
        config.session_id,
        config.server_id,
        config.agent_uid,
        config.server_uid,
        approval_store=config.approval_store,
        approval_timeout_seconds=config.approval_timeout_seconds,
    )
    if (
        capability_context.owner_uid != policy_report["owner_uid"]
        or capability_context.owner_gid != policy_report["owner_gid"]
    ):
        raise StreamableHTTPError("trusted policy and capability stores do not share the same operator identity")
    manifest_digest = capability_manifest_digest(config.capability_store)
    descriptor_report = verify_tool_descriptor_store(
        config.tool_descriptor_store,
        project_root,
        config.server_id,
        expected_policy_sha256=config.trusted_policy_sha256,
        expected_capability_manifest_sha256=manifest_digest,
        gateway_uid=os.geteuid(),
        agent_uid=config.agent_uid,
        server_uid=config.server_uid,
        operator_uid=capability_context.owner_uid,
        operator_gid=capability_context.owner_gid,
    )
    if not descriptor_report.get("valid"):
        raise StreamableHTTPError("operator tool descriptor pin store did not pass startup verification")
    receipt_client = ActionLedgerClient(
        config.action_ledger_socket,
        operator_uid=capability_context.owner_uid,
        operator_gid=capability_context.owner_gid,
        gateway_uid=os.geteuid(),
        agent_uid=config.agent_uid,
        server_uid=config.server_uid,
        policy_sha256=config.trusted_policy_sha256,
        capability_manifest_sha256=manifest_digest,
        timeout_seconds=min(10.0, config.socket_timeout_seconds),
    )
    receipt_client.verify_peer()


def serve_streamable_http(config: StreamableHTTPConfig) -> None:
    """Run the stateless, bounded MCP 2026-07-28 Streamable HTTP endpoint."""
    config.validate()
    try:
        _verify_operator_boundary(config)
    except Exception as exc:
        raise StreamableHTTPError(
            "operator trusted policy, capability lease, descriptor pin store or action receipt service failed startup verification ({0})".format(type(exc).__name__)
        ) from exc
    # Bind without listen(): a remote TCP socket must never accept plaintext
    # connections in the interval before its TLS context is installed.
    server = _BoundedThreadingHTTPServer(
        (config.bind, config.port), StreamableHTTPHandler, config, bind_and_activate=False,
    )
    try:
        server.server_bind()
        if config.tls_certfile is not None and config.tls_keyfile is not None:
            tls_context = create_server_tls_context(config.tls_certfile, config.tls_keyfile)
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        server.server_activate()
    except CredentialError as exc:
        server.server_close()
        raise StreamableHTTPError("TLS listener could not load its protected server identity") from exc
    except Exception as exc:
        server.server_close()
        raise StreamableHTTPError("HTTP listener could not bind or activate its protected socket ({0})".format(type(exc).__name__)) from exc
    actual_host, actual_port = server.server_address[:2]
    actual_host_text = actual_host.decode("ascii") if isinstance(actual_host, bytes) else actual_host
    if not ipaddress.ip_address(config.bind).is_loopback:
        print(
            "[FVK HTTP SECURITY] authenticated TLS listener enabled; downstream OAuth and upstream audience-bound credentials are required.",
            file=__import__("sys").stderr,
        )
    print(
        "[FVK HTTP] stateless MCP {0} endpoint listening on {1}:{2}{3}; workers={4}; sessions/GET/SSE replay disabled".format(
            MCP_HTTP_PROTOCOL_VERSION, actual_host_text, actual_port, config.endpoint, config.max_workers,
        ),
        file=__import__("sys").stderr,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


__all__ = [
    "MCP_HTTP_ENDPOINT",
    "MCP_HTTP_PROTOCOL_VERSION",
    "StreamableHTTPConfig",
    "StreamableHTTPError",
    "serve_streamable_http",
]
