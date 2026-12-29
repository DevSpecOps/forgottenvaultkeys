"""Closed, deterministic policy-v2 validation, compilation and evaluation.

This module is deliberately independent from the legacy v1 profile/glob engine.
It uses only the Python standard library. It does not authenticate principals,
issue capability leases, install trust roots or enforce gateway isolation.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import stat
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

POLICY_SCHEMA = "fvk.policy.v2"
COMPILED_POLICY_SCHEMA = "fvk.compiled-policy.v2"
POLICY_TESTS_SCHEMA = "fvk.policy-tests.v2"
POLICY_TEST_RESULTS_SCHEMA = "fvk.policy-test-results.v2"
CANONICALIZATION = "RFC8785-JCS"
COMPILER_VERSION = "2.0.0-policy-compiler.1"
POLICY_DOMAIN = b"fvk.policy.v2\0"
MAX_POLICY_BYTES = 4 * 1024 * 1024
MAX_ARGUMENTS = 64
MAX_SAFE_INTEGER = 9007199254740991
MAX_BINARY64 = 1.7976931348623157e308
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_METHODS = frozenset(("tools/call", "resources/read", "prompts/get", "subscriptions/listen"))
_CONTROL_CHARS = frozenset(range(0x20)) | {0x7F}


class PolicyV2Error(ValueError):
    """Invalid policy-v2 source, compiled artifact or evaluation context."""


def require_v2_runtime() -> None:
    """Fail closed when the v2 CLI is invoked outside its declared runtime range."""
    if sys.version_info < (3, 11):
        raise PolicyV2Error("policy v2 commands require Python 3.11 or newer")


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyV2Error("JSON document contains a duplicate object member")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise PolicyV2Error("JSON document contains a non-finite number")


def parse_json_bytes(raw: bytes, *, maximum_bytes: int = MAX_POLICY_BYTES) -> Any:
    """Parse strict UTF-8 JSON, rejecting duplicate members and NaN/Infinity."""
    if not isinstance(raw, bytes):
        raise PolicyV2Error("JSON input must be bytes")
    if len(raw) > maximum_bytes:
        raise PolicyV2Error("JSON document exceeds the configured size limit")
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyV2Error("JSON document must be valid UTF-8") from exc
    try:
        return json.loads(
            source,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except PolicyV2Error:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PolicyV2Error("JSON document is malformed or too deeply nested") from exc


def _read_regular_file(path: Path, *, maximum_bytes: int = MAX_POLICY_BYTES) -> bytes:
    target = Path(path).expanduser()
    try:
        if target.is_symlink():
            raise PolicyV2Error("input must not be a symbolic link")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(str(target), flags)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise PolicyV2Error("input must be a regular file")
            if metadata.st_size > maximum_bytes:
                raise PolicyV2Error("input exceeds the configured size limit")
            chunks: List[bytes] = []
            total = 0
            while True:
                block = os.read(descriptor, min(65536, maximum_bytes + 1 - total))
                if not block:
                    break
                chunks.append(block)
                total += len(block)
                if total > maximum_bytes:
                    raise PolicyV2Error("input exceeds the configured size limit")
            return b"".join(chunks)
        finally:
            os.close(descriptor)
    except PolicyV2Error:
        raise
    except OSError as exc:
        raise PolicyV2Error("cannot safely read input file ({0})".format(type(exc).__name__)) from exc


def read_json_file(path: Path, *, maximum_bytes: int = MAX_POLICY_BYTES) -> Any:
    return parse_json_bytes(_read_regular_file(path, maximum_bytes=maximum_bytes), maximum_bytes=maximum_bytes)


def _utf8(value: str, field: str) -> None:
    try:
        value.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise PolicyV2Error("{0} contains invalid Unicode".format(field)) from exc


def _string(value: Any, field: str, minimum: int, maximum: int, *, controls: bool = False) -> str:
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        raise PolicyV2Error("{0} must be a string of length {1}..{2}".format(field, minimum, maximum))
    _utf8(value, field)
    if controls and any(ord(char) in _CONTROL_CHARS for char in value):
        raise PolicyV2Error("{0} contains a control character".format(field))
    return value


def _label(value: Any, field: str) -> str:
    result = _string(value, field, 1, 128, controls=True)
    if not _LABEL_RE.fullmatch(result):
        raise PolicyV2Error("{0} does not match the v2 identifier grammar".format(field))
    return result


def _exact_keys(value: Any, required: Sequence[str], optional: Sequence[str], field: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyV2Error("{0} must be an object".format(field))
    keys = set(value)
    allowed = set(required) | set(optional)
    if not set(required).issubset(keys) or not keys.issubset(allowed):
        raise PolicyV2Error("{0} has missing or unknown members".format(field))
    return value


def _array(value: Any, field: str, minimum: int, maximum: int) -> List[Any]:
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise PolicyV2Error("{0} must contain {1}..{2} entries".format(field, minimum, maximum))
    return value


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise PolicyV2Error("{0} must be an integer in the range {1}..{2}".format(field, minimum, maximum))
    return value


def _jcs_number(value: Any, field: str) -> None:
    if type(value) is int:
        if abs(value) > MAX_SAFE_INTEGER:
            raise PolicyV2Error("{0} exceeds the interoperable safe-integer range".format(field))
        return
    if type(value) is float:
        if not math.isfinite(value) or abs(value) > MAX_BINARY64:
            raise PolicyV2Error("{0} is not a finite IEEE-754 binary64 value".format(field))
        if value.is_integer() and abs(value) > MAX_SAFE_INTEGER:
            raise PolicyV2Error("{0} is an unsafe integral number".format(field))
        return
    raise PolicyV2Error("{0} must be a JSON number".format(field))


def _valid_uri_host(hostname: Optional[str]) -> bool:
    if not hostname or any(char.isspace() for char in hostname):
        return False
    if any(char in hostname for char in "\\/%?#@"):
        return False
    if ":" in hostname:
        try:
            ipaddress.IPv6Address(hostname)
            return True
        except ValueError:
            return False
    dns_name = hostname[:-1] if hostname.endswith(".") else hostname
    if not dns_name or len(dns_name) > 253:
        return False
    for label in dns_name.split("."):
        if not 1 <= len(label) <= 63:
            return False
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label):
            return False
    return True


def _https_uri(value: Any, field: str) -> str:
    uri = _string(value, field, 9, 2048, controls=True)
    try:
        uri.encode("ascii", "strict")
        parts = urllib.parse.urlsplit(uri)
        hostname = parts.hostname
        port = parts.port
    except (UnicodeEncodeError, ValueError) as exc:
        raise PolicyV2Error("{0} must be an absolute ASCII HTTPS URI".format(field)) from exc
    invalid_host = not _valid_uri_host(hostname)
    invalid_escape = re.search(r"%(?![0-9A-Fa-f]{2})", uri) is not None
    if (
        not uri.startswith("https://")
        or parts.scheme != "https"
        or not parts.netloc
        or invalid_host
        or "@" in parts.netloc
        or "?" in uri
        or "#" in uri
        or parts.query
        or parts.fragment
        or parts.netloc.endswith(":")
        or invalid_escape
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise PolicyV2Error("{0} must be HTTPS with a host and without userinfo, query or fragment".format(field))
    return uri


def _path_prefix(value: Any, field: str) -> str:
    result = _string(value, field, 1, 512, controls=True)
    if not result.startswith("/") or result.startswith("//") or "\\" in result:
        raise PolicyV2Error("{0} must be an absolute normalized POSIX path".format(field))
    parts = result.split("/")
    if any(part in (".", "..") for part in parts) or any(part == "" for part in parts[1:-1]):
        raise PolicyV2Error("{0} must not contain dot or empty path segments".format(field))
    if result != "/" and result.endswith("/"):
        raise PolicyV2Error("{0} must not have a trailing slash".format(field))
    return result


def _scalar(value: Any, field: str) -> None:
    if value is None or type(value) is bool:
        return
    if isinstance(value, str):
        _string(value, field, 0, 1024)
        return
    _jcs_number(value, field)


def _constraint(value: Any, field: str) -> Dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("op"), str):
        raise PolicyV2Error("{0} must be a supported scalar constraint".format(field))
    op = value["op"]
    if op == "equals":
        _exact_keys(value, ("op", "value"), (), field)
        _scalar(value["value"], field + ".value")
    elif op == "one_of":
        _exact_keys(value, ("op", "values"), (), field)
        values = _array(value["values"], field + ".values", 1, 32)
        encodings = []
        for index, item in enumerate(values):
            _scalar(item, "{0}.values[{1}]".format(field, index))
            encodings.append(jcs_dumps(item))
        if len(set(encodings)) != len(encodings):
            raise PolicyV2Error("{0}.values contains duplicate JCS-equivalent values".format(field))
    elif op in ("string_prefix", "path_prefix"):
        _exact_keys(value, ("op", "value"), (), field)
        if op == "string_prefix":
            _string(value["value"], field + ".value", 1, 512)
        else:
            _path_prefix(value["value"], field + ".value")
    elif op == "int_range":
        _exact_keys(value, ("op",), ("min", "max"), field)
        if "min" not in value and "max" not in value:
            raise PolicyV2Error("{0} must define at least one range bound".format(field))
        if "min" in value:
            _integer(value["min"], field + ".min", -MAX_SAFE_INTEGER, MAX_SAFE_INTEGER)
        if "max" in value:
            _integer(value["max"], field + ".max", -MAX_SAFE_INTEGER, MAX_SAFE_INTEGER)
        if "min" in value and "max" in value and value["min"] > value["max"]:
            raise PolicyV2Error("{0} has an inverted range".format(field))
    elif op == "number_range":
        _exact_keys(value, ("op",), ("min", "max"), field)
        if "min" not in value and "max" not in value:
            raise PolicyV2Error("{0} must define at least one range bound".format(field))
        if "min" in value:
            _jcs_number(value["min"], field + ".min")
        if "max" in value:
            _jcs_number(value["max"], field + ".max")
        if "min" in value and "max" in value and value["min"] > value["max"]:
            raise PolicyV2Error("{0} has an inverted range".format(field))
    elif op == "max_length":
        _exact_keys(value, ("op", "max"), (), field)
        _integer(value["max"], field + ".max", 0, 1024)
    else:
        raise PolicyV2Error("{0} uses an unsupported constraint operator".format(field))
    return value


def _constraints(value: Any, field: str) -> Dict[str, Any]:
    _exact_keys(value, ("allowed_keys", "required_keys", "properties"), (), field)
    allowed = _array(value["allowed_keys"], field + ".allowed_keys", 0, 64)
    required = _array(value["required_keys"], field + ".required_keys", 0, 64)
    allowed_names = [_label(item, field + ".allowed_keys[]") for item in allowed]
    required_names = [_label(item, field + ".required_keys[]") for item in required]
    if len(set(allowed_names)) != len(allowed_names) or len(set(required_names)) != len(required_names):
        raise PolicyV2Error("{0} contains duplicate argument keys".format(field))
    if not set(required_names).issubset(set(allowed_names)):
        raise PolicyV2Error("{0}.required_keys must be a subset of allowed_keys".format(field))
    properties = value["properties"]
    if not isinstance(properties, dict) or len(properties) > 32:
        raise PolicyV2Error("{0}.properties must be an object with at most 32 entries".format(field))
    property_names = [_label(item, field + ".properties key") for item in properties]
    if not set(property_names).issubset(set(allowed_names)):
        raise PolicyV2Error("{0}.properties keys must be included in allowed_keys".format(field))
    for name, constraint_value in properties.items():
        _constraint(constraint_value, field + ".properties." + name)
    return value


def _principal(value: Any, field: str) -> Tuple[str, Tuple[Any, ...]]:
    _exact_keys(value, ("principal_id", "identity"), (), field)
    principal_id = _label(value["principal_id"], field + ".principal_id")
    identity = value["identity"]
    if not isinstance(identity, dict) or not isinstance(identity.get("kind"), str):
        raise PolicyV2Error("{0}.identity must be a supported identity object".format(field))
    kind = identity["kind"]
    if kind == "posix_uid":
        _exact_keys(identity, ("kind", "uid"), (), field + ".identity")
        uid = _integer(identity["uid"], field + ".identity.uid", 1, 2147483647)
        identity_key: Tuple[Any, ...] = (kind, uid)
    elif kind == "oauth_identity":
        _exact_keys(identity, ("kind", "issuer", "subject", "client_ids"), (), field + ".identity")
        issuer = _https_uri(identity["issuer"], field + ".identity.issuer")
        subject = _string(identity["subject"], field + ".identity.subject", 1, 512, controls=True)
        client_ids = _array(identity["client_ids"], field + ".identity.client_ids", 1, 32)
        normalized_clients = [_string(item, field + ".identity.client_ids[]", 1, 256, controls=True) for item in client_ids]
        if len(set(normalized_clients)) != len(normalized_clients):
            raise PolicyV2Error("{0}.identity.client_ids contains duplicates".format(field))
        identity_key = (kind, issuer, subject, tuple(sorted(normalized_clients)))
    else:
        raise PolicyV2Error("{0}.identity.kind is unsupported".format(field))
    return principal_id, identity_key


def _server(value: Any, field: str) -> Tuple[str, Tuple[Any, ...]]:
    _exact_keys(value, ("server_id", "transport", "identity"), (), field)
    server_id = _label(value["server_id"], field + ".server_id")
    transport = value["transport"]
    identity = value["identity"]
    if transport not in ("stdio", "streamable-http") or not isinstance(identity, dict):
        raise PolicyV2Error("{0} has an unsupported transport or identity".format(field))
    if transport == "stdio":
        _exact_keys(identity, ("kind", "uid"), (), field + ".identity")
        if identity["kind"] != "posix_uid":
            raise PolicyV2Error("stdio servers require a POSIX UID identity")
        uid = _integer(identity["uid"], field + ".identity.uid", 1, 2147483647)
        identity_key: Tuple[Any, ...] = (transport, "posix_uid", uid)
    else:
        _exact_keys(identity, ("kind", "audience"), (), field + ".identity")
        if identity["kind"] != "https_resource":
            raise PolicyV2Error("Streamable HTTP servers require an HTTPS resource identity")
        audience = _https_uri(identity["audience"], field + ".identity.audience")
        identity_key = (transport, "https_resource", audience)
    return server_id, identity_key


def _action(value: Any, field: str) -> Tuple[str, str]:
    _exact_keys(value, ("method", "target", "constraints"), (), field)
    method = value["method"]
    if not isinstance(method, str) or method not in _METHODS:
        raise PolicyV2Error("{0}.method is not supported".format(field))
    target = _string(value["target"], field + ".target", 1, 8192, controls=True)
    _constraints(value["constraints"], field + ".constraints")
    return method, target


def _grant(value: Any, field: str) -> None:
    _exact_keys(
        value,
        (
            "max_lease_ttl_seconds", "max_uses", "max_concurrency", "rate_limit",
            "approval", "delegation_max_depth",
        ),
        (),
        field,
    )
    _integer(value["max_lease_ttl_seconds"], field + ".max_lease_ttl_seconds", 1, 86400)
    _integer(value["max_uses"], field + ".max_uses", 1, 100000)
    _integer(value["max_concurrency"], field + ".max_concurrency", 1, 64)
    _integer(value["delegation_max_depth"], field + ".delegation_max_depth", 0, 8)
    if value["approval"] not in ("never", "required"):
        raise PolicyV2Error("{0}.approval must be never or required".format(field))
    rate_limit = value["rate_limit"]
    if rate_limit is not None:
        _exact_keys(rate_limit, ("max_calls", "window_seconds"), (), field + ".rate_limit")
        _integer(rate_limit["max_calls"], field + ".rate_limit.max_calls", 1, 10000)
        _integer(rate_limit["window_seconds"], field + ".rate_limit.window_seconds", 1, 86400)


def validate_policy_document(document: Any) -> Dict[str, Any]:
    """Validate the complete closed v2 source grammar and return normalized data."""
    root = _exact_keys(
        document,
        ("schema", "schema_version", "policy_id", "revision", "defaults", "principals", "servers", "rules"),
        (),
        "policy",
    )
    if root["schema"] != POLICY_SCHEMA or type(root["schema_version"]) is not int or root["schema_version"] != 2:
        raise PolicyV2Error("unsupported policy schema; expected fvk.policy.v2 version 2")
    _label(root["policy_id"], "policy.policy_id")
    _integer(root["revision"], "policy.revision", 1, 2147483647)
    _exact_keys(root["defaults"], ("effect",), (), "policy.defaults")
    if root["defaults"]["effect"] != "deny":
        raise PolicyV2Error("policy defaults must explicitly deny")

    principals = _array(root["principals"], "policy.principals", 1, 256)
    principal_ids = set()
    principal_identities = set()
    for index, item in enumerate(principals):
        principal_id, identity_key = _principal(item, "policy.principals[{0}]".format(index))
        if principal_id in principal_ids:
            raise PolicyV2Error("policy contains duplicate principal IDs")
        if identity_key in principal_identities:
            raise PolicyV2Error("policy maps one trusted identity to multiple principal IDs")
        principal_ids.add(principal_id)
        principal_identities.add(identity_key)

    servers = _array(root["servers"], "policy.servers", 1, 128)
    server_ids = set()
    server_identities = set()
    for index, item in enumerate(servers):
        server_id, identity_key = _server(item, "policy.servers[{0}]".format(index))
        if server_id in server_ids:
            raise PolicyV2Error("policy contains duplicate server IDs")
        if identity_key in server_identities:
            raise PolicyV2Error("policy maps one upstream identity to multiple server IDs")
        server_ids.add(server_id)
        server_identities.add(identity_key)

    rules = _array(root["rules"], "policy.rules", 1, 4096)
    rule_ids = set()
    for index, rule in enumerate(rules):
        field = "policy.rules[{0}]".format(index)
        _exact_keys(rule, ("rule_id", "effect", "principal_ids", "server_id", "actions"), ("grant",), field)
        rule_id = _label(rule["rule_id"], field + ".rule_id")
        if rule_id in rule_ids:
            raise PolicyV2Error("policy contains duplicate rule IDs")
        rule_ids.add(rule_id)
        if rule["effect"] not in ("allow", "deny"):
            raise PolicyV2Error("{0}.effect must be allow or deny".format(field))
        names = _array(rule["principal_ids"], field + ".principal_ids", 1, 64)
        validated_names = [_label(item, field + ".principal_ids[]") for item in names]
        if len(set(validated_names)) != len(validated_names):
            raise PolicyV2Error("{0}.principal_ids contains duplicates".format(field))
        if not set(validated_names).issubset(principal_ids):
            raise PolicyV2Error("{0}.principal_ids references an unknown principal".format(field))
        server_id = _label(rule["server_id"], field + ".server_id")
        if server_id not in server_ids:
            raise PolicyV2Error("{0}.server_id references an unknown server".format(field))
        actions = _array(rule["actions"], field + ".actions", 1, 64)
        action_pairs = set()
        for action_index, action in enumerate(actions):
            pair = _action(action, "{0}.actions[{1}]".format(field, action_index))
            if pair in action_pairs:
                raise PolicyV2Error("{0} contains a duplicate exact action".format(field))
            action_pairs.add(pair)
        if rule["effect"] == "allow":
            if "grant" not in rule:
                raise PolicyV2Error("allow rules require an explicit grant ceiling")
            _grant(rule["grant"], field + ".grant")
        elif "grant" in rule:
            raise PolicyV2Error("deny rules must not contain a grant")

    return _normalize_policy(copy.deepcopy(root))


def _normalize_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    for principal in policy["principals"]:
        identity = principal["identity"]
        if identity["kind"] == "oauth_identity":
            identity["client_ids"] = sorted(identity["client_ids"])
    policy["principals"] = sorted(policy["principals"], key=lambda item: item["principal_id"])
    policy["servers"] = sorted(policy["servers"], key=lambda item: item["server_id"])
    policy["rules"] = sorted(policy["rules"], key=lambda item: item["rule_id"])
    for rule in policy["rules"]:
        rule["principal_ids"] = sorted(rule["principal_ids"])
        rule["actions"] = sorted(rule["actions"], key=lambda item: (item["method"], item["target"]))
        for action in rule["actions"]:
            constraints = action["constraints"]
            constraints["allowed_keys"] = sorted(constraints["allowed_keys"])
            constraints["required_keys"] = sorted(constraints["required_keys"])
            properties = constraints["properties"]
            for prop in properties.values():
                if prop["op"] == "one_of":
                    prop["values"] = sorted(prop["values"], key=lambda value: jcs_dumps(value).encode("utf-8"))
            constraints["properties"] = {key: properties[key] for key in sorted(properties)}
    return policy


def _float_to_jcs(value: float) -> str:
    if not math.isfinite(value):
        raise PolicyV2Error("JCS cannot serialize a non-finite number")
    if value == 0.0:
        return "0"
    representation = repr(value).lower()
    sign = ""
    if representation.startswith("-"):
        sign = "-"
        representation = representation[1:]
    mantissa, marker, exponent_text = representation.partition("e")
    exponent = int(exponent_text) if marker else 0
    integer_part, dot, fractional_part = mantissa.partition(".")
    digits = integer_part + fractional_part
    decimal_position = len(integer_part) + exponent
    leading = len(digits) - len(digits.lstrip("0"))
    digits = digits[leading:]
    decimal_position -= leading
    digits = digits.rstrip("0") or "0"
    exponent10 = decimal_position - 1
    if exponent10 >= 21 or exponent10 <= -7:
        significand = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
        return sign + significand + "e" + ("+" if exponent10 >= 0 else "-") + str(abs(exponent10))
    if decimal_position <= 0:
        return sign + "0." + ("0" * (-decimal_position)) + digits
    if decimal_position >= len(digits):
        return sign + digits + ("0" * (decimal_position - len(digits)))
    return sign + digits[:decimal_position] + "." + digits[decimal_position:]


def _jcs_string(value: str) -> str:
    _utf8(value, "JCS string")
    escaped: List[str] = ['"']
    short = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}
    for char in value:
        code = ord(char)
        if char == '"':
            escaped.append('\\"')
        elif char == "\\":
            escaped.append("\\\\")
        elif code in short:
            escaped.append(short[code])
        elif code < 0x20:
            escaped.append("\\u{0:04x}".format(code))
        else:
            escaped.append(char)
    escaped.append('"')
    return "".join(escaped)


def jcs_dumps(value: Any) -> str:
    """Serialize an I-JSON value using RFC 8785 property and number rules.

    Python's shortest-round-trip float representation is adjusted to the
    ECMAScript fixed/scientific notation thresholds used by JCS. Policy input
    validation further limits integers to the exact interoperable safe range.
    """
    if value is None:
        return "null"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is str:
        return _jcs_string(value)
    if type(value) is int:
        if abs(value) > MAX_SAFE_INTEGER:
            raise PolicyV2Error("JCS integer is outside the I-JSON safe-integer range")
        return str(value)
    if type(value) is float:
        return _float_to_jcs(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise PolicyV2Error("JCS object member names must be strings")
            _utf8(key, "JCS object member name")
        ordered = sorted(value, key=lambda item: item.encode("utf-16be"))
        return "{" + ",".join(_jcs_string(key) + ":" + jcs_dumps(value[key]) for key in ordered) + "}"
    raise PolicyV2Error("JCS input contains an unsupported Python value")


def policy_digest(policy_document: Mapping[str, Any]) -> str:
    """Return the semantic digest after validating and normalizing source policy."""
    normalized = validate_policy_document(dict(policy_document))
    canonical = jcs_dumps(normalized).encode("utf-8")
    return hashlib.sha256(POLICY_DOMAIN + canonical).hexdigest()


def load_policy_file(path: Path) -> Tuple[Dict[str, Any], bytes]:
    raw = _read_regular_file(path)
    document = parse_json_bytes(raw)
    normalized = validate_policy_document(document)
    return normalized, raw


def compile_policy_document(document: Any, source_bytes: bytes) -> Dict[str, Any]:
    normalized = validate_policy_document(document)
    if not isinstance(source_bytes, bytes):
        raise PolicyV2Error("source bytes must be provided to compute source_sha256")
    parsed_source = parse_json_bytes(source_bytes)
    if validate_policy_document(parsed_source) != normalized:
        raise PolicyV2Error("source bytes do not represent the policy document being compiled")
    return {
        "schema": COMPILED_POLICY_SCHEMA,
        "schema_version": 2,
        "canonicalization": CANONICALIZATION,
        "compiler_version": COMPILER_VERSION,
        "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "policy_sha256": policy_digest(normalized),
        "policy": normalized,
    }


def compile_policy_file(source_path: Path) -> Dict[str, Any]:
    normalized, raw = load_policy_file(source_path)
    return compile_policy_document(normalized, raw)


def _create_new_file(path: Path, payload: bytes) -> None:
    target = Path(path).expanduser()
    parent = target.parent
    if not parent.is_dir():
        raise PolicyV2Error("output parent directory must already exist")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    created_identity: Optional[Tuple[int, int]] = None
    descriptor: Optional[int] = None
    try:
        descriptor = os.open(str(target), flags, 0o600)
        metadata = os.fstat(descriptor)
        created_identity = (metadata.st_dev, metadata.st_ino)
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
            verified = os.fstat(descriptor)
            if stat.S_IMODE(verified.st_mode) != 0o600:
                raise PolicyV2Error("output permissions could not be restricted to mode 0600")
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = None
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            directory_fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception as exc:
        if descriptor is not None:
            os.close(descriptor)
        if created_identity is not None:
            try:
                current = os.lstat(str(target))
                if (current.st_dev, current.st_ino) == created_identity and stat.S_ISREG(current.st_mode):
                    os.unlink(str(target))
            except OSError:
                pass
        if isinstance(exc, FileExistsError):
            raise PolicyV2Error("output already exists; refusing to overwrite") from exc
        if isinstance(exc, OSError):
            raise PolicyV2Error("cannot safely create compiled output ({0})".format(type(exc).__name__)) from exc
        raise


def write_compiled_policy(source_path: Path, output_path: Path) -> Dict[str, Any]:
    envelope = compile_policy_file(source_path)
    payload = (jcs_dumps(envelope) + "\n").encode("utf-8")
    _create_new_file(output_path, payload)
    return {
        "valid": True,
        "written": str(Path(output_path).expanduser()),
        "policy_sha256": envelope["policy_sha256"],
        "source_sha256": envelope["source_sha256"],
        "compiler_version": COMPILER_VERSION,
        "schema": COMPILED_POLICY_SCHEMA,
    }


def verify_compiled_document(document: Any, expected_digest: str) -> Dict[str, Any]:
    if not isinstance(expected_digest, str) or not _SHA256_RE.fullmatch(expected_digest):
        raise PolicyV2Error("--expected-digest must be a lowercase SHA-256 digest")
    envelope = _exact_keys(
        document,
        ("schema", "schema_version", "canonicalization", "compiler_version", "source_sha256", "policy_sha256", "policy"),
        (),
        "compiled policy",
    )
    if envelope["schema"] != COMPILED_POLICY_SCHEMA or type(envelope["schema_version"]) is not int or envelope["schema_version"] != 2:
        raise PolicyV2Error("unsupported compiled policy schema")
    if envelope["canonicalization"] != CANONICALIZATION:
        raise PolicyV2Error("unsupported compiled policy canonicalization")
    if envelope["compiler_version"] != COMPILER_VERSION:
        raise PolicyV2Error("compiled policy was produced by an unsupported compiler version")
    if not isinstance(envelope["source_sha256"], str) or not _SHA256_RE.fullmatch(envelope["source_sha256"]):
        raise PolicyV2Error("compiled policy source_sha256 is malformed")
    if not isinstance(envelope["policy_sha256"], str) or not _SHA256_RE.fullmatch(envelope["policy_sha256"]):
        raise PolicyV2Error("compiled policy policy_sha256 is malformed")
    normalized = validate_policy_document(envelope["policy"])
    if normalized != envelope["policy"]:
        raise PolicyV2Error("compiled policy content is not in canonical semantic order")
    actual_digest = policy_digest(normalized)
    if not hmac.compare_digest(actual_digest, envelope["policy_sha256"]):
        raise PolicyV2Error("compiled policy semantic digest does not match its content")
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise PolicyV2Error("compiled policy does not match the independently supplied digest")
    return {
        "valid": True,
        "schema": COMPILED_POLICY_SCHEMA,
        "compiler_version": COMPILER_VERSION,
        "policy_id": normalized["policy_id"],
        "revision": normalized["revision"],
        "policy_sha256": actual_digest,
        "source_sha256": envelope["source_sha256"],
        "source_bytes_verified": False,
        "note": "source_sha256 is recorded, but source bytes were not supplied to this verification operation",
    }


def verify_compiled_policy_file(path: Path, expected_digest: str) -> Dict[str, Any]:
    document = read_json_file(path)
    return verify_compiled_document(document, expected_digest)


def _numeric(value: Any) -> bool:
    return type(value) in (int, float) and not (type(value) is float and not math.isfinite(value))


def _typed_equal(left: Any, right: Any) -> bool:
    if type(left) is bool or type(right) is bool:
        return type(left) is bool and type(right) is bool and left is right
    if left is None or right is None:
        return left is None and right is None
    if _numeric(left) and _numeric(right):
        return left == right
    return type(left) is type(right) and left == right


def _runtime_path(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return False
    if any(ord(char) in _CONTROL_CHARS for char in value):
        return False
    segments = value.split("/")
    if any(segment in (".", "..") for segment in segments) or any(segment == "" for segment in segments[1:-1]):
        return False
    return value == "/" or not value.endswith("/")


def _constraint_matches(constraint: Mapping[str, Any], actual: Any) -> bool:
    op = constraint["op"]
    if op == "equals":
        return _typed_equal(actual, constraint["value"])
    if op == "one_of":
        return any(_typed_equal(actual, expected) for expected in constraint["values"])
    if op == "string_prefix":
        return isinstance(actual, str) and actual.startswith(constraint["value"])
    if op == "path_prefix":
        prefix = constraint["value"]
        return _runtime_path(actual) and (actual == prefix or actual.startswith(prefix.rstrip("/") + "/"))
    if op == "int_range":
        if type(actual) is not int:
            return False
        return ("min" not in constraint or actual >= constraint["min"]) and (
            "max" not in constraint or actual <= constraint["max"]
        )
    if op == "number_range":
        if not _numeric(actual):
            return False
        return ("min" not in constraint or actual >= constraint["min"]) and (
            "max" not in constraint or actual <= constraint["max"]
        )
    if op == "max_length":
        return isinstance(actual, str) and len(actual) <= constraint["max"]
    return False


def _arguments_match(constraints: Mapping[str, Any], arguments: Any) -> bool:
    if not isinstance(arguments, dict) or len(arguments) > MAX_ARGUMENTS:
        return False
    if any(not isinstance(key, str) for key in arguments):
        return False
    allowed = set(constraints["allowed_keys"])
    required = set(constraints["required_keys"])
    keys = set(arguments)
    if not keys.issubset(allowed) or not required.issubset(keys):
        return False
    for name, condition in constraints["properties"].items():
        if name in arguments and not _constraint_matches(condition, arguments[name]):
            return False
    return True


def _evaluate_normalized_policy(
    policy: Mapping[str, Any],
    digest: str,
    *,
    principal_id: str,
    server_id: str,
    method: str,
    target: str,
    arguments: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    if not isinstance(principal_id, str) or not isinstance(server_id, str):
        raise PolicyV2Error("principal_id and server_id must be strings")
    if not isinstance(method, str) or method not in _METHODS or not isinstance(target, str):
        raise PolicyV2Error("method or target is invalid")
    if principal_id not in {item["principal_id"] for item in policy["principals"]}:
        return {
            "decision": "deny", "reason": "principal_not_configured", "matched_rule_ids": [],
            "policy_sha256": digest,
        }
    if server_id not in {item["server_id"] for item in policy["servers"]}:
        return {
            "decision": "deny", "reason": "server_not_configured", "matched_rule_ids": [],
            "policy_sha256": digest,
        }
    if arguments is None:
        args: Dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = dict(arguments)
    else:
        raise PolicyV2Error("arguments must be a JSON object")
    # The v2 invocation grammar is scalar-only even for keys without a per-key
    # predicate. Nested JSON values must not silently pass as unconstrained data.
    for key, value in args.items():
        try:
            _label(key, "argument key")
            _scalar(value, "argument value")
        except PolicyV2Error:
            return {
                "decision": "deny", "reason": "no_matching_allow_rule", "matched_rule_ids": [],
                "policy_sha256": digest,
            }
    deny_matches: List[str] = []
    allow_matches: List[Dict[str, Any]] = []
    for rule in policy["rules"]:
        if principal_id not in rule["principal_ids"] or server_id != rule["server_id"]:
            continue
        matched_action = any(
            action["method"] == method
            and action["target"] == target
            and _arguments_match(action["constraints"], args)
            for action in rule["actions"]
        )
        if not matched_action:
            continue
        if rule["effect"] == "deny":
            deny_matches.append(rule["rule_id"])
        else:
            allow_matches.append(rule)
    if deny_matches:
        decision, reason = "deny", "deny_rule_matched"
        matched = sorted(deny_matches)
    elif not allow_matches:
        decision, reason, matched = "deny", "no_matching_allow_rule", []
    elif len(allow_matches) > 1:
        decision, reason = "deny", "ambiguous_allow_rules"
        matched = sorted(rule["rule_id"] for rule in allow_matches)
    else:
        selected = allow_matches[0]
        matched = [selected["rule_id"]]
        if selected["grant"]["approval"] == "required":
            decision, reason = "require_approval", "single_allow_requires_approval"
        else:
            decision, reason = "allow", "single_matching_allow_rule"
    return {
        "decision": decision,
        "reason": reason,
        "matched_rule_ids": matched,
        "policy_sha256": digest,
    }


def evaluate_policy(
    policy_document: Any,
    *,
    principal_id: str,
    server_id: str,
    method: str,
    target: str,
    arguments: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate exact source-policy actions; caller identity must be authenticated elsewhere."""
    policy = validate_policy_document(policy_document)
    return _evaluate_normalized_policy(
        policy,
        policy_digest(policy),
        principal_id=principal_id,
        server_id=server_id,
        method=method,
        target=target,
        arguments=arguments,
    )


def validate_policy_test_suite_document(
    document: Any,
    *,
    expected_policy_sha256: str,
) -> Dict[str, Any]:
    """Validate a closed v2 fixture suite and bind it to one policy digest."""
    if not isinstance(expected_policy_sha256, str) or not _SHA256_RE.fullmatch(expected_policy_sha256):
        raise PolicyV2Error("expected policy digest is malformed")
    suite = _exact_keys(
        document,
        ("schema", "schema_version", "policy_sha256", "tests"),
        (),
        "policy test suite",
    )
    if suite["schema"] != POLICY_TESTS_SCHEMA or type(suite["schema_version"]) is not int or suite["schema_version"] != 2:
        raise PolicyV2Error("unsupported policy test suite schema; expected fvk.policy-tests.v2 version 2")
    digest = suite["policy_sha256"]
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise PolicyV2Error("policy test suite policy_sha256 is malformed")
    if not hmac.compare_digest(digest, expected_policy_sha256):
        raise PolicyV2Error("policy test suite is pinned to a different policy digest")
    tests = _array(suite["tests"], "policy test suite.tests", 1, 2048)
    test_ids = set()
    expected_decisions = {
        "principal_not_configured": "deny",
        "server_not_configured": "deny",
        "deny_rule_matched": "deny",
        "no_matching_allow_rule": "deny",
        "ambiguous_allow_rules": "deny",
        "single_allow_requires_approval": "require_approval",
        "single_matching_allow_rule": "allow",
    }
    for index, test_case in enumerate(tests):
        field = "policy test suite.tests[{0}]".format(index)
        _exact_keys(
            test_case,
            ("test_id", "principal_id", "server_id", "method", "target", "arguments", "expect"),
            (),
            field,
        )
        test_id = _label(test_case["test_id"], field + ".test_id")
        if test_id in test_ids:
            raise PolicyV2Error("policy test suite contains duplicate test IDs")
        test_ids.add(test_id)
        _label(test_case["principal_id"], field + ".principal_id")
        _label(test_case["server_id"], field + ".server_id")
        if not isinstance(test_case["method"], str) or test_case["method"] not in _METHODS:
            raise PolicyV2Error("{0}.method is not supported".format(field))
        _string(test_case["target"], field + ".target", 1, 8192, controls=True)
        arguments = test_case["arguments"]
        if not isinstance(arguments, dict) or len(arguments) > MAX_ARGUMENTS:
            raise PolicyV2Error("{0}.arguments must be a scalar JSON object with at most 64 keys".format(field))
        for key, value in arguments.items():
            _label(key, field + ".arguments key")
            _scalar(value, field + ".arguments." + key)
        expectation = _exact_keys(
            test_case["expect"],
            ("decision", "reason", "matched_rule_ids"),
            (),
            field + ".expect",
        )
        reason = expectation["reason"]
        if not isinstance(reason, str) or reason not in expected_decisions:
            raise PolicyV2Error("{0}.expect.reason is not supported".format(field))
        if expectation["decision"] != expected_decisions[reason]:
            raise PolicyV2Error("{0}.expect decision does not match its reason code".format(field))
        matched_ids = _array(expectation["matched_rule_ids"], field + ".expect.matched_rule_ids", 0, 4096)
        normalized_ids = [_label(item, field + ".expect.matched_rule_ids[]") for item in matched_ids]
        if len(set(normalized_ids)) != len(normalized_ids) or normalized_ids != sorted(normalized_ids):
            raise PolicyV2Error("{0}.expect.matched_rule_ids must be unique and sorted".format(field))
        if reason in ("principal_not_configured", "server_not_configured", "no_matching_allow_rule") and normalized_ids:
            raise PolicyV2Error("{0}.expect.matched_rule_ids must be empty for this reason".format(field))
        if reason == "deny_rule_matched" and len(normalized_ids) < 1:
            raise PolicyV2Error("{0}.expect requires at least one matched deny rule ID".format(field))
        if reason == "ambiguous_allow_rules" and len(normalized_ids) < 2:
            raise PolicyV2Error("{0}.expect requires at least two matched allow rule IDs".format(field))
        if reason in ("single_matching_allow_rule", "single_allow_requires_approval") and len(normalized_ids) != 1:
            raise PolicyV2Error("{0}.expect requires exactly one matched rule ID".format(field))
    return copy.deepcopy(suite)


def run_policy_test_suite(
    policy_document: Any,
    test_suite_document: Any,
) -> Dict[str, Any]:
    """Run digest-bound offline fixtures without I/O or upstream invocation."""
    policy = validate_policy_document(policy_document)
    digest = policy_digest(policy)
    suite = validate_policy_test_suite_document(
        test_suite_document,
        expected_policy_sha256=digest,
    )
    results: List[Dict[str, Any]] = []
    passed = 0
    for test_case in suite["tests"]:
        expected = test_case["expect"]
        actual = _evaluate_normalized_policy(
            policy,
            digest,
            principal_id=test_case["principal_id"],
            server_id=test_case["server_id"],
            method=test_case["method"],
            target=test_case["target"],
            arguments=test_case["arguments"],
        )
        expected_result = {
            "decision": expected["decision"],
            "reason": expected["reason"],
            "matched_rule_ids": expected["matched_rule_ids"],
        }
        actual_result = {
            "decision": actual["decision"],
            "reason": actual["reason"],
            "matched_rule_ids": actual["matched_rule_ids"],
        }
        is_passed = expected_result == actual_result
        if is_passed:
            passed += 1
        results.append({
            "test_id": test_case["test_id"],
            "passed": is_passed,
            "expected": expected_result,
            "actual": actual_result,
        })
    failed = len(results) - passed
    return {
        "schema": POLICY_TEST_RESULTS_SCHEMA,
        "valid": True,
        "success": failed == 0,
        "policy_id": policy["policy_id"],
        "revision": policy["revision"],
        "policy_sha256": digest,
        "test_count": len(results),
        "passed": passed,
        "failed": failed,
        "results": results,
        "arguments_included": False,
        "targets_included": False,
        "execution_performed": False,
    }


def run_policy_test_suite_files(policy_path: Path, suite_path: Path) -> Dict[str, Any]:
    policy, _source_bytes = load_policy_file(policy_path)
    suite = read_json_file(suite_path)
    return run_policy_test_suite(policy, suite)


def explain_policy_v2_file(
    path: Path,
    *,
    principal_id: str,
    server_id: str,
    method: str,
    target: str,
    arguments: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    policy, _raw = load_policy_file(path)
    report = evaluate_policy(
        policy,
        principal_id=principal_id,
        server_id=server_id,
        method=method,
        target=target,
        arguments=arguments,
    )
    return {
        "schema": "fvk.policy-explanation.v2",
        "policy_id": policy["policy_id"],
        "revision": policy["revision"],
        "decision": report["decision"],
        "reason": report["reason"],
        "matched_rule_ids": report["matched_rule_ids"],
        "policy_sha256": report["policy_sha256"],
        "arguments_included": False,
        "authorization_note": "principal_id is a lookup key, not identity proof; authenticate it in the trusted launcher or transport",
        "execution_note": "this command explains policy semantics only; it does not issue a lease or invoke an upstream action",
    }
