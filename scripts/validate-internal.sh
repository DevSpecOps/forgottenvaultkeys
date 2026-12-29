#!/usr/bin/env bash
# Full local/internal validation for intermediate ForgottenVaultKeys versions.
# The hosted OS/architecture matrix remains mandatory for X.0.0 major releases.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Keep Python TemporaryDirectory() fixtures on the system temp filesystem.
# The workspace-backed .mycodex/tmp can transiently expose Git objects/refs out of order.
export TMPDIR="${TMPDIR:-/tmp}"

required=(uv ruff mypy bandit actionlint)
for command_name in "${required[@]}"; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    printf 'FAIL: required tool not found: %s\n' "$command_name" >&2
    exit 127
  fi
done

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fvk-internal.XXXXXX")"
export TMP_ROOT
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

printf '\n=== INTERNAL GATE: FULL PYTEST MATRIX ===\n'
for python_version in 3.9 3.11 3.13; do
  printf '\n--- Python %s ---\n' "$python_version"
  uv run --no-project --python "$python_version" --with pytest --with jsonschema python -m pytest -q
done

printf '\n=== INTERNAL GATE: STATIC / SECURITY ===\n'
ruff check fvk tests scripts
mypy fvk
bandit -q -r fvk
python -m compileall -q fvk
actionlint

printf '\n=== INTERNAL GATE: ALL DRAFT 2020-12 SCHEMAS ===\n'
uv run --no-project --python 3.11 --with jsonschema python - <<'PY'
import json
from pathlib import Path
from jsonschema import Draft202012Validator
schemas = sorted(Path("fvk/schemas").glob("*.json"))
for schema_path in schemas:
    document = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(document)
    assert document.get("$schema") == "https://json-schema.org/draft/2020-12/schema", schema_path
print("Validated schema documents:", len(schemas), "Draft 2020-12")
PY

printf '\n=== INTERNAL GATE: SOURCE / WHEEL BUILD ===\n'
mkdir -p "$TMP_ROOT/dist"
uv run --no-project --python 3.9 --with build python -m build --outdir "$TMP_ROOT/dist"
uv run --no-project --python 3.9 --with twine twine check "$TMP_ROOT/dist"/*
uv run --no-project --python 3.9 --with check-wheel-contents check-wheel-contents "$TMP_ROOT/dist"/*.whl

WHEEL="$(find "$TMP_ROOT/dist" -maxdepth 1 -name '*.whl' -print -quit)"
if [[ -z "$WHEEL" ]]; then
  printf 'FAIL: wheel build produced no wheel.\n' >&2
  exit 1
fi

python - "$WHEEL" <<'PY'
from email.parser import Parser
from pathlib import Path
from zipfile import ZipFile
import json
import sys

wheel = Path(sys.argv[1])
with ZipFile(wheel) as archive:
    metadata_name = next(name for name in archive.namelist() if name.endswith(".dist-info/METADATA"))
    metadata = Parser().parsestr(archive.read(metadata_name).decode("utf-8"))
    assert metadata.get("Version") == "1.19.0", metadata.get("Version")
    assert metadata.get("Requires-Python") == ">=3.9", metadata.get("Requires-Python")
    assert not metadata.get_all("Requires-Dist", []), metadata.get_all("Requires-Dist", [])
    assert "fvk/agent_adapter.py" in archive.namelist()
    assert "fvk/agent_guard.py" in archive.namelist()
    assert "fvk/agent_policy.py" in archive.namelist()
    assert "fvk/mcp_proxy.py" in archive.namelist()
    assert "fvk/streamable_http.py" in archive.namelist()
    assert "fvk/credentials.py" in archive.namelist()
    assert "fvk/migration.py" in archive.namelist()
    assert "fvk/remediation.py" in archive.namelist()
    assert "fvk/policy_v2.py" in archive.namelist()
    assert "fvk/policy_trust_v2.py" in archive.namelist()
    assert "fvk/schemas/fvk.policy-trust-manifest.v2.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.policy.v2.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.compiled-policy.v2.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.policy-tests.v2.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.policy-migration-plan.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.remediation-plan.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.upstream-credential-request.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.upstream-credential.v1.schema.json" in archive.namelist()
    assert "fvk/policy_engine.py" in archive.namelist()
    assert "fvk/policy_tooling.py" in archive.namelist()
    assert "fvk/policy_store.py" in archive.namelist()
    assert "fvk/capability_leases.py" in archive.namelist()
    assert "fvk/approval.py" in archive.namelist()
    assert "fvk/action_ledger.py" in archive.namelist()
    assert "fvk/tool_descriptors.py" in archive.namelist()
    assert "fvk/streamable_http.py" in archive.namelist()
    assert "fvk/credentials.py" in archive.namelist()
    assert "fvk/schemas/fvk.tool-descriptor-store.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.tool-descriptor-pins.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.action-ledger-store.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.action-receipt.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.action-checkpoint.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.policy-trust-manifest.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.capability-store.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.capability-registry.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.capability-lease.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.capability-usage.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.capability-clock.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.approval-store.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.approval-request.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.approval-decision.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.agent-guard.profiles.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.policy-tests.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.agent-mcp-policy.event.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.agent-mcp-policy.anchor.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.agent-mcp-policy.checkpoint.v1.schema.json" in archive.namelist()
    assert "fvk/schemas/fvk.agent-mcp-policy.rotation.v1.schema.json" in archive.namelist()
    guard_schema = json.loads(archive.read("fvk/schemas/fvk.agent-guard.event.v1.schema.json"))
    assert "mcp_request" in guard_schema["properties"]["stage"]["enum"]
    assert "mcp_response" in guard_schema["properties"]["stage"]["enum"]
    print("Wheel metadata:", metadata.get("Version"), "Python", metadata.get("Requires-Python"), "runtime dependencies: []")
PY

printf '\n=== INTERNAL GATE: CLEAN WHEEL INSTALLS + SELF-SCAN + ADAPTER SMOKE ===\n'
for python_version in 3.9 3.13; do
  python_tag="${python_version//./}"
  environment="$TMP_ROOT/venv-$python_tag"
  uv venv --python "$python_version" "$environment"
  uv pip install --python "$environment/bin/python" --no-deps "$WHEEL"
  uv pip check --python "$environment/bin/python"
  printf 'Installed-wheel CLI smoke (%s): version\n' "$python_version"
  "$environment/bin/fvk" --version
  printf 'Installed-wheel CLI smoke (%s): mcp-proxy help\n' "$python_version"
  "$environment/bin/fvk" mcp-proxy --help > "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--request-timeout SECONDS' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--max-request-timeout SECONDS' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--trusted-policy-store' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--trusted-policy-sha256' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--require-trusted-policy' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--capability-store' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--capability-lease' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--capability-state-dir' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--agent-uid' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--server-uid' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--approval-store' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--approval-timeout' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--action-ledger-socket' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--tool-descriptor-store' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  grep -q -- '--require-tool-descriptors' "$TMP_ROOT/mcp-proxy-help-$python_tag.txt"
  printf 'Installed-wheel CLI smoke (%s): mcp-http help\n' "$python_version"
  "$environment/bin/fvk" mcp-http --help > "$TMP_ROOT/mcp-http-help-$python_tag.txt"
  for http_option in --trusted-policy-store --trusted-policy-sha256 --capability-store --capability-lease --capability-state-dir --approval-store --action-ledger-socket --tool-descriptor-store --bind --port --allowed-origin --allowed-host --allow-remote-bind --socket-timeout --max-workers --max-body-bytes --tls-certfile --tls-keyfile --downstream-introspection-endpoint --downstream-issuer --downstream-authorization-server --downstream-resource-uri --downstream-introspection-client-id --downstream-introspection-client-secret-file --downstream-subject --downstream-allowed-client-id --downstream-required-scope --upstream-credential-provider --upstream-credential-provider-id --upstream-audience --upstream-required-scope --upstream-token-env --upstream-env; do
    grep -q -- "$http_option" "$TMP_ROOT/mcp-http-help-$python_tag.txt"
  done
  printf 'Installed-wheel CLI smoke (%s): tool-descriptor help\n' "$python_version"
  "$environment/bin/fvk" tool-descriptor --help > "$TMP_ROOT/tool-descriptor-help-$python_tag.txt"
  for descriptor_command in store-init pin revoke review list verify; do
    grep -q "$descriptor_command" "$TMP_ROOT/tool-descriptor-help-$python_tag.txt"
  done
  "$environment/bin/fvk" tool-descriptor store-init --help > "$TMP_ROOT/tool-descriptor-store-init-help-$python_tag.txt"
  grep -q -- '--server-id' "$TMP_ROOT/tool-descriptor-store-init-help-$python_tag.txt"
  grep -q -- '--gateway-uid' "$TMP_ROOT/tool-descriptor-store-init-help-$python_tag.txt"
  grep -q -- '--agent-uid' "$TMP_ROOT/tool-descriptor-store-init-help-$python_tag.txt"
  grep -q -- '--server-uid' "$TMP_ROOT/tool-descriptor-store-init-help-$python_tag.txt"
  "$environment/bin/fvk" tool-descriptor pin --help > "$TMP_ROOT/tool-descriptor-pin-help-$python_tag.txt"
  grep -q -- '--descriptor' "$TMP_ROOT/tool-descriptor-pin-help-$python_tag.txt"
  grep -q -- '--reason' "$TMP_ROOT/tool-descriptor-pin-help-$python_tag.txt"
  "$environment/bin/fvk" tool-descriptor revoke --help > "$TMP_ROOT/tool-descriptor-revoke-help-$python_tag.txt"
  grep -q -- '--tool-name' "$TMP_ROOT/tool-descriptor-revoke-help-$python_tag.txt"
  printf 'Installed-wheel CLI smoke (%s): action-ledger help\n' "$python_version"
  "$environment/bin/fvk" action-ledger --help > "$TMP_ROOT/action-ledger-help-$python_tag.txt"
  for ledger_command in store-init serve verify reconcile; do
    grep -q "$ledger_command" "$TMP_ROOT/action-ledger-help-$python_tag.txt"
  done
  "$environment/bin/fvk" action-ledger store-init --help > "$TMP_ROOT/action-ledger-store-init-help-$python_tag.txt"
  grep -q -- '--gateway-uid' "$TMP_ROOT/action-ledger-store-init-help-$python_tag.txt"
  grep -q -- '--agent-uid' "$TMP_ROOT/action-ledger-store-init-help-$python_tag.txt"
  grep -q -- '--server-uid' "$TMP_ROOT/action-ledger-store-init-help-$python_tag.txt"
  "$environment/bin/fvk" action-ledger reconcile --help > "$TMP_ROOT/action-ledger-reconcile-help-$python_tag.txt"
  grep -q -- '--action-id' "$TMP_ROOT/action-ledger-reconcile-help-$python_tag.txt"
  printf 'Installed-wheel CLI smoke (%s): approval help\n' "$python_version"
  "$environment/bin/fvk" approval --help > "$TMP_ROOT/approval-help-$python_tag.txt"
  "$environment/bin/fvk" approval store-init --help > "$TMP_ROOT/approval-store-init-help-$python_tag.txt"
  grep -q -- '--state-dir' "$TMP_ROOT/approval-store-init-help-$python_tag.txt"
  for approval_command in store-init list approve deny prune; do
    grep -q "$approval_command" "$TMP_ROOT/approval-help-$python_tag.txt"
  done
  printf 'Installed-wheel CLI smoke (%s): capability help\n' "$python_version"
  "$environment/bin/fvk" capability --help > "$TMP_ROOT/capability-help-$python_tag.txt"
  for capability_command in store-init issue attenuate verify revoke; do
    grep -q "$capability_command" "$TMP_ROOT/capability-help-$python_tag.txt"
  done
  printf 'Installed-wheel CLI smoke (%s): migration help\n' "$python_version"
  "$environment/bin/fvk" policy migrate --help > "$TMP_ROOT/policy-migrate-help-$python_tag.txt"
  for migration_option in --from-v1 --dry-run --out --accept-legacy-semantics --json; do
    grep -q -- "$migration_option" "$TMP_ROOT/policy-migrate-help-$python_tag.txt"
  done
  printf 'Installed-wheel CLI smoke (%s): remediation help\n' "$python_version"
  "$environment/bin/fvk" remediate --help > "$TMP_ROOT/remediate-help-$python_tag.txt"
  grep -q 'plan' "$TMP_ROOT/remediate-help-$python_tag.txt"
  "$environment/bin/fvk" remediate plan --help > "$TMP_ROOT/remediate-plan-help-$python_tag.txt"
  for remediation_option in --root --history --json; do
    grep -q -- "$remediation_option" "$TMP_ROOT/remediate-plan-help-$python_tag.txt"
  done
  if [[ "$python_version" == "3.13" ]]; then
    printf 'Installed-wheel policy-v2 CLI smoke (%s)\n' "$python_version"
    "$environment/bin/fvk" policy v2 --help > "$TMP_ROOT/policy-v2-help-$python_tag.txt"
    for v2_command in validate compile verify explain test trust; do
      grep -q "$v2_command" "$TMP_ROOT/policy-v2-help-$python_tag.txt"
    done
    "$environment/bin/python" - <<'PYV2'
import json
import os
import subprocess
import tempfile
from pathlib import Path

from fvk.policy_v2 import policy_digest, read_json_file

policy = {
    "schema": "fvk.policy.v2", "schema_version": 2, "policy_id": "wheel-cli",
    "revision": 1, "defaults": {"effect": "deny"},
    "principals": [{"principal_id": "agent:wheel", "identity": {"kind": "posix_uid", "uid": 2102}}],
    "servers": [{"server_id": "mcp:wheel", "transport": "stdio", "identity": {"kind": "posix_uid", "uid": 2104}}],
    "rules": [{
        "rule_id": "read", "effect": "allow", "principal_ids": ["agent:wheel"],
        "server_id": "mcp:wheel", "actions": [{
            "method": "tools/call", "target": "read_file",
            "constraints": {"allowed_keys": ["path"], "required_keys": ["path"], "properties": {}},
        }],
        "grant": {"max_lease_ttl_seconds": 300, "max_uses": 10, "max_concurrency": 1,
                  "rate_limit": None, "approval": "never", "delegation_max_depth": 0},
    }],
}
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    source = root / "policy.json"
    compiled = root / "compiled.json"
    source.write_text(json.dumps(policy), encoding="utf-8")
    cli = Path(__import__("sys").executable).parent / "fvk"
    validated = subprocess.run([str(cli), "policy", "v2", "validate", str(source), "--json"],
                               check=True, capture_output=True, text=True)
    assert json.loads(validated.stdout)["valid"]
    compiled_result = subprocess.run([str(cli), "policy", "v2", "compile", str(source),
                                      "--out", str(compiled), "--json"],
                                     check=True, capture_output=True, text=True)
    digest = json.loads(compiled_result.stdout)["policy_sha256"]
    verified = subprocess.run([str(cli), "policy", "v2", "verify", str(compiled),
                               "--expected-digest", digest, "--json"],
                              check=True, capture_output=True, text=True)
    assert json.loads(verified.stdout)["valid"]
    compiled_doc = read_json_file(compiled)
    assert compiled_doc["policy_sha256"] == digest == policy_digest(compiled_doc["policy"])
    fixture_path = root / "fixtures.json"
    fixture_suite = {
        "schema": "fvk.policy-tests.v2", "schema_version": 2, "policy_sha256": digest,
        "tests": [{
            "test_id": "read-guide", "principal_id": "agent:wheel", "server_id": "mcp:wheel",
            "method": "tools/call", "target": "read_file", "arguments": {"path": "/workspace/docs/guide.md"},
            "expect": {"decision": "allow", "reason": "single_matching_allow_rule", "matched_rule_ids": ["read"]},
        }],
    }
    fixture_path.write_text(json.dumps(fixture_suite), encoding="utf-8")
    fixture_result = subprocess.run([str(cli), "policy", "v2", "test", str(source), str(fixture_path), "--json"],
                                    check=True, capture_output=True, text=True)
    fixture_report = json.loads(fixture_result.stdout)
    assert fixture_report["success"] and fixture_report["passed"] == 1
    assert fixture_report["execution_performed"] is False
print("Installed-wheel policy-v2 validate/compile/verify/test CLI/API smoke: PASS")

# The operator-owned v2 trust store is immutable, Linux-only, and requires
# both launcher pins. The CLI verify path is exercised with a non-root identity
# fixture while this isolated wheel smoke provisions the dedicated operator UID.
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock
from fvk.scanner import main as fvk_main
from fvk.policy_trust_v2 import load_policy_trust_store_v2

with tempfile.TemporaryDirectory(dir=str(Path.home())) as trust_temp:
    trust_root = Path(trust_temp)
    project = trust_root / "agent-project"
    operator_parent = trust_root / "operator-store"
    project.mkdir(mode=0o700)
    operator_parent.mkdir(mode=0o750)
    source = project / "policy.json"
    compiled = project / "compiled-policy.json"
    source.write_text(json.dumps(policy), encoding="utf-8")
    compile_result = subprocess.run(
        [str(cli), "policy", "v2", "compile", str(source), "--out", str(compiled), "--json"],
        check=True, capture_output=True, text=True,
    )
    policy_pin = json.loads(compile_result.stdout)["policy_sha256"]
    if os.geteuid() == 0:
        owner_uid, operator_gid, runtime_uid, agent_uid = 65534, 65534, 65533, 1
    else:
        owner_uid, operator_gid = os.geteuid(), operator_parent.stat().st_gid
        runtime_uid = 60001 if owner_uid != 60001 and operator_parent.stat().st_uid != 60001 else 60002
        import pwd
        agent_uid = next(
            account.pw_uid for account in pwd.getpwall()
            if account.pw_uid > 0 and account.pw_uid not in {owner_uid, runtime_uid}
            and operator_gid not in os.getgrouplist(account.pw_name, account.pw_gid)
        )
    store = operator_parent / "revision-1"
    installed = subprocess.run(
        [str(cli), "policy", "v2", "trust", "install", "--compiled", str(compiled),
         "--store", str(store), "--root", str(project), "--expected-policy-digest", policy_pin,
         "--agent-uid", str(agent_uid), "--owner-uid", str(owner_uid), "--operator-gid", str(operator_gid), "--json"],
        check=True, capture_output=True, text=True,
    )
    store_pin = json.loads(installed.stdout)["store_sha256"]
    verify_stdout = StringIO()
    try:
        with mock.patch("fvk.policy_trust_v2.os.geteuid", return_value=runtime_uid):
            with redirect_stdout(verify_stdout):
                fvk_main(["policy", "v2", "trust", "verify", "--store", str(store),
                          "--root", str(project), "--expected-policy-digest", policy_pin,
                          "--expected-store-digest", store_pin, "--agent-uid", str(agent_uid), "--json"])
    except SystemExit as exit_error:
        assert exit_error.code == 0, exit_error.code
    verify_report = json.loads(verify_stdout.getvalue())
    assert verify_report["valid"] and verify_report["strict"]
    with mock.patch("fvk.policy_trust_v2.os.geteuid", return_value=runtime_uid):
        loaded, load_report = load_policy_trust_store_v2(store, project, policy_pin, store_pin, agent_uid)
    assert loaded["policy_id"] == policy["policy_id"] and load_report["valid"]
print("Installed-wheel v2 trust-root install/verify/load with independent pins: PASS")
PYV2
  fi
  printf 'Installed-wheel repository self-scan (%s)\n' "$python_version"
  "$environment/bin/fvk" . --sarif "$TMP_ROOT/self-scan-$python_tag.sarif" --quiet
  test -s "$TMP_ROOT/self-scan-$python_tag.sarif"

  "$environment/bin/python" - <<'PY'
import asyncio
import io
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import fvk
from fvk import (
    AgentGuardAdapter,
    ProfilePolicyEngine,
    archive_mcp_policy_log,
    run_stdio_proxy,
    verify_mcp_policy_archive_chain,
    verify_mcp_policy_checkpoint,
    verify_mcp_tool_policy_log,
)
from fvk.agent_policy import record_mcp_tool_policy_decision
from fvk.policy_tooling import explain_policy, test_policy, validate_policy
from fvk.policy_v2 import (
    PolicyV2Error, compile_policy_document, evaluate_policy, jcs_dumps,
    validate_policy_document, verify_compiled_document,
)
from fvk.agent_guard import (
    archive_agent_audit_log,
    verify_agent_audit_checkpoint,
    verify_agent_audit_log,
)

assert fvk.__version__ == "1.19.0", fvk.__version__
from fvk.migration import build_migration_plan
from fvk.remediation import build_remediation_plan
from fvk.config import load_config
from fvk.scanner import scan_directory
from fvk.action_ledger import ActionLedgerClient, ActionLedgerError, verify_action_ledger
assert ActionLedgerClient and ActionLedgerError and verify_action_ledger
from fvk.streamable_http import StreamableHTTPConfig, StreamableHTTPError, serve_streamable_http
from fvk.tool_descriptors import (
    ToolDescriptorError, initialize_tool_descriptor_store, pin_tool_descriptor,
    review_tool_descriptor, revoke_tool_descriptor, tool_descriptor_digest,
    verify_tool_descriptor_pin, verify_tool_descriptor_store,
)
from fvk.streamable_http import StreamableHTTPConfig, StreamableHTTPError, serve_streamable_http
assert StreamableHTTPConfig and StreamableHTTPError and serve_streamable_http
from fvk.credentials import (
    CommandCredentialProvider, OAuthIntrospectionAuthenticator,
    UpstreamCredentialRequest, protected_resource_metadata_uri,
)
assert CommandCredentialProvider and OAuthIntrospectionAuthenticator
assert UpstreamCredentialRequest and protected_resource_metadata_uri
assert ToolDescriptorError and initialize_tool_descriptor_store and pin_tool_descriptor
assert review_tool_descriptor and revoke_tool_descriptor and tool_descriptor_digest
assert verify_tool_descriptor_pin and verify_tool_descriptor_store
assert StreamableHTTPConfig and StreamableHTTPError and serve_streamable_http
from fvk.credentials import (
    CommandCredentialProvider, OAuthIntrospectionAuthenticator,
    UpstreamCredentialRequest, protected_resource_metadata_uri,
)
assert CommandCredentialProvider and OAuthIntrospectionAuthenticator
assert UpstreamCredentialRequest and protected_resource_metadata_uri
for schema_name in (
    "fvk.policy-migration-plan.v1.schema.json",
    "fvk.remediation-plan.v1.schema.json",
    "fvk.upstream-credential-request.v1.schema.json",
    "fvk.upstream-credential.v1.schema.json",
    "fvk.action-ledger-store.v1.schema.json",
    "fvk.action-receipt.v1.schema.json",
    "fvk.action-checkpoint.v1.schema.json",
    "fvk.tool-descriptor-store.v1.schema.json",
    "fvk.tool-descriptor-pins.v1.schema.json",
    "fvk.policy.v2.schema.json",
    "fvk.compiled-policy.v2.schema.json",
    "fvk.policy-tests.v2.schema.json",
    "fvk.policy-trust-manifest.v2.schema.json",
):
    schema_document = json.loads((Path(fvk.__file__).parent / "schemas" / schema_name).read_text(encoding="utf-8"))
    assert schema_document["$schema"].endswith("2020-12" + "/schema")
v2_schema_root = Path(fvk.__file__).parent / "schemas"
for v2_schema_name in ("fvk.policy.v2.schema.json", "fvk.compiled-policy.v2.schema.json"):
    v2_schema = json.loads((v2_schema_root / v2_schema_name).read_text(encoding="utf-8"))
    assert v2_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"

# The installed wheel includes the v2 compiler implementation while v1 metadata
# and all legacy CLI behavior remain unchanged.
source_policy_v2 = {
    "schema": "fvk.policy.v2", "schema_version": 2, "policy_id": "wheel-smoke",
    "revision": 1, "defaults": {"effect": "deny"},
    "principals": [{"principal_id": "agent:wheel", "identity": {"kind": "posix_uid", "uid": 2102}}],
    "servers": [{"server_id": "mcp:wheel", "transport": "stdio", "identity": {"kind": "posix_uid", "uid": 2104}}],
    "rules": [{
        "rule_id": "read", "effect": "allow", "principal_ids": ["agent:wheel"],
        "server_id": "mcp:wheel", "actions": [{
            "method": "tools/call", "target": "read_file",
            "constraints": {"allowed_keys": ["path"], "required_keys": ["path"],
                            "properties": {"path": {"op": "path_prefix", "value": "/workspace/docs"}}},
        }],
        "grant": {"max_lease_ttl_seconds": 300, "max_uses": 10, "max_concurrency": 1,
                  "rate_limit": None, "approval": "never", "delegation_max_depth": 0},
    }],
}
normalized_v2 = validate_policy_document(source_policy_v2)
compiled_v2 = compile_policy_document(source_policy_v2, json.dumps(source_policy_v2).encode("utf-8"))
verified_v2 = verify_compiled_document(compiled_v2, compiled_v2["policy_sha256"])
assert verified_v2["valid"] and not verified_v2["source_bytes_verified"]
assert evaluate_policy(
    normalized_v2, principal_id="agent:wheel", server_id="mcp:wheel",
    method="tools/call", target="read_file", arguments={"path": "/workspace/docs/README.md"},
)["decision"] == "allow"
assert jcs_dumps({"b": 1, "a": 2}) == '{"a":2,"b":1}'

profile_engine = ProfilePolicyEngine({
    "agents": ["wheel-smoke"],
    "allow_tools": ["read_*"],
    "deny_tools": ["read_private_*"],
    "allow_resources": ["file:///workspace/*"],
    "deny_resources": [],
    "allow_prompts": ["review_*"],
    "deny_prompts": [],
})
assert profile_engine.evaluate_agent("wheel-smoke").allowed
assert profile_engine.evaluate_tool("read_file").reason == "profile_allow"
assert profile_engine.evaluate_tool("read_private_key").reason == "profile_denylist"
assert profile_engine.evaluate_tool("delete_file").reason == "profile_not_allowlisted"
profile_schema_path = Path(fvk.__file__).parent / "schemas" / "fvk.agent-guard.profiles.v1.schema.json"
tests_schema_path = Path(fvk.__file__).parent / "schemas" / "fvk.policy-tests.v1.schema.json"
profile_schema = json.loads(profile_schema_path.read_text(encoding="utf-8"))
tests_schema = json.loads(tests_schema_path.read_text(encoding="utf-8"))
assert profile_schema["properties"]["schema"]["const"] == "fvk.agent-guard.profiles.v1"
assert tests_schema["properties"]["schema"]["const"] == "fvk.policy-tests.v1"

# Installed-wheel migration is dry-run-first, non-executable and overwrite-safe.
with tempfile.TemporaryDirectory() as migration_temp:
    migration_root = Path(migration_temp)
    migration_source = migration_root / ".fvk.toml"
    migration_source.write_text(
        '[agent_guard]\nmode = "block"\ndefault_profile = "wheel_migration"\n'
        '[agent_guard.profiles.wheel_migration]\n'
        'agents = ["wheel-smoke"]\nallow_tools = ["read_*", "search_file"]\n'
        'deny_tools = ["delete_*"]\nallow_resources = []\ndeny_resources = []\n'
        'allow_prompts = []\ndeny_prompts = []\n',
        encoding="utf-8",
    )
    migration_plan = build_migration_plan(migration_source)
    assert migration_plan["schema"] == "fvk.policy-migration-plan.v1"
    assert migration_plan["executable"] is False
    assert migration_plan["target"]["status"] == "not_generated"
    assert migration_plan["summary"]["wildcard_candidates_not_expanded"] >= 1
    cli_path = Path(sys.executable).parent / ("fvk.exe" if os.name == "nt" else "fvk")
    cli_dry_run = subprocess.run(
        [str(cli_path), "policy", "migrate", "--from-v1", str(migration_source), "--dry-run", "--json"],
        check=True, capture_output=True, text=True,
    )
    cli_plan = json.loads(cli_dry_run.stdout)
    assert cli_plan["executable"] is False and cli_plan["target"]["status"] == "not_generated"
    migration_output = migration_root / "operator-review.json"
    refused_write = subprocess.run(
        [str(cli_path), "policy", "migrate", "--from-v1", str(migration_source),
         "--out", str(migration_output), "--json"],
        capture_output=True, text=True,
    )
    assert refused_write.returncode == 2 and not migration_output.exists()
    accepted_write = subprocess.run(
        [str(cli_path), "policy", "migrate", "--from-v1", str(migration_source),
         "--out", str(migration_output), "--accept-legacy-semantics", "--json"],
        check=True, capture_output=True, text=True,
    )
    assert json.loads(accepted_write.stdout)["compatibility"]["runtime_compatibility_enabled"] is False
    assert json.loads(migration_output.read_text(encoding="utf-8"))["executable"] is False
    if os.name == "posix":
        assert migration_output.stat().st_mode & 0o777 == 0o600
    original_artifact = migration_output.read_bytes()
    overwrite_attempt = subprocess.run(
        [str(cli_path), "policy", "migrate", "--from-v1", str(migration_source),
         "--out", str(migration_output), "--accept-legacy-semantics", "--json"],
        capture_output=True, text=True,
    )
    assert overwrite_attempt.returncode == 2 and migration_output.read_bytes() == original_artifact

# Installed-wheel remediation emits no candidate value and performs no automation.
with tempfile.TemporaryDirectory() as remediation_temp:
    remediation_root = Path(remediation_temp)
    (remediation_root / ".fvk.toml").write_text('[agent_guard]\nmode = "block"\n', encoding="utf-8")
    exposed_value = "sk-proj-" + ("A" * 40)
    (remediation_root / "settings.py").write_text('API_TOKEN = "' + exposed_value + '"\n', encoding="utf-8")
    remediation_findings = scan_directory(remediation_root, workers=1, config=load_config(remediation_root))
    credential_finding = next(item for item in remediation_findings if item["rule_id"] == "FVK-003")
    remediation_plan = build_remediation_plan(remediation_root, credential_finding["finding_id"])
    remediation_rendered = json.dumps(remediation_plan, sort_keys=True)
    assert remediation_plan["schema"] == "fvk.remediation-plan.v1"
    assert remediation_plan["sensitive_value_included"] is False
    assert remediation_plan["automated_actions_performed"] == []
    assert exposed_value not in remediation_rendered and "snippet" not in remediation_rendered
    assert remediation_plan["finding"]["provider_category"] == "OpenAI"
    remediation_cli = subprocess.run(
        [str(cli_path), "remediate", "plan", credential_finding["finding_id"],
         "--root", str(remediation_root), "--json"],
        check=True, capture_output=True, text=True,
    )
    assert exposed_value not in remediation_cli.stdout
    assert json.loads(remediation_cli.stdout)["sensitive_value_included"] is False
print("Installed-wheel v1-to-v2 migration review + secret-free remediation CLI/API smoke: PASS")

with tempfile.TemporaryDirectory() as policy_temp:
    policy_root = Path(policy_temp)
    (policy_root / ".fvk.toml").write_text(
        '[agent_guard]\nmode = "block"\ndefault_profile = "wheel_policy"\n'
        '[agent_guard.profiles.wheel_policy]\nagents = ["wheel-smoke"]\n'
        'allow_tools = ["read_*"]\ndeny_tools = ["read_private_*"]\n'
        'allow_resources = ["file:///workspace/*"]\ndeny_resources = []\n'
        'allow_prompts = ["review_*"]\ndeny_prompts = []\n',
        encoding="utf-8",
    )
    validation = validate_policy(policy_root)
    assert validation["valid"] and validation["policy"]["schema"] == "fvk.agent-guard.profiles.v1"
    suite_path = policy_root / "policy-tests.json"
    suite_path.write_text(json.dumps({
        "schema": "fvk.policy-tests.v1", "schema_version": 1,
        "tests": [
            {"id": "allow-read", "profile": "wheel_policy", "kind": "tool", "target": "read_file",
             "expect": {"decision": "allow", "reason": "profile_allow", "matched_pattern": "read_*"}},
            {"id": "deny-private", "profile": "wheel_policy", "kind": "tool", "target": "read_private_key",
             "expect": {"decision": "deny", "reason": "profile_denylist", "matched_pattern": "read_private_*"}},
        ],
    }), encoding="utf-8")
    policy_tests = test_policy(policy_root, suite_path)
    assert policy_tests["valid"] and policy_tests["passed"] == 2, policy_tests
    explanation = explain_policy(policy_root, None, "tool", "read_file", agent_id="wheel-smoke")
    assert explanation["decision"] == "allow" and explanation["matched_pattern"] == "read_*"
    cli_path = Path(sys.executable).parent / ("fvk.exe" if os.name == "nt" else "fvk")
    cli_validate = subprocess.run(
        [str(cli_path), "policy", "validate", str(policy_root), "--json"],
        check=True, capture_output=True, text=True,
    )
    assert json.loads(cli_validate.stdout)["valid"]
    cli_test = subprocess.run(
        [str(cli_path), "policy", "test", "--root", str(policy_root), "--tests", str(suite_path), "--json"],
        check=True, capture_output=True, text=True,
    )
    assert json.loads(cli_test.stdout)["passed"] == 2
    cli_explain = subprocess.run(
        [str(cli_path), "policy", "explain", "--root", str(policy_root), "--kind", "tool",
         "--target", "read_file", "--agent", "wheel-smoke", "--json"],
        check=True, capture_output=True, text=True,
    )
    assert json.loads(cli_explain.stdout)["decision"] == "allow"
    from fvk.policy_store import install_policy_store, verify_policy_store
    with tempfile.TemporaryDirectory(dir=str(Path.home())) as trust_temp:
        trust_parent = Path(trust_temp)
        trust_store = trust_parent / "trusted-policy"
        install_report = install_policy_store(policy_root / ".fvk.toml", trust_store, project_root=policy_root)
        verify_report = verify_policy_store(
            trust_store, expected_sha256=install_report["policy_sha256"], project_root=policy_root
        )
        assert verify_report["valid"]
        assert verify_report["policy_sha256"] == install_report["policy_sha256"]
        cli_store = trust_parent / "cli-policy"
        cli_trust_install = subprocess.run(
            [str(cli_path), "policy", "trust", "install", "--source", str(policy_root / ".fvk.toml"),
             "--root", str(policy_root), "--store", str(cli_store), "--json"],
            check=True, capture_output=True, text=True,
        )
        installed = json.loads(cli_trust_install.stdout)
        assert installed["policy_sha256"] == install_report["policy_sha256"]
        cli_trust_verify = subprocess.run(
            [str(cli_path), "policy", "trust", "verify", "--store", str(cli_store),
             "--sha256", install_report["policy_sha256"], "--root", str(policy_root), "--json"],
            check=True, capture_output=True, text=True,
        )
        assert json.loads(cli_trust_verify.stdout)["valid"]
        from fvk.capability_leases import CAPABILITY_LEASE_SCHEMA
        capability_parent = trust_parent / "capability-parent"
        capability_parent.mkdir(mode=0o2750)
        os.chown(capability_parent, os.geteuid(), os.stat(trust_store).st_gid)
        os.chmod(capability_parent, 0o2750)
        capability_store = capability_parent / "capability-store"
        cap_init = subprocess.run(
            [str(cli_path), "capability", "store-init", "--store", str(capability_store),
             "--root", str(policy_root), "--trusted-policy-store", str(trust_store),
             "--trusted-policy-sha256", install_report["policy_sha256"], "--json"],
            check=True, capture_output=True, text=True,
        )
        assert json.loads(cap_init.stdout)["schema"] == "fvk.capability-store.v1"
        agent_uid = os.geteuid() + 2101
        server_uid = os.geteuid() + 2102
        lease_spec = {
            "principal": "wheel-smoke", "agent_uid": agent_uid, "server_uid": server_uid,
            "task_id": "wheel-task", "session_id": "wheel-session", "server_id": "wheel-mcp",
            "ttl_seconds": 300, "max_uses": 5,
            "rate_limit": {"max_calls": 2, "window_seconds": 60},
            "approval": "never",
            "actions": [{
                "method": "tools/call", "target": "read_file",
                "constraints": {"allowed_keys": ["path"], "required_keys": ["path"],
                                "properties": {"path": {"op": "path_prefix", "value": "/workspace/docs"}}},
            }],
        }
        lease_spec_path = trust_parent / "lease.json"
        lease_spec_path.write_text(json.dumps(lease_spec), encoding="utf-8")
        cap_issue = subprocess.run(
            [str(cli_path), "capability", "issue", "--store", str(capability_store),
             "--root", str(policy_root), "--spec", str(lease_spec_path), "--json"],
            check=True, capture_output=True, text=True,
        )
        lease = json.loads(cap_issue.stdout)
        assert lease["schema"] == CAPABILITY_LEASE_SCHEMA
        cap_verify = subprocess.run(
            [str(cli_path), "capability", "verify", "--store", str(capability_store),
             "--root", str(policy_root), "--lease", lease["lease_id"],
             "--policy-sha256", install_report["policy_sha256"], "--principal", "wheel-smoke",
             "--agent-uid", str(agent_uid), "--server-uid", str(server_uid),
             "--task", "wheel-task", "--session", "wheel-session", "--server-id", "wheel-mcp", "--json"],
            check=True, capture_output=True, text=True,
        )
        assert json.loads(cap_verify.stdout)["valid"]
        child_spec = dict(lease_spec)
        child_spec.update({"ttl_seconds": 120, "max_uses": 2,
                           "rate_limit": {"max_calls": 1, "window_seconds": 60}})
        child_spec_path = trust_parent / "child-lease.json"
        child_spec_path.write_text(json.dumps(child_spec), encoding="utf-8")
        child_result = subprocess.run(
            [str(cli_path), "capability", "attenuate", "--store", str(capability_store),
             "--root", str(policy_root), "--parent", lease["lease_id"],
             "--spec", str(child_spec_path), "--json"],
            check=True, capture_output=True, text=True,
        )
        child = json.loads(child_result.stdout)
        assert child["parent_lease_id"] == lease["lease_id"]
        cap_revoke = subprocess.run(
            [str(cli_path), "capability", "revoke", "--store", str(capability_store),
             "--root", str(policy_root), "--lease", lease["lease_id"], "--json"],
            check=True, capture_output=True, text=True,
        )
        assert json.loads(cap_revoke.stdout)["descendants_also_invalid"]
        child_after_revoke = subprocess.run(
            [str(cli_path), "capability", "verify", "--store", str(capability_store),
             "--root", str(policy_root), "--lease", child["lease_id"],
             "--policy-sha256", install_report["policy_sha256"], "--json"],
            capture_output=True, text=True,
        )
        assert child_after_revoke.returncode == 2, child_after_revoke.stdout + child_after_revoke.stderr
print("Installed-wheel Policy-as-Code + Trusted Policy Store install/verify CLI smoke: PASS")
print("Installed-wheel Capability Store init/issue/attenuate/verify/revoke + ancestor revocation CLI smoke: PASS")
print("Installed-wheel Action Receipt Ledger module/schema/CLI surface smoke: PASS")
print("Installed-wheel MCP Tool Descriptor Pin module/schema/CLI surface smoke: PASS")
print("Installed-wheel stateless MCP Streamable HTTP module/CLI surface smoke: PASS")
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    guard = AgentGuardAdapter(project_root=root, agent_id="internal-gate", session_id="smoke")
    guard.enforce("input_context", "internal validation prompt")

    def sync_tool(query="guide"):
        return {"result": query}

    assert guard.guard_tool(sync_tool)() == {"result": "guide"}

    async def async_tool(query):
        return {"result": query}

    assert asyncio.run(guard.guard_tool(async_tool)("record")) == {"result": "record"}

    def sync_stream():
        yield "stream-one"
        yield "stream-two"

    assert list(guard.guard_tool(sync_stream)()) == ["stream-one", "stream-two"]

    async def async_stream():
        yield "async-stream-one"
        yield "async-stream-two"

    async def collect_async_stream():
        return [item async for item in guard.guard_tool(async_stream)()]

    assert asyncio.run(collect_async_stream()) == ["async-stream-one", "async-stream-two"]
    report = verify_agent_audit_log(root)
    assert report["valid"] and report["events"] == 9, report

    tmp_root = Path(os.environ["TMP_ROOT"])
    archive = tmp_root / ("audit-" + str(os.getpid()) + ".jsonl")
    checkpoint = tmp_root / ("audit-" + str(os.getpid()) + ".checkpoint.json")
    rotated = archive_agent_audit_log(root, archive, checkpoint)
    assert rotated["valid"] and rotated["total_events"] == 9, rotated
    assert verify_agent_audit_checkpoint(root, checkpoint, archive)["valid"]
    after_rotation = verify_agent_audit_log(root)
    assert after_rotation["valid"] and after_rotation["events"] == 9, after_rotation
    ledger = archive.read_text(encoding="utf-8")
    for raw_value in (
        "internal validation prompt", "guide", "record", "stream-one", "async-stream-one"
    ):
        assert raw_value not in ledger


with tempfile.TemporaryDirectory() as proxy_temp:
    proxy_root = Path(proxy_temp)
    request = {
        "jsonrpc": "2.0", "id": 71, "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "FVK", "version": "1.19.0"},
            },
            "name": "read_file", "arguments": {"path": "README.md"},
        },
    }
    upstream = (
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " message=json.loads(line)\n"
        " if message.get('method') == 'server/discover':\n"
        "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
        " elif message.get('method') == 'tools/call':\n"
        "  result={'resultType':'complete','content':[{'type':'text','text':'safe'}],'isError':False}\n"
        " else:\n"
        "  result={'resultType':'complete'}\n"
        " if message.get('id') is not None:\n"
        "  print(json.dumps({'jsonrpc':'2.0','id':message['id'],'result':result}),flush=True)\n"
    )
    wire = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
    proxy_output = io.BytesIO()
    proxy_status = run_stdio_proxy(
        [sys.executable, "-c", upstream],
        proxy_root,
        agent_id="wheel-smoke",
        session_id="opaque-wheel-session",
        stdin=io.BytesIO(wire),
        stdout=proxy_output,
        stderr=io.StringIO(),
    )
    assert proxy_status == 0, proxy_status
    proxy_response = json.loads(proxy_output.getvalue().decode("utf-8").splitlines()[0])
    assert proxy_response["id"] == 71
    assert proxy_response["result"]["content"][0]["text"] == "safe"
    policy_report = verify_mcp_tool_policy_log(proxy_root)
    assert policy_report["valid"] and policy_report["allow"] == 1, policy_report

    tmp_root = Path(os.environ["TMP_ROOT"])
    policy_archive = tmp_root / ("mcp-policy-" + str(os.getpid()) + ".jsonl")
    policy_checkpoint = tmp_root / ("mcp-policy-" + str(os.getpid()) + ".checkpoint.json")
    rotated = archive_mcp_policy_log(proxy_root, policy_archive, policy_checkpoint)
    assert rotated["valid"] and rotated["archived_events"] == 1, rotated
    assert verify_mcp_policy_checkpoint(proxy_root, policy_checkpoint, policy_archive)["valid"]
    record_mcp_tool_policy_decision(
        proxy_root, "wheel-smoke", "after-rotation", "default", "read_file", "allow", "profile_allow"
    )
    policy_report = verify_mcp_tool_policy_log(proxy_root)
    assert policy_report["valid"] and policy_report["active_events"] == 1, policy_report
    assert policy_report["total_events"] == 2, policy_report
    chain = verify_mcp_policy_archive_chain(proxy_root, ((policy_archive, policy_checkpoint),))
    assert chain["valid"] and chain["archived_events"] == 1 and chain["total_events"] == 2, chain
    print("Installed-wheel MCP stdio proxy + policy checkpoint/archive/chain smoke: PASS")

# MRTR boundary smoke: scan inputResponses, but preserve requestState as opaque data.
with tempfile.TemporaryDirectory() as mrtr_temp:
    mrtr_root = Path(mrtr_temp)
    secret = secrets.token_urlsafe(32)
    blocked_request = {
        "jsonrpc": "2.0", "id": 91, "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "FVK", "version": "1.19.0"},
            },
            "name": "read_file", "arguments": {},
            "inputResponses": {"elicitation-1": {"api_token": secret}},
        },
    }
    marker = mrtr_root / "upstream-was-not-called.txt"
    blocked_upstream = (
        "import json,os,sys\n"
        "for line in sys.stdin:\n"
        " m=json.loads(line)\n"
        " if m.get('method') == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
        " else:\n"
        "  open(os.environ['FVK_MRTR_MARKER'],'w').write('called')\n"
        "  r={'resultType':'complete','content':[{'type':'text','text':'unsafe forward'}],'isError':False}\n"
        " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
    )
    os.environ["FVK_MRTR_MARKER"] = str(marker)
    blocked_wire = json.dumps(blocked_request, separators=(",", ":")).encode("utf-8") + b"\n"
    blocked_output = io.BytesIO()
    blocked_status = run_stdio_proxy(
        [sys.executable, "-c", blocked_upstream], mrtr_root,
        agent_id="fvk", session_id="smoke",
        stdin=io.BytesIO(blocked_wire), stdout=blocked_output, stderr=io.StringIO(),
    )
    assert blocked_status == 0, blocked_status
    blocked_response = json.loads(blocked_output.getvalue().decode("utf-8").splitlines()[0])
    assert blocked_response["result"]["isError"] is True, blocked_response
    assert not marker.exists(), "secret-bearing inputResponses reached the upstream server"
    audit_raw = (mrtr_root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
    assert secret not in audit_raw

with tempfile.TemporaryDirectory() as state_temp:
    state_root = Path(state_temp)
    state = "opaque server-owned request state " + str(os.getpid()) + " / no content inspection"
    capture = state_root / "request-state.txt"
    state_request = {
        "jsonrpc": "2.0", "id": 92, "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "FVK", "version": "1.19.0"},
            },
            "name": "read_file", "arguments": {}, "requestState": state,
        },
    }
    state_upstream = (
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " m=json.loads(line); method=m.get('method')\n"
        " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
        " else:\n"
        "  state=m['params']['requestState']\n"
        "  open(sys.argv[1],'w',encoding='utf-8').write(state)\n"
        "  r={'resultType':'input_required','requestState':state}\n"
        " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
    )
    state_wire = json.dumps(state_request, separators=(",", ":")).encode("utf-8") + b"\n"
    state_output = io.BytesIO()
    state_status = run_stdio_proxy(
        [sys.executable, "-c", state_upstream, str(capture)], state_root,
        agent_id="fvk", session_id="state",
        stdin=io.BytesIO(state_wire), stdout=state_output, stderr=io.StringIO(),
    )
    assert state_status == 0, state_status
    state_response = json.loads(state_output.getvalue().decode("utf-8").splitlines()[0])
    assert capture.read_text(encoding="utf-8") == state
    assert state_response["result"]["resultType"] == "input_required"
    assert state_response["result"]["requestState"] == state
    state_audit = (state_root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
    assert state not in state_audit, "opaque requestState was inspected or written to the audit ledger"
    print("Installed-wheel MCP MRTR inputResponses / opaque requestState smoke: PASS")

with tempfile.TemporaryDirectory() as content_temp:
    content_root = Path(content_temp)
    common_meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "FVK-wheel-content-smoke", "version": "1.19.0"},
    }
    requests = [
        {"jsonrpc": "2.0", "id": 81, "method": "resources/read",
         "params": {"_meta": common_meta, "uri": "file:///wheel-smoke/readme.txt"}},
        {"jsonrpc": "2.0", "id": 82, "method": "prompts/get",
         "params": {"_meta": common_meta, "name": "wheel_smoke", "arguments": {"language": "python"}}},
    ]
    content_upstream = (
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " m=json.loads(line); method=m.get('method')\n"
        " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
        " elif method == 'resources/read': r={'resultType':'complete','contents':[{'uri':m['params']['uri'],'mimeType':'text/plain','text':'safe resource'}],'ttlMs':30000,'cacheScope':'private'}\n"
        " elif method == 'prompts/get': r={'resultType':'complete','messages':[{'role':'user','content':{'type':'text','text':'safe prompt'}}]}\n"
        " else: r={'resultType':'complete'}\n"
        " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
    )
    content_wire = b"".join(
        (json.dumps(item, separators=(",", ":")).encode("utf-8") + b"\n") for item in requests
    )
    content_output = io.BytesIO()
    content_status = run_stdio_proxy(
        [sys.executable, "-c", content_upstream],
        content_root,
        agent_id="wheel-content-smoke",
        session_id="opaque-wheel-content-session",
        stdin=io.BytesIO(content_wire),
        stdout=content_output,
        stderr=io.StringIO(),
    )
    assert content_status == 0, content_status
    content_responses = [json.loads(line) for line in content_output.getvalue().splitlines()]
    by_id = {item["id"]: item for item in content_responses}
    assert by_id[81]["result"]["contents"][0]["text"] == "safe resource"
    assert by_id[82]["result"]["messages"][0]["content"]["text"] == "safe prompt"
    content_policy = verify_mcp_tool_policy_log(content_root)
    assert content_policy["valid"] and content_policy["allow"] == 2, content_policy
    content_audit = verify_agent_audit_log(content_root)
    assert content_audit["valid"] and content_audit["events"] == 4, content_audit
    content_events = [
        json.loads(line.decode("utf-8"))
        for line in (content_root / ".fvk-cache" / "agent-guard.jsonl").read_bytes().splitlines()
    ]
    content_stages = [event["stage"] for event in content_events]
    assert content_stages.count("mcp_request") == 2, content_stages
    assert content_stages.count("mcp_response") == 2, content_stages
    print("Installed-wheel MCP resources/read + prompts/get request/response smoke: PASS")
print("Installed-wheel sync/async stream + HMAC checkpoint/archive smoke: PASS")
PY
done

printf '\n=== INTERNAL GATE: POLICY / RECEIPT / HTTP MICROBENCHMARK SMOKE ===\n'
uv run --no-project --python 3.11 python scripts/benchmark_v2.py \
  --policy-iterations 1000 --ledger-actions 2 --http-iterations 5 \
  --json "$TMP_ROOT/v2-ops-microbench-smoke.json"
python - "$TMP_ROOT/v2-ops-microbench-smoke.json" <<'PY'
import json
import sys
from pathlib import Path
report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert report["benchmark"] == "forgottenvaultkeys-v2-ops-microbench-v1"
for lane in ("policy", "action_ledger", "http_transport"):
    result = report[lane]
    assert result["samples"] > 0 and result["p50_ms"] >= 0 and result["p95_ms"] >= result["p50_ms"]
    assert result["tracemalloc_peak_bytes"] > 0
print("Policy, action receipt and HTTP transport benchmark smoke: PASS")
PY

printf '\nPASS: complete internal validation gate.\n'
