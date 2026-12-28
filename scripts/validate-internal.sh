#!/usr/bin/env bash
# Full local/internal validation for intermediate ForgottenVaultKeys versions.
# The hosted OS/architecture matrix remains mandatory for X.0.0 major releases.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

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
  uv run --no-project --python "$python_version" --with pytest python -m pytest -q
done

printf '\n=== INTERNAL GATE: STATIC / SECURITY ===\n'
ruff check fvk tests scripts
mypy fvk
bandit -q -r fvk
python -m compileall -q fvk
actionlint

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
import sys

wheel = Path(sys.argv[1])
with ZipFile(wheel) as archive:
    metadata_name = next(name for name in archive.namelist() if name.endswith(".dist-info/METADATA"))
    metadata = Parser().parsestr(archive.read(metadata_name).decode("utf-8"))
    assert metadata.get("Requires-Python") == ">=3.9", metadata.get("Requires-Python")
    assert not metadata.get_all("Requires-Dist", []), metadata.get_all("Requires-Dist", [])
    assert "fvk/agent_adapter.py" in archive.namelist()
    assert "fvk/agent_guard.py" in archive.namelist()
    print("Wheel metadata:", metadata.get("Version"), "Python", metadata.get("Requires-Python"), "runtime dependencies: []")
PY

printf '\n=== INTERNAL GATE: CLEAN WHEEL INSTALLS + SELF-SCAN + ADAPTER SMOKE ===\n'
for python_version in 3.9 3.13; do
  python_tag="${python_version//./}"
  environment="$TMP_ROOT/venv-$python_tag"
  uv venv --python "$python_version" "$environment"
  uv pip install --python "$environment/bin/python" --no-deps "$WHEEL"
  uv pip check --python "$environment/bin/python"
  "$environment/bin/fvk" --version
  "$environment/bin/fvk" . --sarif "$TMP_ROOT/self-scan-$python_tag.sarif" --quiet
  test -s "$TMP_ROOT/self-scan-$python_tag.sarif"

  "$environment/bin/python" - <<'PY'
import asyncio
import os
import tempfile
from pathlib import Path

import fvk
from fvk import AgentGuardAdapter
from fvk.agent_guard import (
    archive_agent_audit_log,
    verify_agent_audit_checkpoint,
    verify_agent_audit_log,
)

assert fvk.__version__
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
print("Installed-wheel sync/async stream + HMAC checkpoint/archive smoke: PASS")
PY
done

printf '\nPASS: complete internal validation gate.\n'
