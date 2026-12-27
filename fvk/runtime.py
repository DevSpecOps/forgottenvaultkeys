"""
Out-of-Band Secret Runtime Injector (`fvk run`).
Injects secrets from ~/.fvk-vault/<project>/rotated_secrets.env directly into RAM.
"""

import os

# The explicit user command is passed as argv; no shell is invoked.
import subprocess  # nosec B404
import sys
from pathlib import Path


def load_vault_env(project_root: Path) -> dict[str, str]:
    """Parse KEY=\"VALUE\" pairs from the external FVK vault."""
    vault_file = (
        Path.home()
        / ".fvk-vault"
        / project_root.resolve().name
        / "rotated_secrets.env"
    )
    if not vault_file.is_file():
        return {}

    secrets_map: dict[str, str] = {}
    for line in vault_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        secrets_map[key.strip()] = raw_val.strip().strip('"').strip("'")
    return secrets_map


def run_with_vault(command: list[str], project_root: Path) -> int:
    """Execute a subprocess with external vault secrets injected into RAM."""
    if not command:
        print("[ERROR] No command specified. Usage: fvk run -- <command>", file=sys.stderr)
        return 1

    injected = load_vault_env(project_root)
    if not injected:
        print(
            f"[WARN] No vault found for '{project_root.resolve().name}'. "
            "Run `fvk . --remediate` first.",
            file=sys.stderr,
        )
    else:
        print(
            f"[FVK-RUN] Injecting {len(injected)} secret(s) into process RAM "
            "(zero .env files touched on disk)."
        )

    child_env = os.environ.copy()
    child_env.update(injected)

    try:
        result = subprocess.run(command, env=child_env, check=False)  # nosec B603
        return result.returncode
    except FileNotFoundError:
        print(f"[ERROR] Executable not found: {command}", file=sys.stderr)
        return 127
