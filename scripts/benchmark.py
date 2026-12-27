"""Reproducible, dependency-free Precision/Recall/latency benchmark for FVK.

This is a deterministic synthetic benchmark, not a claim of production corpus accuracy.
Run: python scripts/benchmark.py --samples 500 --seed 42 --runs 3 --json benchmark.json
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import string
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from fvk.scanner import scan_directory  # noqa: E402 - repository root is added for direct script execution.

ALPHABET = string.ascii_letters + string.digits
PREFIXES = ("ghp_", "github_pat_", "sk-proj-", "xoxb-", "npm_", "glpat-")


def _random_secret(rng: random.Random, length: int) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))


def _write_dataset(root: Path, samples: int, seed: int) -> Dict[str, bool]:
    rng = random.Random(seed)
    labels: Dict[str, bool] = {}
    positives = samples // 2
    negatives = samples - positives

    for index in range(positives):
        category = index % 4
        if category == 0:
            token = _random_secret(rng, 12)
            positive = 'DATABASE_DSN = "{0}"\n'.format(token)
        elif category == 1:
            prefix = PREFIXES[(index // 4) % len(PREFIXES)]
            token = prefix + _random_secret(rng, 32)
            positive = 'VALUE = "{0}"\n'.format(token)
        elif category == 2:
            token = _random_secret(rng, 40)
            positive = 'CREDENTIAL = "{0}"\n'.format(token)
        else:
            token = "AKIA" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16))
            positive = 'AWS_ACCESS_KEY_ID = "{0}"\n'.format(token)
        path = root / "positive" / "candidate-{0:05d}.py".format(index)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(positive)
        labels[path.relative_to(root).as_posix()] = True

    natural_text = (
        "The configuration parser reads the deployment manifest and validates all entries. "
        "This sentence deliberately uses common words and ordinary documentation language."
    )
    for index in range(negatives):
        category = index % 4
        if category == 0:
            content = 'MESSAGE = "{0}"\n'.format(natural_text)
            suffix = ".py"
            directory = "negative"
        elif category == 1:
            content = 'BUILD_ID = "{0}"\n'.format("550e8400-e29b-41d4-a716-446655440000")
            suffix = ".py"
            directory = "negative"
        elif category == 2:
            digest = "sha256:" + _random_secret(rng, 56).lower()
            content = 'SOURCE_DIGEST = "{0}"\n'.format(digest)
            suffix = ".py"
            directory = "negative"
        else:
            integrity = "sha512-" + "A" * 44
            content = '{"integrity": "' + integrity + '"}\n'
            suffix = ".json"
            directory = "locks"
        path = root / directory / "negative-{0:05d}{1}".format(index, suffix)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
        labels[path.relative_to(root).as_posix()] = False

    svg_path = root / "assets" / "vector.svg"
    svg_path.parent.mkdir(parents=True, exist_ok=True)
    with svg_path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write('<svg><path d="M0 0 L1024 512 Z" /></svg>\n')
    labels[svg_path.relative_to(root).as_posix()] = False
    return labels


def run_benchmark(samples: int, seed: int, runs: int, workers: int) -> dict:
    if samples < 20:
        raise ValueError("samples must be at least 20")
    if runs < 1:
        raise ValueError("runs must be at least 1")
    with tempfile.TemporaryDirectory(prefix="fvk-benchmark-") as temporary_dir:
        root = Path(temporary_dir)
        labels = _write_dataset(root, samples, seed)
        timings: List[float] = []
        findings = []
        for _ in range(runs):
            started = time.perf_counter()
            findings = scan_directory(root, workers=workers)
            timings.append((time.perf_counter() - started) * 1000.0)

        predicted = {Path(item["file"]).resolve().relative_to(root.resolve()).as_posix() for item in findings}
        true_positive = sum(1 for name, expected in labels.items() if expected and name in predicted)
        false_positive = sum(1 for name, expected in labels.items() if not expected and name in predicted)
        false_negative = sum(1 for name, expected in labels.items() if expected and name not in predicted)
        true_negative = sum(1 for name, expected in labels.items() if not expected and name not in predicted)
        precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 1.0
        recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 1.0
        median_ms = statistics.median(timings)
        return {
            "benchmark": "forgottenvaultkeys-synthetic-v1",
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "seed": seed,
            "samples_requested": samples,
            "labelled_files": len(labels),
            "positive_files": sum(labels.values()),
            "negative_files": sum(1 for label in labels.values() if not label),
            "workers": workers,
            "runs": runs,
            "median_latency_ms": round(median_ms, 3),
            "files_per_second": round(len(labels) / (median_ms / 1000.0), 2) if median_ms else None,
            "true_positive": true_positive,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "true_negative": true_negative,
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "accuracy": round((true_positive + true_negative) / len(labels), 6),
            "note": "Synthetic labelled fixtures; results are reproducible for the same seed and environment, not representative of all production repositories.",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a reproducible synthetic FVK precision/recall benchmark.")
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--json", type=Path, help="Optional path for the full JSON report")
    args = parser.parse_args()
    result = run_benchmark(args.samples, args.seed, args.runs, args.workers)
    print("ForgottenVaultKeys synthetic benchmark")
    print("Precision: {0:.2%} | Recall: {1:.2%} | Median latency: {2} ms | Throughput: {3} files/s".format(
        result["precision"], result["recall"], result["median_latency_ms"], result["files_per_second"]
    ))
    print("TP={true_positive} FP={false_positive} FN={false_negative} TN={true_negative} (seed={seed})".format(**result))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        with args.json.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("JSON report: {0}".format(args.json))
    print(result["note"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
