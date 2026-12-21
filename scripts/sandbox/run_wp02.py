#!/usr/bin/env python3
"""WP-02 bounded synthetic sandbox probe catalog runner.

Requires the Owner triple gate. Does not change the SANDBOX gate.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from engineering_os.infrastructure.runtime.oci.podman_executor import (  # noqa: E402
    OwnerGateError,
    require_owner_execution_gates,
)
from engineering_os.infrastructure.runtime.oci.sandbox_probes import (  # noqa: E402
    CATALOG,
    probe_functional,
)
from engineering_os.infrastructure.runtime.oci.sandbox_runtime import (  # noqa: E402
    disposable_dir,
    image_identity,
    runtime_identity,
)


def implementation_identity() -> dict[str, str]:
    import subprocess

    def git(*args: str) -> str:
        completed = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            capture_output=True, text=True, check=False,
        )
        return (completed.stdout or "").strip()

    return {
        "commit": git("rev-parse", "HEAD"),
        "tree": git("rev-parse", "HEAD^{tree}"),
        "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-02 synthetic sandbox probes")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--allow-phase-b", action="store_true")
    parser.add_argument("--owner-authorize-runtime-execution", action="store_true")
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--tests", default="ALL")
    args = parser.parse_args(argv)
    try:
        require_owner_execution_gates(
            execute=args.execute,
            allow_phase_b=args.allow_phase_b,
            owner_authorize_runtime_execution=args.owner_authorize_runtime_execution,
        )
    except OwnerGateError as exc:
        print(json.dumps({"verdict": "BLOCKED", "reason": str(exc)}, indent=2))
        return 2

    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(evidence_dir, 0o700)
    identity = implementation_identity()
    runtime = runtime_identity()
    images = {
        "alpine": image_identity("bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731"),
        "python": image_identity("4076016aea5420e5c87eb52280edfc527ace1ce31dc1c9288b1cc4ef9a0e8905"),
    }
    (evidence_dir / "runtime-identity.json").write_text(
        json.dumps({"implementation": identity, "runtime": runtime, "images": images}, indent=2) + "\n",
        encoding="utf-8",
    )
    selected = None if args.tests == "ALL" else set(args.tests.split(","))
    results = []
    with disposable_dir("eos-wp02-fixtures-") as fixture_root:
        ctx = {"identity": identity, "runtime": runtime, "fixture_root": fixture_root}
        for test_id, probe in CATALOG:
            if selected is not None and test_id not in selected:
                continue
            record = probe(ctx)
            results.append(record)
            (evidence_dir / f"{test_id}.json").write_text(
                json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            if record.get("verdict") == "FAIL" and test_id in {"P-QUOTA", "P-SSH", "P-GH", "P-PIDIPC"}:
                break
        if selected is None or any(item.startswith("P-FUNC") for item in selected):
            for record in probe_functional(ctx):
                results.append(record)
                (evidence_dir / f"{record['test_id']}.json").write_text(
                    json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8",
                )
    summary = {
        "schema": "eos.sandbox.evidence.v2",
        "sandbox_gate": "NOT_TESTED",
        "implementation": identity,
        "runtime": runtime,
        "results": [{"test_id": item["test_id"], "verdict": item["verdict"]} for item in results],
    }
    (evidence_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if any(item["verdict"] == "FAIL" for item in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
