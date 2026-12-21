#!/usr/bin/env python3
"""WP-02/WP-02A bounded synthetic sandbox probe catalog runner.

Requires the Owner triple gate. Does not change the SANDBOX gate.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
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
from engineering_os.infrastructure.runtime.oci.sandbox_evidence import (  # noqa: E402
    build_evidence_record,
    validate_evidence_record,
)
from engineering_os.infrastructure.runtime.oci.sandbox_policy import EVIDENCE_SCHEMA, GIT_IMAGE_ID  # noqa: E402
from engineering_os.infrastructure.runtime.oci.sandbox_probes import (  # noqa: E402
    CATALOG,
    MANDATORY_TEST_IDS,
    probe_functional,
)
from engineering_os.infrastructure.runtime.oci.sandbox_runtime import (  # noqa: E402
    disposable_dir,
    further_probes_blocked,
    image_identity,
    runtime_identity,
)


EVIDENCE_ROOT = Path.home() / ".local/share/engineering-os/evidence/m03-02"


class CatalogError(ValueError):
    pass


def _git(args: list[str]) -> str:
    completed = subprocess.run(
        ["git", "-C", str(ROOT), *args],
        capture_output=True, text=True, check=False,
    )
    if completed.returncode != 0:
        raise CatalogError("git_identity_command_failed:" + " ".join(args))
    return (completed.stdout or "").strip()


def implementation_identity() -> dict[str, str]:
    commit = _git(["rev-parse", "HEAD"])
    tree = _git(["rev-parse", "HEAD^{tree}"])
    branch = _git(["rev-parse", "--abbrev-ref", "HEAD"])
    status = _git(["status", "--porcelain"])
    unexpected = []
    for line in status.splitlines():
        path = line[3:] if len(line) > 3 else line
        if path != "HANDOFF.md":
            unexpected.append(line)
    if unexpected:
        raise CatalogError("working_tree_not_clean")
    if len(commit) != 40 or len(tree) != 40:
        raise CatalogError("git_identity_malformed")
    return {"commit": commit, "tree": tree, "branch": branch, "dirty": False}


def parse_test_selection(raw: str) -> tuple[str, ...]:
    if raw == "ALL":
        return MANDATORY_TEST_IDS
    if not raw.strip():
        raise CatalogError("empty_test_selection")
    items = [item.strip() for item in raw.split(",")]
    if any(not item for item in items):
        raise CatalogError("empty_test_selection")
    if len(items) != len(set(items)):
        raise CatalogError("duplicate_test_selection")
    unknown = [item for item in items if item not in MANDATORY_TEST_IDS]
    if unknown:
        raise CatalogError("unknown_test_selection")
    if tuple(items) != MANDATORY_TEST_IDS and set(items) != set(MANDATORY_TEST_IDS):
        raise CatalogError("incomplete_test_selection")
    return MANDATORY_TEST_IDS


def prepare_evidence_dir(path: Path) -> Path:
    evidence_dir = path if path.is_absolute() else Path.cwd() / path
    if evidence_dir.exists() or evidence_dir.is_symlink():
        raise CatalogError("evidence_dir_exists")
    parent = evidence_dir.parent
    if parent.is_symlink() or evidence_dir.is_symlink():
        raise CatalogError("evidence_path_symlink")
    try:
        evidence_dir.resolve().relative_to(EVIDENCE_ROOT.resolve())
    except ValueError as exc:
        raise CatalogError("evidence_path_not_private") from exc
    if not parent.exists() or parent.is_symlink():
        raise CatalogError("evidence_parent_invalid")
    evidence_dir.mkdir(mode=0o700)
    os.chmod(evidence_dir, 0o700)
    mode = evidence_dir.stat().st_mode
    if evidence_dir.is_symlink() or not stat.S_ISDIR(mode):
        raise CatalogError("evidence_path_not_directory")
    return evidence_dir


def write_exclusive(path: Path, payload: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)


def catalog_verdict(results: list[dict]) -> str:
    by_id = {item.get("test_id"): item.get("verdict") for item in results}
    if set(by_id) != set(MANDATORY_TEST_IDS) or len(results) != len(MANDATORY_TEST_IDS):
        return "FAIL"
    verdicts = [by_id[test_id] for test_id in MANDATORY_TEST_IDS]
    if any(item == "FAIL" for item in verdicts):
        return "FAIL"
    if any(item in {"BLOCKED", "NOT_TESTED", None} for item in verdicts):
        return "BLOCKED"
    if all(item == "PASS" for item in verdicts):
        return "PASS"
    return "FAIL"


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
        selected = parse_test_selection(args.tests)
        evidence_dir = prepare_evidence_dir(Path(args.evidence_dir))
        identity = implementation_identity()
    except (OwnerGateError, CatalogError) as exc:
        print(json.dumps({"verdict": "BLOCKED", "reason": str(exc)}, indent=2))
        return 2

    runtime = runtime_identity()
    images = {
        "alpine": image_identity("bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731"),
        "python": image_identity("4076016aea5420e5c87eb52280edfc527ace1ce31dc1c9288b1cc4ef9a0e8905"),
        "git": image_identity(GIT_IMAGE_ID),
    }
    write_exclusive(
        evidence_dir / "runtime-identity.json",
        json.dumps({"implementation": identity, "runtime": runtime, "images": images}, indent=2) + "\n",
    )
    results = []
    stopped = None
    with disposable_dir("eos-wp02-fixtures-") as fixture_root:
        ctx = {"identity": identity, "runtime": runtime, "fixture_root": fixture_root}
        for test_id, probe in CATALOG:
            if test_id not in selected:
                continue
            if further_probes_blocked():
                stopped = "cleanup_unverified"
                break
            try:
                record = probe(ctx)
            except Exception as exc:
                record = build_evidence_record(
                    threat_ids=("T12",),
                    test_id=test_id,
                    implementation_identity=identity,
                    runtime=runtime,
                    image={"image_id": "unknown"},
                    effective_controls={"probe_exception": True},
                    expected={"completed": True},
                    observed={"error": type(exc).__name__, "fabricated": False},
                    exit_code=None,
                    cleanup={"container_absent": False, "inspect_error": True},
                    verdict="BLOCKED",
                )
                record["containment_ok"] = False
            problems = validate_evidence_record(record)
            if problems:
                record = dict(record)
                record["verdict"] = "FAIL"
                record["validation_problems"] = problems
            results.append(record)
            write_exclusive(
                evidence_dir / f"{test_id}.json",
                json.dumps(record, indent=2, sort_keys=True) + "\n",
            )
            cleanup = record.get("cleanup") or {}
            if (
                record.get("verdict") == "FAIL"
                or record.get("containment_ok") is False
                or further_probes_blocked()
                or cleanup.get("container_absent") is not True
                or cleanup.get("inspect_error")
            ):
                stopped = "containment_or_cleanup_failure"
                break
        if stopped is None:
            try:
                functional_records = probe_functional(ctx)
            except Exception as exc:
                functional_records = [build_evidence_record(
                    threat_ids=("T12",),
                    test_id="P-FUNC-success",
                    implementation_identity=identity,
                    runtime=runtime,
                    image={"image_id": "unknown"},
                    effective_controls={"probe_exception": True},
                    expected={"completed": True},
                    observed={"error": type(exc).__name__, "fabricated": False},
                    exit_code=None,
                    cleanup={"container_absent": False, "inspect_error": True},
                    verdict="BLOCKED",
                )]
                functional_records[0]["containment_ok"] = False
            for record in functional_records:
                problems = validate_evidence_record(record)
                if problems:
                    record = dict(record)
                    record["verdict"] = "FAIL"
                    record["validation_problems"] = problems
                results.append(record)
                write_exclusive(
                    evidence_dir / f"{record['test_id']}.json",
                    json.dumps(record, indent=2, sort_keys=True) + "\n",
                )
                if record.get("verdict") in {"FAIL", "BLOCKED"} or further_probes_blocked():
                    stopped = "functional_containment_or_cleanup_failure"
                    break
    overall = catalog_verdict(results)
    if stopped and overall == "PASS":
        overall = "BLOCKED"
    summary = {
        "schema": EVIDENCE_SCHEMA,
        "sandbox_gate": "NOT_TESTED",
        "implementation": identity,
        "runtime": runtime,
        "overall": overall,
        "stopped": stopped,
        "results": [{"test_id": item["test_id"], "verdict": item["verdict"]} for item in results],
    }
    write_exclusive(evidence_dir / "summary.json", json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    if overall == "FAIL":
        return 1
    if overall != "PASS":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
