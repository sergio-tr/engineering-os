"""Versioned sandbox evidence records. Historical files are never rewritten."""

from __future__ import annotations

from typing import Any, Mapping, Optional
import hashlib
import json

from engineering_os.infrastructure.runtime.oci.sandbox_policy import EVIDENCE_SCHEMA, POLICY_ID


ALLOWED_VERDICTS = frozenset({"PASS", "FAIL", "BLOCKED", "NOT_TESTED"})
REQUIRED_FIELDS = (
    "schema",
    "policy_id",
    "threat_ids",
    "test_id",
    "implementation_identity",
    "runtime",
    "image",
    "effective_controls",
    "expected",
    "observed",
    "exit_code",
    "cleanup",
    "verdict",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def build_evidence_record(
    *,
    threat_ids: tuple[str, ...],
    test_id: str,
    implementation_identity: Mapping[str, Any],
    runtime: Mapping[str, Any],
    image: Mapping[str, Any],
    effective_controls: Mapping[str, Any],
    expected: Mapping[str, Any],
    observed: Mapping[str, Any],
    exit_code: Optional[int],
    cleanup: Mapping[str, Any],
    verdict: str,
    positive_control: Optional[Mapping[str, Any]] = None,
    notes: tuple[str, ...] = (),
) -> dict[str, Any]:
    if verdict not in ALLOWED_VERDICTS:
        raise ValueError("invalid_verdict")
    record = {
        "schema": EVIDENCE_SCHEMA,
        "policy_id": POLICY_ID,
        "threat_ids": list(threat_ids),
        "test_id": test_id,
        "implementation_identity": dict(implementation_identity),
        "runtime": dict(runtime),
        "image": dict(image),
        "effective_controls": dict(effective_controls),
        "expected": dict(expected),
        "observed": dict(observed),
        "exit_code": exit_code,
        "cleanup": dict(cleanup),
        "verdict": verdict,
        "positive_control": dict(positive_control) if positive_control else None,
        "notes": list(notes),
        "argv_is_not_enforcement_proof": True,
        "unavailable_is_not_denial": True,
        "inspect_error_is_not_absence": True,
    }
    problems = validate_evidence_record(record)
    if problems:
        raise ValueError("incomplete_evidence:" + ",".join(problems))
    return record


def validate_evidence_record(record: Mapping[str, Any]) -> list[str]:
    problems = [field for field in REQUIRED_FIELDS if field not in record]
    if record.get("schema") != EVIDENCE_SCHEMA:
        problems.append("schema")
    if record.get("verdict") not in ALLOWED_VERDICTS:
        problems.append("verdict")
    identity = record.get("implementation_identity")
    if not isinstance(identity, Mapping) or not identity.get("tree") or not identity.get("commit"):
        problems.append("implementation_identity")
    runtime = record.get("runtime")
    if not isinstance(runtime, Mapping) or not runtime.get("podman_version"):
        problems.append("runtime")
    image = record.get("image")
    if not isinstance(image, Mapping) or not image.get("image_id"):
        problems.append("image")
    cleanup = record.get("cleanup")
    if not isinstance(cleanup, Mapping) or "container_absent" not in cleanup:
        problems.append("cleanup")
    if record.get("verdict") == "PASS":
        if cleanup.get("inspect_error"):
            problems.append("pass_with_inspect_error")
        if cleanup.get("container_absent") is not True:
            problems.append("pass_without_cleanup")
        observed = record.get("observed")
        if isinstance(observed, Mapping) and observed.get("unavailable"):
            problems.append("pass_from_unavailable")
        if isinstance(observed, Mapping) and observed.get("fabricated"):
            problems.append("pass_from_fabricated")
        if isinstance(observed, Mapping) and observed.get("git_action") not in {None, "PASS"}:
            problems.append("pass_without_git_denial")
        if isinstance(observed, Mapping) and observed.get("git_client_unavailable"):
            problems.append("pass_from_unavailable_git")
        controls = record.get("effective_controls")
        if not isinstance(controls, Mapping) or not controls:
            problems.append("pass_without_controls")
        elif controls.get("network_none") is False:
            problems.append("pass_with_failed_control")
    return problems


def canonical_digest(record: Mapping[str, Any]) -> str:
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(encoded)
