#!/usr/bin/env python3
"""Diffo C3/A end-to-end Lean-to-Go golden-vector parity & live mutation negative-control test."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_LEAN_BLOCK_COMMENT_RE = re.compile(r"/-.*?-/", re.DOTALL)
_LEAN_LINE_COMMENT_RE = re.compile(r"--[^\n]*")


def _strip_lean_comments(src: str) -> str:
    return _LEAN_LINE_COMMENT_RE.sub("", _LEAN_BLOCK_COMMENT_RE.sub("", src))


def _go_test_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["GOPROXY"] = "off"
    env["GOWORK"] = "off"
    env["GOTOOLCHAIN"] = "local"
    if extra:
        env.update(extra)
    return env


def _can_run_live_go_harness() -> bool:
    return (
        shutil.which("go") is not None
        and (REPO_ROOT / "harness" / "golden_vectors_parity_test.go").is_file()
        and (REPO_ROOT / "third_party" / "containerd").is_dir()
    )


def _verify_lean_vs_go_reference(lean_doc: dict, go_out: dict) -> list[str]:
    """Verify Lean 4.37.0 golden_vectors.json binding & per-suite parity against Go containerd v2.4.4 reference."""
    errors: list[str] = []
    vectors = lean_doc.get("vectors", [])
    if len(vectors) != int(lean_doc.get("total_vectors", -1)):
        errors.append("total_vectors_count_mismatch")
    if int(go_out.get("total_vectors", -1)) != len(vectors):
        errors.append("go_out_total_vectors_mismatch")
    if int(go_out.get("agreed_vectors", -1)) != len(vectors):
        errors.append("go_out_agreed_vectors_mismatch")
    if float(go_out.get("agreement_rate", 0.0)) != 1.0:
        errors.append("go_out_agreement_rate_drift")
    if float(go_out.get("pearson_r", 0.0)) != 1.0:
        errors.append("go_out_pearson_r_drift")
    if not bool(go_out.get("integer_gate_20agr_ge_17tot", False)):
        errors.append("go_out_integer_gate_failed")

    per_suite_counts: dict[str, dict[str, int]] = {}
    accept_count = 0
    reject_count = 0
    for vec in vectors:
        bid = str(vec["bug_id"])
        bit = vec.get("lean_bit")
        if bit not in (0, 1):
            errors.append(f"invalid_lean_bit:{vec.get('id')}")
            continue
        bucket = per_suite_counts.setdefault(bid, {"total": 0, "accept": 0, "reject": 0})
        bucket["total"] += 1
        if bit == 1:
            bucket["accept"] += 1
            accept_count += 1
        else:
            bucket["reject"] += 1
            reject_count += 1

    if accept_count == 0 or reject_count == 0:
        errors.append("missing_accept_or_reject_polarity")
    go_suites = go_out.get("per_suite", {})
    if set(per_suite_counts.keys()) != set(go_suites.keys()):
        errors.append("per_suite_key_mismatch")
    for bid, g_stats in go_suites.items():
        obs = per_suite_counts.get(bid, {})
        if (
            obs.get("total") != g_stats.get("total")
            or g_stats.get("agreed") != g_stats.get("total")
            or obs.get("accept", 0) == 0
            or obs.get("reject", 0) == 0
        ):
            errors.append(f"per_suite_drift:{bid}")
    return errors


def test_diffo_lean_model_vs_go_reference_golden_vectors(tmp_path: Path) -> None:
    """Verify 176/176 Lean golden vectors across 13 suites & execute live Go containerd v2.4.4 reference."""
    golden_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    go_report_path = REPO_ROOT / "artifacts" / "go_parity_report.json"
    reintro_path = REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json"
    verify_axioms_path = REPO_ROOT / "lean" / "VerifyAxioms.lean"
    assert golden_path.is_file() and go_report_path.is_file() and reintro_path.is_file()
    assert verify_axioms_path.is_file()

    lean_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    go_out = json.loads(go_report_path.read_text(encoding="utf-8"))
    reintro = json.loads(reintro_path.read_text(encoding="utf-8"))

    assert _verify_lean_vs_go_reference(lean_doc, go_out) == []
    assert go_out["ok"] is True
    assert go_out["total_vectors"] == 176
    assert reintro["passed"] is True
    assert len(reintro["cases"]) == 13
    assert all(case["verdict"] == "PASS_BUG_CAUGHT" for case in reintro["cases"])

    axioms_code = _strip_lean_comments(verify_axioms_path.read_text(encoding="utf-8"))
    assert "sorry" not in axioms_code and "native_decide" not in axioms_code

    if _can_run_live_go_harness():
        report_1a = tmp_path / "live_go_parity_1a.json"
        proc = subprocess.run(
            ["go", "test", "-count=1", "-run", "^TestLayer1A_GoldenVectorsParity$", "."],
            cwd=str(REPO_ROOT / "harness"),
            env=_go_test_env({"CONTAINERD_PARITY_REPORT_1A": str(report_1a)}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        assert proc.returncode == 0, f"Live Go Layer-1A parity failed:\n{proc.stdout}\n{proc.stderr}"
        live_1a = json.loads(report_1a.read_text(encoding="utf-8"))
        rows = live_1a.get("rows", [])
        assert len(rows) == 138
        assert all(bool(r.get("agreed")) for r in rows)
        assert sum(1 for r in rows if r.get("go_bit") == 1) > 0
        assert sum(1 for r in rows if r.get("go_bit") == 0) > 0


def test_diffo_planted_mutation_negative_control_must_fail(tmp_path: Path) -> None:
    """Mutation negative control: tampering a Lean golden vector MUST fail structural & live Go checks."""
    golden_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    go_report_path = REPO_ROOT / "artifacts" / "go_parity_report.json"
    lean_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    go_out = json.loads(go_report_path.read_text(encoding="utf-8"))

    # Planted mutant 1: corrupt lean_bit & drop a vector from H1.
    mutant_doc = copy.deepcopy(lean_doc)
    mutant_doc["vectors"][0]["lean_bit"] = 99
    mutant_doc["vectors"].pop()
    errs = _verify_lean_vs_go_reference(mutant_doc, go_out)

    drift_detected = (
        "total_vectors_count_mismatch" in errs
        and "go_out_total_vectors_mismatch" in errs
        and any(e.startswith("invalid_lean_bit:") for e in errs)
    )
    assert drift_detected is True, f"Planted golden-vector mutant must_fail parity check: {errs}"

    # Planted mutant 2 (live Go): flip lean_bit on a Layer-1A vector and prove live containerd Go harness catches it.
    if _can_run_live_go_harness():
        live_mutant = copy.deepcopy(lean_doc)
        target_vec = next(v for v in live_mutant["vectors"] if v.get("kind") == "label_is_reserved")
        target_vec["lean_bit"] = 1 - int(target_vec["lean_bit"])
        tampered_path = tmp_path / "tampered_containerd_golden.json"
        tampered_path.write_text(json.dumps(live_mutant, indent=2) + "\n", encoding="utf-8", newline="\n")

        proc = subprocess.run(
            ["go", "test", "-count=1", "-run", "^TestLayer1A_GoldenVectorsParity$", "."],
            cwd=str(REPO_ROOT / "harness"),
            env=_go_test_env({"CONTAINERD_GOLDEN_JSON": str(tampered_path)}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        assert proc.returncode != 0, f"Live Go harness unexpectedly passed on tampered vector:\n{combined}"
        assert "parity mismatch" in combined, f"Expected parity mismatch token in live Go output:\n{combined}"
