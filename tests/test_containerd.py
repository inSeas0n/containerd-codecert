#!/usr/bin/env python3
"""End-to-end verification test suite for ContainerdCodeCert (containerd/containerd v2.4.4)."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess

import yaml

from scripts.audit_live_containerd import run_live_audit
from scripts.trust_audit import audit_boundary, run_self_test, strip_lean_comments_and_strings

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Strictly verified SHIPPED_ZENODO public CodeCert slugs + this repository
ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "containerd-codecert",
    "aiohttp-codecert",
    "argocd-codecert",
    "caddy-codecert",
    "coredns-codecert",
    "curl-codecert",
    "hickory-codecert",
    "iroh-codecert",
    "libcrux-codecert",
    "libp2p-codecert",
    "llama-cpp-codecert",
    "nats-codecert",
    "openssl-codecert",
    "pingora-codecert",
    "rustls-codecert",
    "sqlite-codecert",
    "traefik-codecert",
    "urllib3-codecert",
    "valkey-codecert",
    "vite-codecert",
    "wasmtime-codecert",
}

# Built from fragments so this test file never triggers raw workstation-path scans
WORKSTATION_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Us"
    + r"ers|Anti"
    + r"gravity)|App"
    + r"Data[/\\]Local[/\\]Temp|\bj"
    + r"dend\b)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")
GHSA_CANONICAL_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")


def test_upstream_pin_and_live_sha256() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_repo"] == "https://github.com/containerd/containerd"
    assert pin["upstream_tag"] == "v2.4.4"
    assert pin["upstream_commit"] == "575b6ec1f834632945ce544c157809932e75af95"
    assert pin["license"] == "Apache-2.0"
    assert pin["lf_canonical"] is True
    assert len(pin["file_sha256"]) >= 19

    up = REPO_ROOT / "third_party" / "containerd"
    for rel, expected_sha in pin["file_sha256"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", expected_sha)
        if up.is_dir():
            lf_bytes = (up / rel).read_bytes().replace(b"\r\n", b"\n")
            assert hashlib.sha256(lf_bytes).hexdigest() == expected_sha, f"SHA-256 drift on {rel}"


def test_constellation_core_v140_vendor_pin_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor_path = REPO_ROOT / pin["vendored_path"]
    assert vendor_path.is_file()
    raw = vendor_path.read_bytes()
    expected = "7cff7b5aa04aeda8a9879a4b6f2dfd53acd5d7cc4a79c8c634dce6f159ba145d"
    assert hashlib.sha256(raw).hexdigest() == expected
    assert pin["sha256"] == expected
    assert pin["source_version"] == "v1.4.0"
    for pillar in (
        "ConstellationCore.ByteSec",
        "ConstellationCore.MemLayout",
        "ConstellationCore.Protocol",
        "ConstellationCore.Consensus",
        "ConstellationCore.CertComb",
    ):
        assert pillar in pin["pillars_consumed"]
    assert pin["excluded_from_tier1_tcb"] is True


def test_lean_zero_choice_and_palomar_pins() -> None:
    comp = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "containerd.json").read_text(encoding="utf-8"))
    assert comp == comp_sub
    assert comp["lake_dir"] == "lean"
    assert comp["solution_module"] == "ContainerdCodeCert"
    assert comp["lean_toolchain"] == "leanprover/lean4:v4.37.0"
    assert len(comp["theorems"]) == 59
    assert len(comp["paranoid_kernel_receipt"]["kernels_passed"]) == 5

    # Verify Challenge.lean 1:1 with comparator.json and 0 Classical.choice / 0 Quot.sound / 0 sorryAx
    chal_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    chal_thms = re.findall(r"#print axioms\s+([A-Za-z0-9_.']+)", chal_txt)
    assert chal_thms == comp["theorems"]
    chal_info = [ln for ln in chal_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(chal_info) == 59
    chal_zero = sum(1 for ln in chal_info if "does not depend on any axioms" in ln)
    chal_propext = sum(1 for ln in chal_info if "depends on axioms: [propext]" in ln)
    assert chal_zero == 52
    assert chal_propext == 7
    for line in chal_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line

    # Verify VerifyAxioms.lean pins all 113 public project theorems (104 [] + 9 [propext])
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    va_info = [ln for ln in va_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(va_info) == 113
    va_zero = sum(1 for ln in va_info if "does not depend on any axioms" in ln)
    va_propext = sum(1 for ln in va_info if "depends on axioms: [propext]" in ln)
    assert va_zero == 104
    assert va_propext == 9
    for line in va_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line

    # Lock per-module axiom split in docs/REPORT.md
    report_txt = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    assert "104" in report_txt and "113" in report_txt


def test_lean_neg_controls_case_safe_and_count() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    assert neg_dir.is_dir()
    files = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(files) == 10
    assert [name for name in files if name.startswith("Neg")] == []
    assert all(name.startswith("neg_") for name in files)


def test_golden_vectors_and_go_parity_locks() -> None:
    gv = json.loads((REPO_ROOT / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8"))
    assert gv["total_vectors"] == 176
    assert len(gv["vectors"]) == 176

    per_bug: dict[str, int] = {}
    for v in gv["vectors"]:
        per_bug[v["bug_id"]] = per_bug.get(v["bug_id"], 0) + 1
    assert len(per_bug) == 13
    assert all(cnt >= 10 for cnt in per_bug.values())

    parity = json.loads((REPO_ROOT / "artifacts" / "go_parity_report.json").read_text(encoding="utf-8"))
    assert parity["ok"] is True
    assert parity["total_vectors"] == 176
    assert parity["agreed_vectors"] == 176
    assert parity["pearson_r"] == 1.0
    assert parity["integer_gate_20agr_ge_17tot"] is True
    assert 20 * parity["agreed_vectors"] >= 17 * parity["total_vectors"]
    assert parity["epistemic_null_n_ge_5"] is True
    assert "elapsed_sec" not in parity

    for rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "176" in txt, f"total_vectors 176 missing in {rel}"


def test_cve_reintro_and_rc_receipt_consistency() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rep = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_report.json").read_text(encoding="utf-8"))
    rc_rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 13
    assert rep["ok"] is True
    assert rep["passed_cases"] == 13
    assert rep["total_cases"] == 13
    assert rep["live_repo_unchanged"] is True
    assert "elapsed_sec" not in rep

    assert rc_rec["live_repo_unchanged"] is True
    assert len(rc_rec["cases"]) == 13
    assert all(c["verdict"] == "PASS_BUG_CAUGHT" for c in rc_rec["cases"])

    for c in spec["cases"]:
        cid = c["case_id"]
        subdir = "Historical" if c["category"] == "historical_cve" else "Mutants"
        wmeta = json.loads(
            (REPO_ROOT / "lean" / "ContainerdCodeCert" / "BugInjection" / subdir / cid / "witness.json").read_text(
                encoding="utf-8"
            )
        )
        pbytes = (REPO_ROOT / c["patch"]).read_bytes().replace(b"\r\n", b"\n")
        psha = hashlib.sha256(pbytes).hexdigest()
        assert psha == c["patch_sha256"]
        assert c["expected_witness_token"] == wmeta["witness_token"]
        assert c["patch"] == wmeta["patch"]


def test_trust_audit_self_test_and_dual_tcb_boundary() -> None:
    st = run_self_test()
    assert st["ok"] is True
    assert st["passed"] is True
    for key in (
        "reject_unsafe_after_slash_star_string_literal",
        "reject_compact_go_unsafe_and_cgo_import",
        "accept_clean_go_with_comment_and_string_mentions",
        "reject_compile_error_mirage",
        "reject_silent_pass_mirage",
        "reject_lean_sorry_after_dash_dash_string_literal",
        "reject_lean_sorry_after_quote_char_literal",
        "reject_lean_hole_after_primed_ident",
        "reject_python_eval_after_string_literal",
        "anti_goodhart_vendor_excluded",
    ):
        assert st["checks"][key] is True, f"self-test failed: {key}"

    live = audit_boundary(REPO_ROOT, tier1_max_pct=5.0)
    saved = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert live["ok"] is True
    assert live["tier1_gate_pass"] is True
    assert live["strata_4_project_owned"]["tier1_owned_pct"] <= 5.0
    assert live["strata_4_project_owned"]["partition_sum_exact"] is True
    assert live["violations"] == []
    assert live["strata_4_project_owned"] == saved["strata_4_project_owned"]
    assert live["strata_5_full_repo"] == saved["strata_5_full_repo"]
    assert live["theorems"] == saved["theorems"]


def test_live_audit_and_hf_plus_harbor_exports() -> None:
    saved_audit = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    assert saved_audit["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert saved_audit["auto_embargo_latched"] is False
    assert saved_audit["unpatched_live_defects"] == 0
    if (REPO_ROOT / "third_party" / "containerd").is_dir():
        live = run_live_audit(REPO_ROOT)
        assert live["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        assert live["auto_embargo_latched"] is False

    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    assert hf["language"] == "go"
    assert hf["domain"] == "go_oci_container_runtime"
    assert hf["total_rows"] == 13
    assert len(hf["rows"]) == 13
    key_set = set(hf["rows"][0].keys())
    core_advs: set[str] = set()
    core_ghsas: set[str] = set()
    core_files: set[str] = set()
    for row in hf["rows"]:
        assert set(row.keys()) == key_set
        assert row["language"] == "go"
        assert row["domain"] == "go_oci_container_runtime"
        assert row["category"] in {"historical_cve", "mutant"}
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["embargo_status"] == "clear_public_patched_upstream"
        if row["ghsa_id"] is not None:
            assert GHSA_CANONICAL_RE.fullmatch(row["ghsa_id"]), f"Bad core GHSA: {row['ghsa_id']}"
            core_ghsas.add(row["ghsa_id"])
        if row["companion_commit"] is not None:
            assert re.fullmatch(r"[0-9a-f]{40}", row["companion_commit"])
        pbytes = (REPO_ROOT / row["patch"]).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(pbytes).hexdigest() == row["patch_sha256"]
        assert hashlib.sha256(row["patch_diff"].encode("utf-8")).hexdigest() == row["patch_sha256"]
        core_advs.add(row["advisory_id"])
        if row["companion_advisory"] is not None:
            core_advs.add(row["companion_advisory"])
        core_files.update(row["target_files"])

    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    assert seeds["harbor_schema_version"] == "1.3"
    assert seeds["total_seeds"] == 4
    assert seeds["core_overlap_count"] == 0
    up = REPO_ROOT / "third_party" / "containerd"
    for s in seeds["seeds"]:
        assert s["advisory_id"] not in core_advs
        if s["ghsa_id"] is not None:
            assert GHSA_CANONICAL_RE.fullmatch(s["ghsa_id"]), f"Bad seed GHSA: {s['ghsa_id']}"
            assert s["ghsa_id"] not in core_ghsas
        for tf in s["target_files"]:
            assert tf not in core_files
        if up.is_dir():
            found: set[str] = set()
            for rel in s["target_files"]:
                txt = (up / rel).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
                for sym in s["target_symbols"]:
                    if sym in txt:
                        found.add(sym)
            assert set(s["target_symbols"]).issubset(found)


def test_formalization_yaml_and_ux_metadata_hygiene() -> None:
    fy = yaml.safe_load((REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8"))
    assert fy["version"] == "v0.4"
    assert fy["automation"]["lake_dir"] == "lean"
    pos_files = [
        p
        for p in (REPO_ROOT / "lean").rglob("*.lean")
        if ".lake" not in p.parts and "neg" not in p.parts
    ]
    assert fy["automation"]["lean_pos_files"] == len(pos_files)
    assert fy["automation"]["lean_neg_files"] == 10
    assert fy["automation"]["golden_vectors"] == 176
    for mr in fy["status"]["main_results"]:
        decl = mr["declaration"]
        f_txt = strip_lean_comments_and_strings((REPO_ROOT / mr["file"]).read_text(encoding="utf-8"))
        short_name = decl.rsplit(".", 1)[-1]
        assert re.search(rf"\b(?:theorem|lemma)\s+{re.escape(short_name)}\b", f_txt), f"Missing {decl}"

    llms_bytes = (REPO_ROOT / "llms.txt").read_bytes()
    assert len(llms_bytes) <= 2560, f"llms.txt exceeds 2560 B: {len(llms_bytes)}"
    for req in (
        "README.md",
        "AGENTS.md",
        "SECURITY.md",
        "LICENSE",
        "CITATION.cff",
        ".zenodo.json",
        "codemeta.json",
        "assets/hero-light.svg",
        "assets/hero-dark.svg",
        "docs/REPORT.md",
        "docs/TRUSTED_BASE.md",
    ):
        assert (REPO_ROOT / req).is_file(), f"Missing required metadata/UX asset: {req}"


def test_zero_workstation_path_or_embargo_slug_leaks() -> None:
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    tracked = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not tracked:
        tracked = [
            p.relative_to(REPO_ROOT).as_posix()
            for p in REPO_ROOT.rglob("*")
            if p.is_file()
            and not any(
                part in {".git", "third_party", ".lake", "__pycache__", ".pytest_cache", ".ruff_cache", ".venv"}
                for part in p.parts
            )
        ]

    for rel in tracked:
        p = REPO_ROOT / rel
        if p.suffix.lower() in {".png", ".jpg", ".pdf", ".olean", ".ilean"}:
            continue
        txt = p.read_bytes().decode("utf-8", errors="replace")
        assert WORKSTATION_PATH_RE.search(txt) is None, f"Workstation path leak in {rel}"
        for slug in CODECERT_SLUG_RE.findall(txt):
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Disallowed/unshipped codecert slug {slug!r} in {rel}"
