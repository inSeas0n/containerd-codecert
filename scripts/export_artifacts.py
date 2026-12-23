#!/usr/bin/env python3
"""Emit canonical Go HF bug-injection export (13 rows) and isolated Harbor 1.3 seeds (S1-S4)."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
from typing import Any

GHSA_CANONICAL_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")

HARBOR_SEEDS_SPEC: list[dict[str, Any]] = [
    {
        "seed_id": "seed-go-r1-containerd-inheritable-caps",
        "short_id": "S1",
        "advisory_id": "CVE-2022-24769",
        "ghsa_id": "GHSA-c9cp-9c75-9v8c",
        "severity": "LOW",
        "cvss": None,
        "patched_version": "1.6.2",
        "language": "go",
        "domain": "go_oci_container_runtime",
        "harbor_schema_version": "1.3",
        "target_files": ["pkg/oci/spec.go"],
        "target_symbols": ["populateDefaultUnixSpec", "defaultUnixCaps", "LinuxCapabilities"],
        "summary": "Default Linux container specs must keep Process.Capabilities.Inheritable empty to prevent execve privilege elevation.",
    },
    {
        "seed_id": "seed-go-r2-containerd-pusher-cross-host-auth",
        "short_id": "S2",
        "advisory_id": "CVE-2020-15157",
        "ghsa_id": "GHSA-742w-89gc-8m9c",
        "severity": "MEDIUM",
        "cvss": None,
        "patched_version": "1.4.2",
        "language": "go",
        "domain": "go_oci_container_runtime",
        "harbor_schema_version": "1.3",
        "target_files": ["core/remotes/docker/pusher.go"],
        "target_symbols": ["dockerPusher", "push", "Authorizer"],
        "summary": "Registry upload redirect across host or scheme must strip authorizer credentials before following location.",
    },
    {
        "seed_id": "seed-go-r3-containerd-httpreadseeker-size-bound",
        "short_id": "S3",
        "advisory_id": "CONTAINERD-HTTPREADSEEKER-OVERREAD",
        "ghsa_id": None,
        "severity": "MEDIUM",
        "cvss": None,
        "patched_version": "2.4.2",
        "language": "go",
        "domain": "go_oci_container_runtime",
        "harbor_schema_version": "1.3",
        "target_files": ["core/remotes/docker/httpreadseeker.go"],
        "target_symbols": ["newHTTPReadSeeker", "httpReadSeeker", "Read"],
        "summary": "httpReadSeeker must fail closed when a remote stream sends more bytes than the expected descriptor size.",
    },
    {
        "seed_id": "seed-go-r4-containerd-auth-realm-validation",
        "short_id": "S4",
        "advisory_id": "CONTAINERD-AUTH-REALM-URL",
        "ghsa_id": None,
        "severity": "LOW",
        "cvss": None,
        "patched_version": "2.4.4",
        "language": "go",
        "domain": "go_oci_container_runtime",
        "harbor_schema_version": "1.3",
        "target_files": ["core/remotes/docker/auth/fetch.go"],
        "target_symbols": ["GenerateTokenOptions", "FetchTokenWithOAuth", "TokenOptions"],
        "summary": "Bearer challenge token auth realm URL parsing must reject missing or malformed realm URLs.",
    },
]

BUG_METADATA: dict[str, dict[str, Any]] = {
    "H1": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.4.2", "companion_commit": None, "companion_advisory": None},
    "H2": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.4.2", "companion_commit": None, "companion_advisory": None},
    "H3": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.4.2", "companion_commit": None, "companion_advisory": None},
    "H4": {"severity": "LOW", "cvss": None, "patched_version": "2.4.4", "companion_commit": None, "companion_advisory": None},
    "H5": {"severity": "MEDIUM", "cvss": None, "patched_version": "1.6.18", "companion_commit": None, "companion_advisory": None},
    "H6": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.4.4", "companion_commit": None, "companion_advisory": None},
    "H7": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.3.5", "companion_commit": None, "companion_advisory": None},
    "H8": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.3.1", "companion_commit": None, "companion_advisory": "CVE-2026-46680"},
    "H9": {"severity": "MEDIUM", "cvss": None, "patched_version": "2.3.2", "companion_commit": None, "companion_advisory": None},
    "H10": {"severity": "CRITICAL", "cvss": None, "patched_version": "2.3.2", "companion_commit": None, "companion_advisory": None},
    "M1": {"severity": "MUTANT", "cvss": None, "patched_version": "2.4.4", "companion_commit": None, "companion_advisory": None},
    "M2": {"severity": "MUTANT", "cvss": None, "patched_version": "2.4.4", "companion_commit": None, "companion_advisory": None},
    "M3": {"severity": "MUTANT", "cvss": None, "patched_version": "2.4.4", "companion_commit": None, "companion_advisory": None},
}


def build_exports(repo_root: pathlib.Path) -> tuple[dict, dict]:
    live_audit = json.loads((repo_root / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    spec = json.loads((repo_root / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    reintro = json.loads((repo_root / "artifacts" / "cve_reintro_report.json").read_text(encoding="utf-8"))
    reintro_by_id = {c["case_id"]: c for c in reintro["cases"]}

    embargoed = bool(live_audit.get("auto_embargo_latched")) or (
        live_audit.get("status") != "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    )

    hf_rows: list[dict[str, Any]] = []
    core_advisories: set[str] = set()
    core_ghsas: set[str] = set()
    core_files: set[str] = set()
    if not embargoed:
        for c in spec["cases"]:
            cid = str(c["case_id"])
            category = str(c["category"])
            core_advisories.add(str(c["advisory_id"]))
            if c.get("ghsa_id") is not None:
                ghsa_val = str(c["ghsa_id"])
                assert GHSA_CANONICAL_RE.fullmatch(ghsa_val), f"Invalid GHSA on core {cid}: {ghsa_val}"
                core_ghsas.add(ghsa_val)
            core_files.update(c["target_files"])
            ppath = repo_root / c["patch"]
            pbytes = ppath.read_bytes().replace(b"\r\n", b"\n")
            psha = hashlib.sha256(pbytes).hexdigest()
            assert psha == c["patch_sha256"], f"patch sha mismatch on {cid}"
            pdiff = pbytes.decode("utf-8")
            assert hashlib.sha256(pdiff.encode("utf-8")).hexdigest() == psha
            r_case = reintro_by_id[cid]
            assert r_case["verdict"] == "PASS_BUG_CAUGHT", f"{cid} did not pass cve-reintro"

            bmeta = BUG_METADATA[cid]
            if bmeta["companion_advisory"] is not None:
                core_advisories.add(str(bmeta["companion_advisory"]))
            hf_rows.append(
                {
                    "bug_id": cid,
                    "case_id": cid,
                    "category": category,
                    "domain": "go_oci_container_runtime",
                    "advisory_id": c["advisory_id"],
                    "ghsa_id": c["ghsa_id"],
                    "severity": bmeta["severity"],
                    "cvss": bmeta["cvss"],
                    "patched_version": bmeta["patched_version"],
                    "companion_commit": bmeta["companion_commit"],
                    "companion_advisory": bmeta["companion_advisory"],
                    "upstream_repo": "https://github.com/containerd/containerd",
                    "upstream_tag": "v2.4.4",
                    "upstream_commit": "575b6ec1f834632945ce544c157809932e75af95",
                    "language": "go",
                    "target_files": c["target_files"],
                    "patch": c["patch"],
                    "patch_sha256": psha,
                    "patch_diff": pdiff,
                    "lean_file": c["lean_file"],
                    "lean_disproof_theorem": c["lean_disproof_theorem"],
                    "witness_token": c["expected_witness_token"],
                    "cve_reintro_status": r_case["verdict"],
                    "license": "MIT",
                    "embargo_status": "clear_public_patched_upstream",
                }
            )

    hf_export = {
        "schema_version": "1.0.0",
        "dataset": "containerd-codecert-bug-injection",
        "language": "go",
        "domain": "go_oci_container_runtime",
        "upstream_repo": "https://github.com/containerd/containerd",
        "upstream_tag": "v2.4.4",
        "upstream_commit": "575b6ec1f834632945ce544c157809932e75af95",
        "embargo_status": "embargoed_local_disclosure" if embargoed else "clear_public_patched_upstream",
        "total_rows": len(hf_rows),
        "rows": hf_rows,
    }

    up = repo_root / "third_party" / "containerd"
    seeds_out: list[dict[str, Any]] = []
    for s in HARBOR_SEEDS_SPEC:
        assert s["advisory_id"] not in core_advisories, f"Seed overlap with core: {s['advisory_id']}"
        if s.get("ghsa_id") is not None:
            s_ghsa = str(s["ghsa_id"])
            assert GHSA_CANONICAL_RE.fullmatch(s_ghsa), f"Non-canonical seed GHSA: {s_ghsa}"
            assert s_ghsa not in core_ghsas, f"Seed GHSA overlap with core: {s_ghsa}"
        for tf in s["target_files"]:
            assert tf not in core_files, f"Seed file overlap with core: {tf}"
        verified_symbols: dict[str, list[str]] = {}
        for rel in s["target_files"]:
            txt = (up / rel).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
            hits = [sym for sym in s["target_symbols"] if sym in txt]
            verified_symbols[rel] = hits
        all_found = {sym for hits in verified_symbols.values() for sym in hits}
        missing = [sym for sym in s["target_symbols"] if sym not in all_found]
        assert not missing, f"Harbor seed {s['short_id']} missing symbols at v2.4.4 HEAD: {missing}"
        row = dict(s)
        row["upstream_repo"] = "https://github.com/containerd/containerd"
        row["upstream_tag"] = "v2.4.4"
        row["upstream_commit"] = "575b6ec1f834632945ce544c157809932e75af95"
        row["verified_symbols_at_head"] = verified_symbols
        seeds_out.append(row)

    seeds_doc = {
        "schema_version": "1.0.0",
        "harbor_schema_version": "1.3",
        "holdout_firewall": "strictly_disjoint_from_hf_bug_injection_export",
        "upstream_repo": "https://github.com/containerd/containerd",
        "upstream_tag": "v2.4.4",
        "upstream_commit": "575b6ec1f834632945ce544c157809932e75af95",
        "total_seeds": len(seeds_out),
        "core_overlap_count": 0,
        "seeds": seeds_out,
    }
    return hf_export, seeds_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Emit HF bug-injection export and Harbor 1.3 seeds")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write-hf", default="", help="Optional output path for hf_bug_injection_export.json")
    parser.add_argument("--write-seeds", default="", help="Optional output path for codecert_bench_seeds.json")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    hf_export, seeds_doc = build_exports(repo_root)

    if args.write_hf:
        hp = pathlib.Path(args.write_hf)
        if not hp.is_absolute():
            hp = repo_root / hp
        hp.write_text(json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.write_seeds:
        sp = pathlib.Path(args.write_seeds)
        if not sp.is_absolute():
            sp = repo_root / sp
        sp.write_text(json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n")

    summary = {
        "ok": True,
        "hf_total_rows": hf_export["total_rows"],
        "harbor_total_seeds": seeds_doc["total_seeds"],
        "core_overlap_count": seeds_doc["core_overlap_count"],
        "embargo_status": hf_export["embargo_status"],
    }
    sys.stdout.write(json.dumps(summary, indent=2 if args.pretty else None) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
