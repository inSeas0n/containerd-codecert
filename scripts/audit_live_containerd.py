#!/usr/bin/env python3
"""Defensive-only offline live audit and LF-canonical upstream SHA-256 pinning for containerd v2.4.4."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys

UPSTREAM_REPO = "https://github.com/containerd/containerd"
UPSTREAM_TAG = "v2.4.4"
UPSTREAM_COMMIT = "575b6ec1f834632945ce544c157809932e75af95"
UPSTREAM_LICENSE = "Apache-2.0"

PINNED_FILES = [
    "go.mod",
    "core/images/handlers.go",
    "core/images/mediatypes.go",
    "core/internal/traversal/traversal.go",
    "core/content/helpers.go",
    "core/remotes/docker/fetcher.go",
    "core/remotes/docker/httpreadseeker.go",
    "core/remotes/docker/pusher.go",
    "core/remotes/docker/auth/fetch.go",
    "core/images/archive/importer.go",
    "core/unpack/unpacker.go",
    "pkg/archive/tar.go",
    "pkg/oci/spec_opts.go",
    "pkg/oci/spec.go",
    "pkg/labels/validate.go",
    "pkg/labels/labels.go",
    "pkg/identifiers/validate.go",
    "core/metadata/gc.go",
    "core/leases/lease.go",
]

# Defensive presence assertions verifying all 13 security invariants are patched in pinned v2.4.4
INVARIANT_PROBES: list[tuple[str, str, list[str]]] = [
    (
        "H1",
        "core/images/handlers.go",
        ["w.referenceCount+len(descs) > traversal.MaxReferences", "referenceCount+len(descs) > traversal.MaxReferences"],
    ),
    (
        "H2",
        "core/images/handlers.go",
        ["ch.Digest.Validate()", "len(encoded) < referrerLabelDigestLen", "encoded[:referrerLabelDigestLen]"],
    ),
    (
        "H3",
        "core/content/helpers.go",
        ["r = io.LimitReader(r, rem+1)", "if size > 0 && copied > size-ws.Offset"],
    ),
    (
        "H4",
        "core/remotes/docker/fetcher.go",
        ["func stripSensitiveHeadersForExternalURLs(h http.Header)", "func equalASCIIFold(a, b string) bool", "if !sameOrigin {\n\t\t\t\tstripSensitiveHeadersForExternalURLs(req.header)"],
    ),
    (
        "H5",
        "core/images/archive/importer.go",
        ["jsonLimit = 20 * mib", "json.NewDecoder(io.LimitReader(r, jsonLimit)).Decode(j)"],
    ),
    (
        "H6",
        "core/unpack/unpacker.go",
        ["referenceCount.Add(int64(n)) > traversal.MaxReferences", "admit(max(len(configs)-1, 0) * len(manifestLayers))", "unpacked, ok := unpackedLayers[desc.Digest]"],
    ),
    (
        "H7",
        "pkg/archive/tar.go",
        ["if _, ok := opaqueDirs[dir]; ok {", "opaqueDirs[dir] = struct{}{}", "func validateWhiteout(path string) error"],
    ),
    (
        "H8",
        "pkg/oci/spec_opts.go",
        ["maxUserID  = math.MaxInt32", "errors.Is(err, strconv.ErrRange)", "if v < minUserID || v > maxUserID"],
    ),
    (
        "H9",
        "pkg/oci/spec_opts.go",
        ["const maxUserFileBytes = 10 << 20", "if !info.Mode().IsRegular()", "&io.LimitedReader{R: f, N: maxUserFileBytes + 1}"],
    ),
    (
        "H10",
        "pkg/labels/validate.go",
        ["func IsReserved(k string) bool", "strings.HasPrefix(k, ReservedPrefix)", "strings.HasPrefix(k, CRIContainerdPrefix)"],
    ),
    (
        "M1",
        "pkg/identifiers/validate.go",
        ["maxLength  = 76", "if len(s) > maxLength", "if !identifierRe.MatchString(s)"],
    ),
    (
        "M2_size",
        "pkg/labels/validate.go",
        ["maxSize = 4096", "if total > maxSize"],
    ),
    (
        "M2_snap",
        "core/unpack/unpacker.go",
        ["delete(labels, snapshots.LabelSnapshotUIDMapping)", "delete(labels, snapshots.LabelSnapshotGIDMapping)"],
    ),
    (
        "M3",
        "core/metadata/gc.go",
        ["func isExpiredImage(", "return expTheshold.After(exp)", "else if expThreshold.After(exp)"],
    ),
]


def lf_sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def build_upstream_pin(repo_root: pathlib.Path) -> dict:
    up = repo_root / "third_party" / "containerd"
    head_proc = subprocess.run(
        ["git", "-C", str(up), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    actual_commit = head_proc.stdout.strip()
    if actual_commit != UPSTREAM_COMMIT:
        raise RuntimeError(f"upstream HEAD mismatch: got {actual_commit}, expected {UPSTREAM_COMMIT}")

    file_hashes: dict[str, str] = {}
    for rel in PINNED_FILES:
        fp = up / rel
        if not fp.is_file():
            raise RuntimeError(f"missing pinned upstream file: {rel}")
        file_hashes[rel] = lf_sha256(fp)

    return {
        "schema_version": "1.0.0",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": actual_commit,
        "license": UPSTREAM_LICENSE,
        "local_clone_path": "third_party/containerd",
        "lf_canonical": True,
        "pinned_file_count": len(file_hashes),
        "file_sha256": file_hashes,
    }


def run_live_audit(repo_root: pathlib.Path) -> dict:
    up = repo_root / "third_party" / "containerd"
    checks: list[dict] = []
    unpatched_findings: list[str] = []

    for cid, rel, needles in INVARIANT_PROBES:
        fp = up / rel
        txt = fp.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        missing = [n for n in needles if n not in txt]
        # Extra ordering check for H2: Validate() and len(encoded) check MUST precede encoded[:referrerLabelDigestLen]
        order_ok = True
        if cid == "H2" and not missing:
            p_val = txt.find("ch.Digest.Validate()")
            p_len = txt.find("len(encoded) < referrerLabelDigestLen")
            p_slc = txt.find("encoded[:referrerLabelDigestLen]")
            order_ok = p_val != -1 and p_len != -1 and p_slc != -1 and p_val < p_len < p_slc
        ok = (len(missing) == 0) and order_ok
        if not ok:
            unpatched_findings.append(f"{cid}:{rel}:missing={missing}:order_ok={order_ok}")
        checks.append(
            {
                "check_id": cid,
                "file": rel,
                "ok": ok,
                "order_verified": order_ok,
                "missing_guards": missing,
            }
        )

    unpatched_count = len(unpatched_findings)
    auto_embargo = unpatched_count > 0
    return {
        "schema_version": "1.0.0",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "audit_mode": "defensive_offline_static_and_witness",
        "crash_or_dos_payloads_authored": 0,
        "checks_total": len(checks),
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "unpatched_live_defects": unpatched_count,
        "unpatched_findings": unpatched_findings,
        "auto_embargo_latched": auto_embargo,
        "upstream_security_policy": "https://github.com/containerd/project/blob/main/SECURITY.md#reporting-a-vulnerability",
        "upstream_advisories_url": "https://github.com/containerd/containerd/security/advisories",
        "status": "EMBARGOED_UNPATCHED_LIVE_DEFECT" if auto_embargo else "CLEAR_PUBLIC_PATCHED_UPSTREAM",
        "checks": checks,
        "ok": not auto_embargo,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Defensive offline live audit for containerd v2.4.4")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", default="", help="Optional output path for live_audit_report.json (default: stdout only)")
    parser.add_argument("--write-pin", default="", help="Optional output path for upstream_pin.json")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    pin = build_upstream_pin(repo_root)
    report = run_live_audit(repo_root)

    if args.write_pin:
        pp = pathlib.Path(args.write_pin)
        if not pp.is_absolute():
            pp = repo_root / pp
        pp.write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8", newline="\n")

    text = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.write_text(text, encoding="utf-8", newline="\n")

    sys.stdout.write(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
