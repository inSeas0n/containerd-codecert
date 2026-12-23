# AGENTS.md — ContainerdCodeCert

Repo: `containerd-codecert` (`v1.0.0`, Pure-Init Lean `4.37.0` + Pure-Go `CGO_ENABLED=0` verification of `containerd/containerd v2.4.4`, `575b6ec1f834632945ce544c157809932e75af95`, consuming `ConstellationCore v1.4.0` across 5 pillars).

## Invariants

- **Read-Only Upstream:** Never edit `third_party/containerd/`. Apply `patches/{H1..H10,M1..M3}*.diff` and inject `harness/whitebox/*_test.go` (`//go:build containerd_whitebox`) strictly inside disposable `TemporaryDirectory()` sandboxes.
- **Zero-Choice Lean:** Build under `lean/` (`-DwarningAsError=true -Dwarn.sorry=true`); keep `0` Mathlib/`sorryAx`/`native_decide`/`grind`/`Classical.choice`/`Quot.sound` across all `113` public project theorems (`104 [] + 9 [propext]`, `59` Palomar pins). Never edit `lean/Vendor/ConstellationCoreSingle.lean` (`v1.4.0`).
- **Dual-TCB & Safe Host:** Keep Tier-1 (`SecuritySpec.lean`) `<= 5.0%` of project-owned LOC (`38 / 5,299 = 0.7171%`, excluding `Vendor/`). Keep `0` Go `"unsafe"`, `"C"`, or `//go:linkname` and `0` Python `eval`/`exec`/`ctypes`.
- **Embargo Wall:** If `scripts/audit_live_containerd.py` latches `auto_embargo_latched: true`, emit `0` HF rows, keep `0` remotes, and follow `SECURITY.md`.

## Verification Commands (Run from Repository Root)

```bash
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)
(cd harness && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off go test -v -count=1 .)
python3 -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty
python3 -m scripts.trust_audit self-test --pretty
python3 -m scripts.trust_audit boundary . --pretty
python3 -m scripts.audit_live_containerd . --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
sha256sum -c SHA256SUMS.txt
```
