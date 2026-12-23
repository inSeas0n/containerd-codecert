import ContainerdCodeCert

/-! # Golden Vector Emitter (`176` Deterministic Vectors Across `H1`–`H10`, `M1`–`M3`)

Emits `artifacts/golden_vectors.json` (or stdout via `--stdout`) directly from
the compiled Pure-`Init` Lean `4.37.0` specifications so the live Pure-Go
`CGO_ENABLED=0` harness verifies `100%` accept/reject parity (`Pearson r = 1.0`).
-/

open ContainerdCodeCert.Spec
open ConstellationCore

private def cdBoolBitStr (b : Bool) : String :=
  if b then "1" else "0"

private def jsonStr (s : String) : String :=
  "\"" ++ s ++ "\""

private def emitVec (idx : Nat) (bugId kind : String) (paramsJson : String) (leanVal : Bool) : String :=
  "    {\"id\": \"V" ++ toString idx ++ "\", \"bug_id\": " ++ jsonStr bugId ++
  ", \"kind\": " ++ jsonStr kind ++ ", \"params\": " ++ paramsJson ++
  ", \"lean_bit\": " ++ cdBoolBitStr leanVal ++ "}"

private def asciiBytes (s : String) : List Nat :=
  s.toList.map (fun c => c.toNat)

private def vecsH1 : List (String × String × String × Bool) :=
  let cases : List (Nat × Nat) := [
    (0, 0), (0, 1), (0, 100), (0, 9999), (0, 10000), (0, 10001),
    (5000, 5000), (5000, 5001), (9999, 1), (9999, 2), (10000, 0), (10000, 1),
    (9900, 100), (9900, 101)
  ]
  cases.map (fun (seen, batch) =>
    ("H1", "walk_admit",
     "{\"seen\": " ++ toString seen ++ ", \"batch\": " ++ toString batch ++ "}",
     cdWalkAdmit seen batch))

private def repeatChar (c : Char) : Nat → String
  | 0 => ""
  | n + 1 => String.singleton c ++ repeatChar c n

private def vecsH2 : List (String × String × String × Bool) :=
  let s64 := "sha256:" ++ repeatChar 'a' 64
  let s96 := "sha384:" ++ repeatChar 'b' 96
  let s128 := "sha512:" ++ repeatChar 'c' 128
  let s64b := "sha256:" ++ repeatChar 'f' 64
  let badHex := "sha256:" ++ repeatChar 'z' 64
  let cases : List (Bool × Nat × String) := [
    (true, 64, s64), (true, 96, s96), (true, 128, s128), (true, 64, s64b),
    (false, 3, "sha256:abc"), (false, 11, "sha256:0123456789a"),
    (false, 12, "sha256:0123456789ab"), (false, 0, "sha256:"),
    (false, 64, badHex), (false, 16, "badalg:0123456789abcdef"),
    (false, 0, ""), (false, 8, "sha256:deadbeef")
  ]
  cases.map (fun (valid, elen, raw) =>
    ("H2", "referrer_label_admit",
     "{\"valid_digest\": " ++ (if valid then "true" else "false") ++
     ", \"encoded_len\": " ++ toString elen ++
     ", \"digest\": " ++ jsonStr raw ++ "}",
     cdReferrerLabelAdmit valid elen))

private def vecsH3 : List (String × String × String × Bool) :=
  let cases : List (Int × Nat × Nat × CdContentSize) := [
    (-2, 0, 10, .invalidNeg), (-100, 0, 0, .invalidNeg),
    (-1, 0, 128, .unknown), (0, 0, 256, .unknown),
    (64, 0, 64, .exact 64), (64, 0, 63, .exact 64), (64, 0, 65, .exact 64),
    (64, 0, 1088, .exact 64), (64, 16, 48, .exact 64), (64, 16, 49, .exact 64),
    (64, 16, 47, .exact 64), (64, 64, 0, .exact 64), (64, 65, 0, .exact 64),
    (1024, 512, 512, .exact 1024)
  ]
  cases.map (fun (szInt, off, avail, sz) =>
    ("H3", "content_copy_admit",
     "{\"expected_size\": " ++ toString szInt ++ ", \"offset\": " ++ toString off ++
     ", \"stream_avail\": " ++ toString avail ++ "}",
     cdContentCopyAdmit sz off avail))

private def vecsH4 : List (String × String × String × Bool) :=
  let originCases : List (String × String × String × String × Nat × Nat × CdScheme × CdScheme) := [
    ("https", "https", "registry.example.com", "REGISTRY.EXAMPLE.COM", 0, 443, .https, .https),
    ("http", "http", "mirror.local", "mirror.local", 80, 0, .http, .http),
    ("http", "https", "registry.example.com", "registry.example.com", 0, 0, .http, .https),
    ("https", "https", "registry.example.com", "registry.example.com", 8443, 443, .https, .https),
    ("https", "https", "evil.example.com", "registry.example.com", 443, 443, .https, .https),
    ("https", "https", "k.example.com", "K.example.com", 443, 443, .https, .https)
  ]
  let oVecs := originCases.map (fun (us, hs, uh, hh, up, hp, usc, hsc) =>
    ("H4", "same_origin",
     "{\"u_scheme\": " ++ jsonStr us ++ ", \"h_scheme\": " ++ jsonStr hs ++
     ", \"u_host\": " ++ jsonStr uh ++ ", \"h_host\": " ++ jsonStr hh ++
     ", \"u_port\": " ++ toString up ++ ", \"h_port\": " ++ toString hp ++ "}",
     cdSameOrigin usc hsc (asciiBytes uh) (asciiBytes hh) up hp))
  let kelvinVecs : List (String × String × String × Bool) := [
    ("H4", "ascii_fold_kelvin", "{\"a_hex\": \"e284aa\", \"b_ascii\": \"k\"}",
     cdEqualAsciiFold [226, 132, 170] [107]),
    ("H4", "ascii_fold_longs", "{\"a_hex\": \"c5bf\", \"b_ascii\": \"s\"}",
     cdEqualAsciiFold [197, 191] [115])
  ]
  let stripCases : List (Bool × Bool) := [
    (true, true), (true, false), (false, true), (false, false)
  ]
  let sVecs := stripCases.map (fun (sameOrig, hasSensitive) =>
    let hdrs : List CdHeaderName := if hasSensitive then [.authorization, .cookie, .accept] else [.accept]
    let out := cdPrepareExternalHeaders sameOrig hdrs
    let retained := cdHasHeader .authorization out || cdHasHeader .cookie out
    ("H4", "external_header_retained",
     "{\"same_origin\": " ++ (if sameOrig then "true" else "false") ++
     ", \"send_sensitive\": " ++ (if hasSensitive then "true" else "false") ++ "}",
     retained))
  oVecs ++ kelvinVecs ++ sVecs

private def vecsH5 : List (String × String × String × Bool) :=
  let lim := CD_ARCHIVE_JSON_LIMIT
  let cases : List Nat := [
    2, 16, 128, 4096, 1048576, lim - 1, lim, lim + 1, lim + 1024, lim + 65536
  ]
  cases.map (fun sz =>
    ("H5", "archive_json_admit",
     "{\"json_bytes\": " ++ toString sz ++ "}",
     cdArchiveJsonAdmit sz))

private def vecsH6 : List (String × String × String × Bool) :=
  let cases : List (Nat × Nat × Nat × Nat) := [
    (0, 5, 1, 4), (0, 100, 1, 99), (0, 52, 2, 50), (0, 150, 51, 99),
    (0, 201, 101, 100), (0, 10000, 1, 9999), (0, 10001, 1, 10000),
    (9500, 500, 1, 499), (9500, 500, 2, 498), (9500, 501, 1, 500),
    (0, 250, 50, 200), (0, 251, 51, 200)
  ]
  cases.map (fun (seen, ch, cfgs, lyrs) =>
    ("H6", "unpack_manifest_admit",
     "{\"seen\": " ++ toString seen ++ ", \"children\": " ++ toString ch ++
     ", \"num_configs\": " ++ toString cfgs ++ ", \"num_layers\": " ++ toString lyrs ++ "}",
     cdUnpackManifestAdmit seen ch cfgs lyrs))

private def vecsH7 : List (String × String × String × Bool) :=
  let opqCases : List Nat := [1, 2, 3, 5, 25]
  let oVecs := opqCases.map (fun n =>
    ("H7", "opaque_single_walk",
     "{\"marker_count\": " ++ toString n ++ "}",
     cdOpaqueWalkBoundedCheck n))
  let whCases : List (String × String) := [
    ("/root", "file.txt"),
    ("/root", "sub"),
    ("/root", ".."),
    ("/root", "."),
    ("/root", ""),
    ("/root", "good_file"),
    ("/root", "a.b"),
    ("/root", "data_01")
  ]
  let wVecs := whCases.map (fun (dir, orig) =>
    ("H7", "whiteout_target_safe",
     "{\"dir\": " ++ jsonStr dir ++ ", \"orig_base\": " ++ jsonStr orig ++ "}",
     cdWhiteoutTargetSafe (asciiBytes dir) (asciiBytes orig)))
  oVecs ++ wVecs

private def vecsH8 : List (String × String × String × Bool) :=
  let cases : List (String × CdParsedInt) := [
    ("0", .validNonNeg 0),
    ("1000", .validNonNeg 1000),
    ("65534", .validNonNeg 65534),
    ("2147483647", .validNonNeg 2147483647),
    ("2147483648", .validNonNeg 2147483648),
    ("4294967295", .validNonNeg 4294967295),
    ("4294967296", .validNonNeg 4294967296),
    ("-1", .validNeg),
    ("-1000", .validNeg),
    ("99999999999999999999", .errRange),
    ("18446744073709551616", .errRange),
    ("alice", .nonNumeric),
    ("nobody", .nonNumeric),
    ("0:0", .validNonNeg 0),
    ("1000:1000", .validNonNeg 1000),
    ("4294967296:1000", .validNonNeg 4294967296)
  ]
  cases.map (fun (raw, p) =>
    ("H8", "with_user_admit",
     "{\"user_spec\": " ++ jsonStr raw ++ "}",
     cdWithUserAdmit p))

private def vecsH9 : List (String × String × String × Bool) :=
  let lim := CD_MAX_USER_FILE_BYTES
  let cases : List (Bool × Nat) := [
    (true, 10), (true, 64), (true, 4096), (true, 1048576),
    (true, lim - 1), (true, lim), (true, lim + 1), (true, lim + 64),
    (false, 64), (false, 10), (false, lim + 1), (true, lim + 1024)
  ]
  cases.map (fun (reg, sz) =>
    ("H9", "user_file_admit",
     "{\"is_regular\": " ++ (if reg then "true" else "false") ++
     ", \"file_bytes\": " ++ toString sz ++ "}",
     cdUserFileAdmit reg sz))

private def vecsH10 : List (String × String × String × Bool) :=
  let cases : List String := [
    "containerd.io/",
    "containerd.io/gc.root",
    "containerd.io/snapshot/uidmapping",
    "containerd.io/uncompressed",
    "io.cri-containerd",
    "io.cri-containerd.image",
    "io.cri-containerd.sandbox.metadata",
    "app.kubernetes.io/name",
    "com.example.version",
    "containerd.io",
    "xcontainerd.io/foo",
    "io.cri-container",
    "org.opencontainers.image.title",
    ""
  ]
  cases.map (fun key =>
    ("H10", "label_is_reserved",
     "{\"label_key\": " ++ jsonStr key ++ "}",
     cdIsReservedLabel (asciiBytes key)))

private def vecsM1 : List (String × String × String × Bool) :=
  let s76 := repeatChar 'a' 76
  let s77 := repeatChar 'a' 77
  let cases : List String := [
    "k8s.io", "default", "a", "my_container-1.0", "A9-b0_c.2", s76,
    "", s77, ".", "..", "../escape", "a/b", "a..b", "a--b", "a__b",
    ".leading", "trailing.", "-dash", "dash-", "has space", "a\\b"
  ]
  cases.map (fun s =>
    ("M1", "ident_validate",
     "{\"ident\": " ++ jsonStr (if s == "a\\b" then "a\\\\b" else s) ++ "}",
     cdIdentValidate (asciiBytes s)))

private def vecsM2 : List (String × String × String × Bool) :=
  let szCases : List (Nat × Nat) := [
    (0, 0), (10, 20), (64, 256), (2048, 2048), (4096, 0), (0, 4096),
    (4096, 1), (100, 4000), (2048, 2049), (5000, 0)
  ]
  let sVecs := szCases.map (fun (k, v) =>
    ("M2", "label_size_validate",
     "{\"key_len\": " ++ toString k ++ ", \"val_len\": " ++ toString v ++ "}",
     cdLabelValidate k v))
  let snapCases : List (String × List CdSnapLabelKind) := [
    ("uid_and_user", [.uidMapping, .userAnnotation]),
    ("gid_and_user", [.gidMapping, .userAnnotation]),
    ("both_maps", [.uidMapping, .gidMapping]),
    ("only_user", [.userAnnotation])
  ]
  let nVecs := snapCases.map (fun (tag, ks) =>
    let out := cdFilterSnapshotLabels ks
    let safe := (!cdHasSnapLabel .uidMapping out) && (!cdHasSnapLabel .gidMapping out)
    ("M2", "snap_label_strip_safe",
     "{\"case_tag\": " ++ jsonStr tag ++ "}",
     safe))
  sVecs ++ nVecs

private def vecsM3 : List (String × String × String × Bool) :=
  let cases : List (Nat × Nat × Bool × Nat) := [
    (100, 60, false, 100),
    (100, 60, false, 159),
    (100, 60, false, 160),
    (100, 60, false, 161),
    (100, 60, false, 500),
    (100, 0, false, 100),
    (100, 60, true, 120),
    (100, 60, true, 160),
    (0, 1, false, 0),
    (0, 1, false, 1),
    (1000, 3600, false, 4599),
    (1000, 3600, false, 4600)
  ]
  cases.map (fun (gt, ttl, rev, now) =>
    ("M3", "gc_lease_keep",
     "{\"grant_tick\": " ++ toString gt ++ ", \"ttl\": " ++ toString ttl ++
     ", \"revoked\": " ++ (if rev then "true" else "false") ++
     ", \"now_tick\": " ++ toString now ++ "}",
     cdGcLeaseKeep { grantTick := gt, ttl := ttl, revoked := rev } now))

private def allVecs : List (String × String × String × Bool) :=
  vecsH1 ++ vecsH2 ++ vecsH3 ++ vecsH4 ++ vecsH5 ++ vecsH6 ++
  vecsH7 ++ vecsH8 ++ vecsH9 ++ vecsH10 ++ vecsM1 ++ vecsM2 ++ vecsM3

private def renderAll : String :=
  let indexed := (List.range allVecs.length).zip allVecs
  let rows := indexed.map (fun (i, (bid, kind, p, v)) => emitVec (i + 1) bid kind p v)
  let body := String.intercalate ",\n" rows
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"target\": \"containerd/containerd\",\n" ++
  "  \"target_version\": \"v2.4.4\",\n" ++
  "  \"total_vectors\": " ++ toString allVecs.length ++ ",\n" ++
  "  \"vectors\": [\n" ++ body ++ "\n  ]\n}\n"

def main (args : List String) : IO Unit := do
  let out := renderAll
  if args.contains "--stdout" then
    IO.print out
  else
    IO.FS.writeFile "../artifacts/golden_vectors.json" out
    IO.println ("WROTE " ++ toString allVecs.length ++ " golden vectors to ../artifacts/golden_vectors.json")
