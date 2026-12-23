package harness

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/unpack"
	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/containerd/containerd/v2/pkg/identifiers"
	"github.com/containerd/containerd/v2/pkg/labels"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

type goldenFile struct {
	SchemaVersion string         `json:"schema_version"`
	Target        string         `json:"target"`
	TargetVersion string         `json:"target_version"`
	TotalVectors  int            `json:"total_vectors"`
	Vectors       []goldenVector `json:"vectors"`
}

type goldenVector struct {
	ID      string          `json:"id"`
	BugID   string          `json:"bug_id"`
	Kind    string          `json:"kind"`
	Params  json.RawMessage `json:"params"`
	LeanBit int             `json:"lean_bit"`
}

type parityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Kind    string `json:"kind"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

type parityReport1A struct {
	Layer string      `json:"layer"`
	Total int         `json:"total"`
	Rows  []parityRow `json:"rows"`
}

func loadGoldenVectors(t *testing.T) goldenFile {
	t.Helper()
	p := os.Getenv("CONTAINERD_GOLDEN_JSON")
	if p == "" {
		p = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", p, err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	return gf
}

// --- In-memory containerd interface stubs (zero mocks of target logic) ---

type stubContentManager struct {
	content.Manager
	lastInfo content.Info
}

func (m *stubContentManager) Update(_ context.Context, info content.Info, _ ...string) (content.Info, error) {
	m.lastInfo = info
	return info, nil
}

type stubContentWriter struct {
	content.Writer
	offset    int64
	written   int64
	committed bool
	commitSz  int64
}

func (w *stubContentWriter) Write(p []byte) (int, error) {
	w.written += int64(len(p))
	return len(p), nil
}

func (w *stubContentWriter) Status() (content.Status, error) {
	return content.Status{Ref: "stub-ref", Offset: w.offset}, nil
}

func (w *stubContentWriter) Commit(_ context.Context, size int64, _ digest.Digest, _ ...content.Opt) error {
	w.committed = true
	w.commitSz = size
	return nil
}

func (w *stubContentWriter) Close() error { return nil }

type bytesReaderAt struct {
	*bytes.Reader
}

func (b bytesReaderAt) Close() error { return nil }

type stubUnpackStore struct {
	content.Store
	blobs map[digest.Digest][]byte
}

func (s *stubUnpackStore) ReaderAt(_ context.Context, desc ocispec.Descriptor) (content.ReaderAt, error) {
	data, ok := s.blobs[desc.Digest]
	if !ok {
		return nil, errdefs.ErrNotFound
	}
	return bytesReaderAt{bytes.NewReader(data)}, nil
}

func (s *stubUnpackStore) Update(_ context.Context, info content.Info, _ ...string) (content.Info, error) {
	return info, nil
}

type stubSnapshotter struct {
	snapshots.Snapshotter
	committed map[string]bool
}

func (s *stubSnapshotter) Stat(_ context.Context, key string) (snapshots.Info, error) {
	if s.committed[key] {
		return snapshots.Info{Name: key, Kind: snapshots.KindCommitted}, nil
	}
	return snapshots.Info{}, errdefs.ErrNotFound
}

func (s *stubSnapshotter) Prepare(_ context.Context, _ string, _ string, _ ...snapshots.Opt) ([]mount.Mount, error) {
	return []mount.Mount{}, nil
}

func (s *stubSnapshotter) Commit(_ context.Context, name, _ string, _ ...snapshots.Opt) error {
	if s.committed == nil {
		s.committed = map[string]bool{}
	}
	s.committed[name] = true
	return nil
}

func (s *stubSnapshotter) Remove(_ context.Context, _ string) error { return nil }

type stubApplier struct {
	diff.Applier
	calls int
}

func (a *stubApplier) Apply(_ context.Context, desc ocispec.Descriptor, _ []mount.Mount, _ ...diff.ApplyOpt) (ocispec.Descriptor, error) {
	a.calls++
	return desc, nil
}

// --- Zero-RAM synthetic fs.FS for H9 (pkg/oci GIDFromFS / openUserFile) ---

type synthGroupFS struct {
	regular bool
	size    int64
}

func (s synthGroupFS) Open(name string) (fs.File, error) {
	if name != "etc/group" {
		return nil, fs.ErrNotExist
	}
	return &synthGroupFile{regular: s.regular, total: s.size}, nil
}

type synthGroupFile struct {
	regular bool
	total   int64
	pos     int64
}

const synthGroupHeader = "root:x:0:\n"
const synthGroupLine = "#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" // 64 bytes

func (f *synthGroupFile) Stat() (fs.FileInfo, error) {
	return synthFileInfo{regular: f.regular, size: f.total}, nil
}

func (f *synthGroupFile) Read(p []byte) (int, error) {
	if f.pos >= f.total {
		return 0, io.EOF
	}
	rem := f.total - f.pos
	n := int64(len(p))
	if n > rem {
		n = rem
	}
	for i := int64(0); i < n; i++ {
		idx := f.pos + i
		if idx < int64(len(synthGroupHeader)) {
			p[i] = synthGroupHeader[idx]
		} else {
			off := (idx - int64(len(synthGroupHeader))) % int64(len(synthGroupLine))
			p[i] = synthGroupLine[off]
		}
	}
	f.pos += n
	return int(n), nil
}

func (f *synthGroupFile) Close() error { return nil }

type synthFileInfo struct {
	regular bool
	size    int64
}

func (i synthFileInfo) Name() string       { return "group" }
func (i synthFileInfo) Size() int64        { return i.size }
func (i synthFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (i synthFileInfo) IsDir() bool        { return false }
func (i synthFileInfo) Sys() any           { return nil }
func (i synthFileInfo) Mode() fs.FileMode {
	if i.regular {
		return 0o644
	}
	return fs.ModeNamedPipe | 0o644
}

func buildTarBytes(t *testing.T, entries []struct {
	name string
	body string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}
		if strings.HasSuffix(e.name, "/") {
			hdr.Typeflag = tar.TypeDir
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar write header %s: %v", e.name, err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("tar write body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func evalH1Walk(seen, batch int) int {
	ctx := context.Background()
	makeDescs := func(n int) []ocispec.Descriptor {
		ds := make([]ocispec.Descriptor, n)
		for i := range n {
			ds[i] = ocispec.Descriptor{Digest: digest.FromString(fmt.Sprintf("d-%d", i))}
		}
		return ds
	}
	var err error
	if seen == 0 {
		h := images.HandlerFunc(func(_ context.Context, _ ocispec.Descriptor) ([]ocispec.Descriptor, error) {
			return nil, nil
		})
		err = images.Walk(ctx, h, makeDescs(batch)...)
	} else {
		emitted := false
		h := images.HandlerFunc(func(_ context.Context, _ ocispec.Descriptor) ([]ocispec.Descriptor, error) {
			if !emitted {
				emitted = true
				return makeDescs(batch), nil
			}
			return nil, nil
		})
		err = images.Walk(ctx, h, makeDescs(seen)...)
	}
	if err == nil {
		return 1
	}
	return 0
}

func evalH2Referrer(rawDigest string) int {
	ctx := context.Background()
	mgr := &stubContentManager{}
	child := ocispec.Descriptor{
		Digest: digest.Digest(rawDigest),
		Annotations: map[string]string{
			images.AnnotationManifestSubject: digest.FromString("subject").String(),
		},
	}
	parent := ocispec.Descriptor{Digest: digest.FromString("parent")}
	h := images.SetChildrenLabels(mgr, func(_ context.Context, _ ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		return []ocispec.Descriptor{child}, nil
	})
	if _, err := h.Handle(ctx, parent); err != nil {
		return 0
	}
	for k := range mgr.lastInfo.Labels {
		if strings.HasPrefix(k, "containerd.io/gc.ref.content.referrer.sha256.") {
			return 1
		}
	}
	return 0
}

func evalH3ContentCopy(expectedSize, offset, streamAvail int64) int {
	ctx := context.Background()
	cw := &stubContentWriter{offset: offset}
	// seekReader in content.Copy seeks to offset if offset > 0, so provide offset + streamAvail bytes
	totalStream := streamAvail
	if offset > 0 {
		totalStream = offset + streamAvail
	}
	r := bytes.NewReader(make([]byte, totalStream))
	err := content.Copy(ctx, cw, r, expectedSize, "")
	if err == nil && cw.committed {
		return 1
	}
	return 0
}

func evalH6UnpackManifest(seen, children, numConfigs, numLayers int) int {
	ctx := context.Background()
	cs := &stubUnpackStore{blobs: map[digest.Digest][]byte{}}
	sn := &stubSnapshotter{committed: map[string]bool{}}
	ap := &stubApplier{}
	u, err := unpack.NewUnpacker(ctx, cs, unpack.WithUnpackPlatform(unpack.Platform{
		Platform:    platforms.All,
		Snapshotter: sn,
		Applier:     ap,
	}))
	if err != nil {
		return 0
	}
	phase := 0
	base := images.HandlerFunc(func(_ context.Context, desc ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		if phase == 0 && seen > 0 {
			phase = 1
			out := make([]ocispec.Descriptor, seen)
			for i := range seen {
				out[i] = ocispec.Descriptor{
					MediaType: "application/vnd.example.other",
					Digest:    digest.FromString(fmt.Sprintf("seen-%d", i)),
				}
			}
			return out, nil
		}
		out := make([]ocispec.Descriptor, 0, children)
		for i := range numConfigs {
			out = append(out, ocispec.Descriptor{
				MediaType: ocispec.MediaTypeImageConfig,
				Digest:    digest.FromString(fmt.Sprintf("cfg-%d", i)),
			})
		}
		for i := range numLayers {
			out = append(out, ocispec.Descriptor{
				MediaType: ocispec.MediaTypeImageLayerGzip,
				Digest:    digest.FromString(fmt.Sprintf("lyr-%d", i)),
			})
		}
		for len(out) < children {
			out = append(out, ocispec.Descriptor{
				MediaType: "application/vnd.example.extra",
				Digest:    digest.FromString(fmt.Sprintf("ext-%d", len(out))),
			})
		}
		return out, nil
	})
	uh := u.Unpack(base)
	if seen > 0 {
		idxDesc := ocispec.Descriptor{
			MediaType: ocispec.MediaTypeImageIndex,
			Digest:    digest.FromString("idx"),
		}
		if _, err := uh.Handle(ctx, idxDesc); err != nil {
			return 0
		}
	}
	manDesc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageManifest,
		Digest:    digest.FromString("manifest"),
	}
	if _, err := uh.Handle(ctx, manDesc); err != nil {
		return 0
	}
	return 1
}

func evalH7OpaqueSingleWalk(t *testing.T, markerCount int) int {
	t.Helper()
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	entries := make([]struct {
		name string
		body string
	}, 0, markerCount)
	for range markerCount {
		entries = append(entries, struct {
			name string
			body string
		}{name: "sub/.wh..wh..opq", body: ""})
	}
	tarData := buildTarBytes(t, entries)
	seenOpq := 0
	canary := filepath.Join(sub, "canary.txt")
	filter := func(hdr *tar.Header) (bool, error) {
		if strings.HasSuffix(hdr.Name, ".wh..wh..opq") {
			seenOpq++
			if seenOpq == 2 {
				if err := os.WriteFile(canary, []byte("keep"), 0o644); err != nil {
					return false, err
				}
			}
		}
		return true, nil
	}
	if _, err := archive.Apply(context.Background(), root, bytes.NewReader(tarData), archive.WithFilter(filter), archive.WithNoSameOwner()); err != nil {
		return 0
	}
	if markerCount >= 2 {
		if _, err := os.Stat(canary); err != nil {
			// Canary was deleted by redundant walk
			return 0
		}
	}
	return 1
}

func evalH7WhiteoutTarget(t *testing.T, origBase string) int {
	t.Helper()
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	entries := []struct {
		name string
		body string
	}{{name: "sub/.wh." + origBase, body: ""}}
	tarData := buildTarBytes(t, entries)
	_, err := archive.Apply(context.Background(), root, bytes.NewReader(tarData), archive.WithNoSameOwner())
	if err == nil {
		return 1
	}
	return 0
}

func evalH8WithUser(t *testing.T, rootfsDir, userSpec string) int {
	t.Helper()
	s := &oci.Spec{
		Root:  &specs.Root{Path: rootfsDir},
		Linux: &specs.Linux{},
	}
	c := &containers.Container{}
	err := oci.WithUser(userSpec)(context.Background(), nil, c, s)
	if err == nil {
		return 1
	}
	return 0
}

// Call oci.GIDFromFS with nil filter (matches all groups in user.ParseGroupFilter).
func evalH9UserFileLive(isRegular bool, fileBytes int64) int {
	fsys := synthGroupFS{regular: isRegular, size: fileBytes}
	_, err := oci.GIDFromFS(fsys, nil)
	if err == nil {
		return 1
	}
	return 0
}

func setupUserRootfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatalf("mkdir etc: %v", err)
	}
	passwd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/sh",
		"alice:x:1001:1001:alice:/home/alice:/bin/sh",
		"nobody:x:65534:65534:nobody:/nonexistent:/bin/false",
		"99999999999999999999:x:0:0:evasion:/root:/bin/sh",
		"18446744073709551616:x:0:0:evasion2:/root:/bin/sh",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatalf("write passwd: %v", err)
	}
	return root
}

func TestLayer1A_GoldenVectorsParity(t *testing.T) {
	gf := loadGoldenVectors(t)
	userRootfs := setupUserRootfs(t)

	var rows []parityRow
	for _, v := range gf.Vectors {
		var goBit int
		handled := true
		switch v.Kind {
		case "walk_admit":
			var p struct {
				Seen  int `json:"seen"`
				Batch int `json:"batch"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH1Walk(p.Seen, p.Batch)
		case "referrer_label_admit":
			var p struct {
				Digest string `json:"digest"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH2Referrer(p.Digest)
		case "content_copy_admit":
			var p struct {
				ExpectedSize int64 `json:"expected_size"`
				Offset       int64 `json:"offset"`
				StreamAvail  int64 `json:"stream_avail"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH3ContentCopy(p.ExpectedSize, p.Offset, p.StreamAvail)
		case "unpack_manifest_admit":
			var p struct {
				Seen       int `json:"seen"`
				Children   int `json:"children"`
				NumConfigs int `json:"num_configs"`
				NumLayers  int `json:"num_layers"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH6UnpackManifest(p.Seen, p.Children, p.NumConfigs, p.NumLayers)
		case "opaque_single_walk":
			var p struct {
				MarkerCount int `json:"marker_count"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH7OpaqueSingleWalk(t, p.MarkerCount)
		case "whiteout_target_safe":
			var p struct {
				OrigBase string `json:"orig_base"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH7WhiteoutTarget(t, p.OrigBase)
		case "with_user_admit":
			var p struct {
				UserSpec string `json:"user_spec"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH8WithUser(t, userRootfs, p.UserSpec)
		case "user_file_admit":
			var p struct {
				IsRegular bool  `json:"is_regular"`
				FileBytes int64 `json:"file_bytes"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			goBit = evalH9UserFileLive(p.IsRegular, p.FileBytes)
		case "label_is_reserved":
			var p struct {
				LabelKey string `json:"label_key"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			if labels.IsReserved(p.LabelKey) {
				goBit = 1
			}
		case "ident_validate":
			var p struct {
				Ident string `json:"ident"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			if identifiers.Validate(p.Ident) == nil {
				goBit = 1
			}
		case "label_size_validate":
			var p struct {
				KeyLen int `json:"key_len"`
				ValLen int `json:"val_len"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s params: %v", v.ID, err)
			}
			if labels.Validate(strings.Repeat("k", p.KeyLen), strings.Repeat("v", p.ValLen)) == nil {
				goBit = 1
			}
		default:
			handled = false
		}
		if !handled {
			continue
		}
		agreed := goBit == v.LeanBit
		if !agreed {
			t.Errorf("parity mismatch %s (%s/%s): lean=%d go=%d params=%s", v.ID, v.BugID, v.Kind, v.LeanBit, goBit, string(v.Params))
		}
		rows = append(rows, parityRow{
			ID:      v.ID,
			BugID:   v.BugID,
			Kind:    v.Kind,
			LeanBit: v.LeanBit,
			GoBit:   goBit,
			Agreed:  agreed,
		})
	}
	if len(rows) != 138 {
		t.Fatalf("expected 138 Layer-1A vectors, got %d", len(rows))
	}
	if outPath := os.Getenv("CONTAINERD_PARITY_REPORT_1A"); outPath != "" {
		rep := parityReport1A{Layer: "1A", Total: len(rows), Rows: rows}
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatalf("marshal 1A report: %v", err)
		}
		if err := os.WriteFile(outPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatalf("write 1A report: %v", err)
		}
	}
	_ = errors.New
}
