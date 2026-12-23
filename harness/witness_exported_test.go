package harness

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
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

func TestWitnessH1_OciGraphAmplification(t *testing.T) {
	ctx := context.Background()
	calls := 0
	const stopCap = 10150
	h := images.HandlerFunc(func(_ context.Context, _ ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		calls++
		if calls*100 >= stopCap {
			return nil, nil
		}
		children := make([]ocispec.Descriptor, 100)
		for i := range 100 {
			children[i] = ocispec.Descriptor{Digest: digest.FromString(fmt.Sprintf("g-%d-%d", calls, i))}
		}
		return children, nil
	})
	root := ocispec.Descriptor{Digest: digest.FromString("root")}
	err := images.Walk(ctx, h, root)
	if !errors.Is(err, errdefs.ErrResourceExhausted) {
		t.Fatalf("WITNESS_H1_OCI_GRAPH_AMPLIFICATION_UNBOUNDED: expected ErrResourceExhausted, got err=%v calls=%d", err, calls)
	}
}

func TestWitnessH2_MalformedDigestPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("WITNESS_H2_MALFORMED_DIGEST_SLICE_PANIC: recovered panic on malformed digest: %v", r)
		}
	}()
	ctx := context.Background()
	mgr := &stubContentManager{}
	child := ocispec.Descriptor{
		Digest: digest.Digest("sha256:abc"),
		Annotations: map[string]string{
			images.AnnotationManifestSubject: digest.FromString("subj").String(),
		},
	}
	parent := ocispec.Descriptor{Digest: digest.FromString("parent")}
	h := images.SetChildrenLabels(mgr, func(_ context.Context, _ ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		return []ocispec.Descriptor{child}, nil
	})
	if _, err := h.Handle(ctx, parent); err != nil {
		t.Fatalf("WITNESS_H2_MALFORMED_DIGEST_SLICE_PANIC: unexpected error: %v", err)
	}
	for k := range mgr.lastInfo.Labels {
		if strings.HasPrefix(k, "containerd.io/gc.ref.content.referrer.sha256.") {
			t.Fatalf("WITNESS_H2_MALFORMED_DIGEST_SLICE_PANIC: accepted malformed digest label %q", k)
		}
	}
}

func TestWitnessH3_UnboundedLayerStream(t *testing.T) {
	ctx := context.Background()
	cw := &stubContentWriter{offset: 0}
	oversized := bytes.NewReader(make([]byte, 1088))
	err := content.Copy(ctx, cw, oversized, 64, "")
	if !errors.Is(err, errdefs.ErrFailedPrecondition) || cw.committed || cw.written > 65 {
		t.Fatalf("WITNESS_H3_UNBOUNDED_LAYER_STREAM_COMMIT: expected ErrFailedPrecondition with <=65 bytes written, got err=%v committed=%v written=%d", err, cw.committed, cw.written)
	}
}

func TestWitnessH6_UnpackRepetitiveManifests(t *testing.T) {
	ctx := context.Background()
	layerDiffID := digest.FromString("layer-0")
	cfgJSON := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[%q]}}`, layerDiffID.String()))
	cfgDigest := digest.FromBytes(cfgJSON)

	// Clause 1: multi-config amplification exceeding traversal.MaxReferences = 10000
	cs1 := &stubUnpackStore{blobs: map[digest.Digest][]byte{cfgDigest: cfgJSON}}
	sn1 := &stubSnapshotter{committed: map[string]bool{}}
	ap1 := &stubApplier{}
	u1, err := unpack.NewUnpacker(ctx, cs1, unpack.WithUnpackPlatform(unpack.Platform{
		Platform:    platforms.All,
		Snapshotter: sn1,
		Applier:     ap1,
	}))
	if err != nil {
		t.Fatalf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: NewUnpacker: %v", err)
	}
	hAmp := u1.Unpack(images.HandlerFunc(func(_ context.Context, _ ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		out := make([]ocispec.Descriptor, 0, 201)
		for i := range 101 {
			out = append(out, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.FromString(fmt.Sprintf("c-%d", i))})
		}
		for i := range 100 {
			out = append(out, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip, Digest: digest.FromString(fmt.Sprintf("l-%d", i))})
		}
		return out, nil
	}))
	_, err = hAmp.Handle(ctx, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString("m-amp")})
	if !errors.Is(err, errdefs.ErrResourceExhausted) {
		t.Errorf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: expected ErrResourceExhausted on amplified manifest, got %v", err)
	}

	// Clause 2: two manifests sharing the same config must trigger only 1 unpack
	cs2 := &stubUnpackStore{blobs: map[digest.Digest][]byte{cfgDigest: cfgJSON}}
	sn2 := &stubSnapshotter{committed: map[string]bool{}}
	ap2 := &stubApplier{}
	u2, err := unpack.NewUnpacker(ctx, cs2, unpack.WithUnpackPlatform(unpack.Platform{
		Platform:    platforms.All,
		Snapshotter: sn2,
		Applier:     ap2,
	}))
	if err != nil {
		t.Fatalf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: NewUnpacker2: %v", err)
	}
	cfgDesc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: cfgDigest, Size: int64(len(cfgJSON))}
	lyrDesc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip, Digest: layerDiffID, Size: 12}
	hDup := u2.Unpack(images.HandlerFunc(func(_ context.Context, desc ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		if images.IsManifestType(desc.MediaType) {
			return []ocispec.Descriptor{cfgDesc, lyrDesc}, nil
		}
		return nil, nil
	}))
	if _, err := hDup.Handle(ctx, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString("m1")}); err != nil {
		t.Errorf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: m1: %v", err)
	}
	if _, err := hDup.Handle(ctx, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString("m2")}); err != nil {
		t.Errorf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: m2: %v", err)
	}
	if _, err := hDup.Handle(ctx, cfgDesc); err != nil {
		t.Errorf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: cfg1: %v", err)
	}
	if _, err := hDup.Handle(ctx, cfgDesc); err != nil {
		t.Errorf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: cfg2: %v", err)
	}
	res, err := u2.Wait()
	if err != nil || res.Unpacks != 1 {
		t.Errorf("WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS: expected 1 unique unpack for shared config, got unpacks=%d err=%v", res.Unpacks, err)
	}
}

func TestWitnessH7_RepeatedOpaqueWhiteout(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	entries := []struct {
		name string
		body string
	}{
		{name: "sub/.wh..wh..opq", body: ""},
		{name: "sub/.wh..wh..opq", body: ""},
	}
	tarData := buildTarBytes(t, entries)
	seen := 0
	canary := filepath.Join(sub, "canary.txt")
	filter := func(hdr *tar.Header) (bool, error) {
		if strings.HasSuffix(hdr.Name, ".wh..wh..opq") {
			seen++
			if seen == 2 {
				if err := os.WriteFile(canary, []byte("must-survive"), 0o644); err != nil {
					return false, err
				}
			}
		}
		return true, nil
	}
	if _, err := archive.Apply(context.Background(), root, bytes.NewReader(tarData), archive.WithFilter(filter), archive.WithNoSameOwner()); err != nil {
		t.Fatalf("WITNESS_H7_REPEATED_OPAQUE_WHITEOUT_REWALK: apply failed: %v", err)
	}
	if _, err := os.Stat(canary); err != nil {
		t.Fatalf("WITNESS_H7_REPEATED_OPAQUE_WHITEOUT_REWALK: second .wh..wh..opq re-walked directory and removed canary: %v", err)
	}
}

func TestWitnessH8_UidOverflowAndRunAsNonRoot(t *testing.T) {
	root := setupUserRootfs(t)
	// Clause 1 (CVE-2024-40635): 2^32 overflows uint32 to UID 0
	s1 := &oci.Spec{Root: &specs.Root{Path: root}, Linux: &specs.Linux{}}
	if err := oci.WithUser("4294967296:1000")(context.Background(), nil, &containers.Container{}, s1); err == nil {
		t.Errorf("WITNESS_H8_UID_OVERFLOW_RUNASNONROOT_EVASION: accepted 4294967296:1000 wrapping to UID=%d", s1.Process.User.UID)
	}
	// Clause 2 (CVE-2026-46680): strconv.ErrRange must fail closed instead of falling through to /etc/passwd UID 0
	s2 := &oci.Spec{Root: &specs.Root{Path: root}, Linux: &specs.Linux{}}
	if err := oci.WithUser("99999999999999999999")(context.Background(), nil, &containers.Container{}, s2); err == nil {
		t.Errorf("WITNESS_H8_UID_OVERFLOW_RUNASNONROOT_EVASION: ErrRange numeric user evaded runAsNonRoot -> UID=%d", s2.Process.User.UID)
	}
}

func TestWitnessH9_UnboundedUserGroupFile(t *testing.T) {
	fsys := synthGroupFS{regular: true, size: (10 << 20) + 64}
	gid, err := oci.GIDFromFS(fsys, nil)
	if err == nil {
		t.Errorf("WITNESS_H9_UNBOUNDED_USER_GROUP_FILE_DOS: parsed oversized 10MiB+64 /etc/group without error (gid=%d)", gid)
	}
}

func TestWitnessH10_ReservedLabelSmuggling(t *testing.T) {
	if !labels.IsReserved("containerd.io/gc.root") {
		t.Errorf("WITNESS_H10_RESERVED_LABEL_SMUGGLING: failed to classify containerd.io/gc.root as reserved")
	}
	if !labels.IsReserved("io.cri-containerd.sandbox.metadata") {
		t.Errorf("WITNESS_H10_RESERVED_LABEL_SMUGGLING: failed to classify io.cri-containerd.* as reserved")
	}
	if labels.IsReserved("com.example.app") {
		t.Errorf("WITNESS_H10_RESERVED_LABEL_SMUGGLING: false positive on ordinary user label")
	}
}

func TestWitnessM1_IdentifierPathTraversal(t *testing.T) {
	if err := identifiers.Validate("../escape"); err == nil {
		t.Errorf("WITNESS_M1_IDENTIFIER_PATH_TRAVERSAL: accepted path traversal identifier '../escape'")
	}
	if err := identifiers.Validate(strings.Repeat("a", 77)); err == nil {
		t.Errorf("WITNESS_M1_IDENTIFIER_PATH_TRAVERSAL: accepted 77-byte identifier exceeding maxLength=76")
	}
	if err := identifiers.Validate("k8s.io"); err != nil {
		t.Errorf("WITNESS_M1_IDENTIFIER_PATH_TRAVERSAL: rejected valid identifier 'k8s.io': %v", err)
	}
}
