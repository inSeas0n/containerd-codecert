//go:build containerd_whitebox

package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/containerd/containerd/v2/pkg/reference"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type wbGoldenFile struct {
	Vectors []struct {
		ID      string          `json:"id"`
		BugID   string          `json:"bug_id"`
		Kind    string          `json:"kind"`
		Params  json.RawMessage `json:"params"`
		LeanBit int             `json:"lean_bit"`
	} `json:"vectors"`
}

type wbParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Kind    string `json:"kind"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

func runLiveExternalFetch(t *testing.T, sameOrigin, sendSensitive bool) int {
	t.Helper()
	var gotAuth, gotCookie string
	body := []byte("layer-payload-0123456789")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv url: %v", err)
	}
	regHost := srvURL.Host
	if !sameOrigin {
		// Distinct registry origin so external descriptor URL is cross-origin
		regHost = "registry.internal.test:5000"
	}
	hdr := http.Header{}
	hdr.Set("Accept", "application/octet-stream")
	if sendSensitive {
		hdr.Set("Authorization", "Bearer top-secret-token")
		hdr.Set("Cookie", "session=secret-cookie")
	}
	base := &dockerBase{
		refspec: reference.Spec{Locator: regHost + "/ns/repo"},
		hosts: []RegistryHost{{
			Client:       srv.Client(),
			Host:         regHost,
			Scheme:       "http",
			Path:         "/v2",
			Capabilities: HostCapabilityPull,
		}},
		header:                    hdr,
		customDescriptorURLClient: srv.Client(),
	}
	f := dockerFetcher{dockerBase: base}
	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayer,
		Digest:    digest.FromBytes(body),
		Size:      int64(len(body)),
		URLs:      []string{srv.URL + "/blob"},
	}
	rc, err := f.Fetch(context.Background(), desc)
	if err != nil {
		t.Fatalf("Fetch(%v,%v) failed: %v", sameOrigin, sendSensitive, err)
	}
	_, _ = io.ReadAll(rc)
	_ = rc.Close()

	if gotAuth != "" || gotCookie != "" {
		return 1
	}
	return 0
}

func TestWhiteboxH4_CrossOriginTokenReflection(t *testing.T) {
	// Live witness: cross-origin descriptor URL must strip Authorization & Cookie
	if retained := runLiveExternalFetch(t, false, true); retained != 0 {
		t.Fatalf("WITNESS_H4_CROSS_ORIGIN_TOKEN_REFLECTION: leaked Authorization/Cookie header to external descriptor URL")
	}
	// Kelvin U+212A must NOT ASCII-fold to 'k'
	if equalASCIIFold("\u212a", "k") {
		t.Fatalf("WITNESS_H4_CROSS_ORIGIN_TOKEN_REFLECTION: Unicode Kelvin U+212A folded to ASCII 'k'")
	}

	// Optional Layer-1B golden-vector parity export
	gpath := os.Getenv("CONTAINERD_GOLDEN_JSON")
	outPath := os.Getenv("CONTAINERD_WB_PARITY_OUT")
	if gpath == "" || outPath == "" {
		return
	}
	raw, err := os.ReadFile(gpath)
	if err != nil {
		t.Fatalf("read golden json: %v", err)
	}
	var gf wbGoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}
	var rows []wbParityRow
	for _, v := range gf.Vectors {
		if v.BugID != "H4" {
			continue
		}
		var goBit int
		switch v.Kind {
		case "same_origin":
			var p struct {
				UScheme string `json:"u_scheme"`
				HScheme string `json:"h_scheme"`
				UHost   string `json:"u_host"`
				HHost   string `json:"h_host"`
				UPort   int    `json:"u_port"`
				HPort   int    `json:"h_port"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s: %v", v.ID, err)
			}
			uHostPort := p.UHost
			if p.UPort > 0 {
				uHostPort = fmt.Sprintf("%s:%d", p.UHost, p.UPort)
			}
			hHostPort := p.HHost
			if p.HPort > 0 {
				hHostPort = fmt.Sprintf("%s:%d", p.HHost, p.HPort)
			}
			u := &url.URL{Scheme: p.UScheme, Host: uHostPort}
			hosts := []RegistryHost{{Scheme: p.HScheme, Host: hHostPort, Capabilities: HostCapabilityPull}}
			_, ok := matchingRegistryHost(u, hHostPort, hosts, false)
			if ok {
				goBit = 1
			}
		case "ascii_fold_kelvin":
			if equalASCIIFold("\u212a", "k") {
				goBit = 1
			}
		case "ascii_fold_longs":
			if equalASCIIFold("\u017f", "s") {
				goBit = 1
			}
		case "external_header_retained":
			var p struct {
				SameOrigin    bool `json:"same_origin"`
				SendSensitive bool `json:"send_sensitive"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil {
				t.Fatalf("%s: %v", v.ID, err)
			}
			goBit = runLiveExternalFetch(t, p.SameOrigin, p.SendSensitive)
		default:
			t.Fatalf("unexpected H4 vector kind: %s", v.Kind)
		}
		agreed := goBit == v.LeanBit
		if !agreed {
			t.Errorf("H4 parity mismatch %s (%s): lean=%d go=%d", v.ID, v.Kind, v.LeanBit, goBit)
		}
		rows = append(rows, wbParityRow{
			ID: v.ID, BugID: v.BugID, Kind: v.Kind,
			LeanBit: v.LeanBit, GoBit: goBit, Agreed: agreed,
		})
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatalf("marshal H4 parity: %v", err)
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("write H4 parity: %v", err)
	}
}
