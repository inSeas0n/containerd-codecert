//go:build containerd_whitebox

package archive

import (
	"encoding/json"
	"io"
	"os"
	"testing"
)

type wbArchiveGolden struct {
	Vectors []struct {
		ID      string          `json:"id"`
		BugID   string          `json:"bug_id"`
		Kind    string          `json:"kind"`
		Params  json.RawMessage `json:"params"`
		LeanBit int             `json:"lean_bit"`
	} `json:"vectors"`
}

type wbArchiveRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Kind    string `json:"kind"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

// syntheticJSONReader streams a valid JSON object of exact length `total` without large allocations.
type syntheticJSONReader struct {
	total int64
	pos   int64
}

func (r *syntheticJSONReader) Read(p []byte) (int, error) {
	if r.pos >= r.total {
		return 0, io.EOF
	}
	rem := r.total - r.pos
	n := int64(len(p))
	if n > rem {
		n = rem
	}
	if r.total == 2 {
		const s = "{}"
		for i := int64(0); i < n; i++ {
			p[i] = s[r.pos+i]
		}
		r.pos += n
		return int(n), nil
	}
	const prefix = `{"p":"`
	const suffix = `"}`
	for i := int64(0); i < n; i++ {
		idx := r.pos + i
		if idx < int64(len(prefix)) {
			p[i] = prefix[idx]
		} else if idx >= r.total-int64(len(suffix)) {
			p[i] = suffix[idx-(r.total-int64(len(suffix)))]
		} else {
			p[i] = 'a'
		}
	}
	r.pos += n
	return int(n), nil
}

func TestWhiteboxH5_ArchiveJsonUnboundedRead(t *testing.T) {
	// Live witness: > 20 MiB JSON document must be rejected by onUntarJSON
	var dst map[string]string
	r := &syntheticJSONReader{total: jsonLimit + 1024}
	if err := onUntarJSON(r, &dst); err == nil {
		t.Fatalf("WITNESS_H5_ARCHIVE_JSON_UNBOUNDED_READ: onUntarJSON decoded %d-byte JSON exceeding 20 MiB cap", jsonLimit+1024)
	}

	gpath := os.Getenv("CONTAINERD_GOLDEN_JSON")
	outPath := os.Getenv("CONTAINERD_WB_PARITY_OUT")
	if gpath == "" || outPath == "" {
		return
	}
	raw, err := os.ReadFile(gpath)
	if err != nil {
		t.Fatalf("read golden json: %v", err)
	}
	var gf wbArchiveGolden
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}
	var rows []wbArchiveRow
	for _, v := range gf.Vectors {
		if v.BugID != "H5" {
			continue
		}
		var p struct {
			JSONBytes int64 `json:"json_bytes"`
		}
		if err := json.Unmarshal(v.Params, &p); err != nil {
			t.Fatalf("%s: %v", v.ID, err)
		}
		var obj map[string]string
		err := onUntarJSON(&syntheticJSONReader{total: p.JSONBytes}, &obj)
		goBit := 0
		if err == nil {
			goBit = 1
		}
		agreed := goBit == v.LeanBit
		if !agreed {
			t.Errorf("H5 parity mismatch %s (bytes=%d): lean=%d go=%d err=%v", v.ID, p.JSONBytes, v.LeanBit, goBit, err)
		}
		rows = append(rows, wbArchiveRow{
			ID: v.ID, BugID: v.BugID, Kind: v.Kind,
			LeanBit: v.LeanBit, GoBit: goBit, Agreed: agreed,
		})
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatalf("marshal H5 parity: %v", err)
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("write H5 parity: %v", err)
	}
}
