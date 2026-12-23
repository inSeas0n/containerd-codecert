//go:build containerd_whitebox

package unpack

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/labels"
)

type wbUnpackGolden struct {
	Vectors []struct {
		ID      string          `json:"id"`
		BugID   string          `json:"bug_id"`
		Kind    string          `json:"kind"`
		Params  json.RawMessage `json:"params"`
		LeanBit int             `json:"lean_bit"`
	} `json:"vectors"`
}

type wbUnpackRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Kind    string `json:"kind"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

func TestWhiteboxM2_LabelSizeAndSnapMap(t *testing.T) {
	// Clause 1: labels.Validate enforces 4096-byte total key+value cap
	if err := labels.Validate(strings.Repeat("k", 100), strings.Repeat("v", 4000)); err == nil {
		t.Errorf("WITNESS_M2_LABEL_SIZE_AND_SNAPMAP_BYPASS: labels.Validate accepted 4100-byte key+value")
	}
	// Clause 2: layerSnapshotLabels strips uidmapping and gidmapping annotations
	ann := map[string]string{
		snapshots.LabelSnapshotUIDMapping: "0:100000:65536",
		snapshots.LabelSnapshotGIDMapping: "0:100000:65536",
		"containerd.io/snapshot/user.tag": "ok",
	}
	out := layerSnapshotLabels(ann)
	if _, hasUID := out[snapshots.LabelSnapshotUIDMapping]; hasUID {
		t.Errorf("WITNESS_M2_LABEL_SIZE_AND_SNAPMAP_BYPASS: layerSnapshotLabels retained LabelSnapshotUIDMapping")
	}
	if _, hasGID := out[snapshots.LabelSnapshotGIDMapping]; hasGID {
		t.Errorf("WITNESS_M2_LABEL_SIZE_AND_SNAPMAP_BYPASS: layerSnapshotLabels retained LabelSnapshotGIDMapping")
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
	var gf wbUnpackGolden
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}
	var rows []wbUnpackRow
	for _, v := range gf.Vectors {
		if v.Kind != "snap_label_strip_safe" {
			continue
		}
		var p struct {
			CaseTag string `json:"case_tag"`
		}
		if err := json.Unmarshal(v.Params, &p); err != nil {
			t.Fatalf("%s: %v", v.ID, err)
		}
		m := map[string]string{}
		switch p.CaseTag {
		case "uid_and_user":
			m[snapshots.LabelSnapshotUIDMapping] = "0:1:1"
			m["containerd.io/snapshot/u"] = "1"
		case "gid_and_user":
			m[snapshots.LabelSnapshotGIDMapping] = "0:1:1"
			m["containerd.io/snapshot/u"] = "1"
		case "both_maps":
			m[snapshots.LabelSnapshotUIDMapping] = "0:1:1"
			m[snapshots.LabelSnapshotGIDMapping] = "0:1:1"
		case "only_user":
			m["containerd.io/snapshot/u"] = "1"
		default:
			t.Fatalf("unknown case_tag: %s", p.CaseTag)
		}
		res := layerSnapshotLabels(m)
		_, hasUID := res[snapshots.LabelSnapshotUIDMapping]
		_, hasGID := res[snapshots.LabelSnapshotGIDMapping]
		goBit := 0
		if !hasUID && !hasGID {
			goBit = 1
		}
		agreed := goBit == v.LeanBit
		if !agreed {
			t.Errorf("M2 snap parity mismatch %s (%s): lean=%d go=%d", v.ID, p.CaseTag, v.LeanBit, goBit)
		}
		rows = append(rows, wbUnpackRow{
			ID: v.ID, BugID: v.BugID, Kind: v.Kind,
			LeanBit: v.LeanBit, GoBit: goBit, Agreed: agreed,
		})
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatalf("marshal M2 parity: %v", err)
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("write M2 parity: %v", err)
	}
}
