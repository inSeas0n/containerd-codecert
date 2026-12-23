//go:build containerd_whitebox

package metadata

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/containerd/containerd/v2/pkg/gc"
)

type wbGcGolden struct {
	Vectors []struct {
		ID      string          `json:"id"`
		BugID   string          `json:"bug_id"`
		Kind    string          `json:"kind"`
		Params  json.RawMessage `json:"params"`
		LeanBit int             `json:"lean_bit"`
	} `json:"vectors"`
}

type wbGcRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Kind    string `json:"kind"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

// evalGcLeaseKeep exercises live gcContext.scanRoots over a real BoltDB
// v1/<ns>/leases/<id>/labels bucket for every vector (including revoked leases,
// which are deleted from the BoltDB leases bucket before invoking scanRoots).
func evalGcLeaseKeep(t *testing.T, db *bolt.DB, grantTick, ttl int64, revoked bool, nowTick int64) int {
	t.Helper()
	anchor := time.Now().UTC().Truncate(time.Second)
	if time.Since(anchor) < 2*time.Millisecond {
		time.Sleep(2 * time.Millisecond)
	}
	err := db.Update(func(tx *bolt.Tx) error {
		v1, err := tx.CreateBucketIfNotExists(bucketKeyVersion)
		if err != nil {
			return err
		}
		nbkt, err := v1.CreateBucketIfNotExists([]byte("default"))
		if err != nil {
			return err
		}
		lbkt, err := nbkt.CreateBucketIfNotExists(bucketKeyObjectLeases)
		if err != nil {
			return err
		}
		leaseKey := []byte("lease-1")
		if lbkt.Bucket(leaseKey) != nil {
			if err := lbkt.DeleteBucket(leaseKey); err != nil {
				return err
			}
		}
		if !revoked {
			libkt, err := lbkt.CreateBucket(leaseKey)
			if err != nil {
				return err
			}
			lblbkt, err := libkt.CreateBucket(bucketKeyObjectLabels)
			if err != nil {
				return err
			}
			// Scale each discrete tick to 5 seconds around the live RFC3339 second anchor.
			exp := anchor.Add(time.Duration((grantTick+ttl)-nowTick) * 5 * time.Second)
			if err := lblbkt.Put(labelGCExpire, []byte(exp.Format(time.RFC3339))); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("bolt update: %v", err)
	}

	kept := 0
	err = db.View(func(tx *bolt.Tx) error {
		c := &gcContext{
			backRefs: map[gc.Node][]gc.Node{},
		}
		nc := make(chan gc.Node, 16)
		scanErr := c.scanRoots(context.Background(), tx, nc)
		close(nc)
		if scanErr != nil {
			return scanErr
		}
		for n := range nc {
			if n.Type == ResourceLease && n.Namespace == "default" && n.Key == "lease-1" {
				kept = 1
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scanRoots view: %v", err)
	}
	return kept
}

func TestWhiteboxM3_ExpiredLeaseGcRetention(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "meta.db")
	db, err := bolt.Open(dbPath, 0o600, nil)
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	defer db.Close()

	// Clause 1: boundary expired lease (grant=100, ttl=60, now=160) MUST be skipped by scanRoots
	if keep := evalGcLeaseKeep(t, db, 100, 60, false, 160); keep != 0 {
		t.Errorf("WITNESS_M3_EXPIRED_LEASE_GC_RETENTION: expired lease at now=160 (grant=100, ttl=60) was retained by scanRoots")
	}
	// Clause 2: strictly past-expired lease (now=161) MUST be skipped by scanRoots
	if keep := evalGcLeaseKeep(t, db, 100, 60, false, 161); keep != 0 {
		t.Errorf("WITNESS_M3_EXPIRED_LEASE_GC_RETENTION: past-expired lease at now=161 was retained by scanRoots")
	}
	// Clause 3: active lease at now=159 MUST be emitted as ResourceLease root
	if keep := evalGcLeaseKeep(t, db, 100, 60, false, 159); keep != 1 {
		t.Errorf("WITNESS_M3_EXPIRED_LEASE_GC_RETENTION: active lease at now=159 was falsely expired by scanRoots")
	}
	// Clause 4: revoked/deleted lease bucket MUST NOT be emitted by scanRoots
	if keep := evalGcLeaseKeep(t, db, 100, 60, true, 120); keep != 0 {
		t.Errorf("WITNESS_M3_EXPIRED_LEASE_GC_RETENTION: revoked lease bucket was retained by scanRoots")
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
	var gf wbGcGolden
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}
	var rows []wbGcRow
	for _, v := range gf.Vectors {
		if v.BugID != "M3" {
			continue
		}
		var p struct {
			GrantTick int64 `json:"grant_tick"`
			TTL       int64 `json:"ttl"`
			Revoked   bool  `json:"revoked"`
			NowTick   int64 `json:"now_tick"`
		}
		if err := json.Unmarshal(v.Params, &p); err != nil {
			t.Fatalf("%s: %v", v.ID, err)
		}
		goBit := evalGcLeaseKeep(t, db, p.GrantTick, p.TTL, p.Revoked, p.NowTick)
		agreed := goBit == v.LeanBit
		if !agreed {
			t.Errorf("M3 parity mismatch %s: lean=%d go=%d params=%s", v.ID, v.LeanBit, goBit, string(v.Params))
		}
		rows = append(rows, wbGcRow{
			ID: v.ID, BugID: v.BugID, Kind: v.Kind,
			LeanBit: v.LeanBit, GoBit: goBit, Agreed: agreed,
		})
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatalf("marshal M3 parity: %v", err)
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("write M3 parity: %v", err)
	}
}
