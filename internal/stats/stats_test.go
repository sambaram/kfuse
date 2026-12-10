package stats

import (
	"math"
	"path/filepath"
	"testing"
)

func TestAddAndFormatSaved(t *testing.T) {
	tests := []struct {
		name       string
		base       Stats
		delta      Delta
		wantSpent  float64
		wantSaved  float64
		wantLoops  int
		wantBlock  int
		wantRuns   int
		wantRedact int
		line       string
	}{
		{
			name: "loops and spend",
			delta: Delta{
				SpentUSD:        1.25,
				SavedUSD:        38.50,
				LoopsCut:        3,
				BlockedThreats:  2,
				BlockedRuns:     1,
				SecretsRedacted: 4,
			},
			wantSpent:  1.25,
			wantSaved:  38.50,
			wantLoops:  3,
			wantBlock:  2,
			wantRuns:   1,
			wantRedact: 4,
			line:       "~$38.50 saved from 3 retry loops cut",
		},
		{
			name: "accumulates and ignores invalid increments",
			base: Stats{
				TotalSpentUSD: 1, EstimatedSavedUSD: 2, LoopsCut: 1,
				BlockedThreats: 1, SecretsRedacted: 1,
			},
			delta: Delta{
				SpentUSD:        -5,
				SavedUSD:        math.NaN(),
				LoopsCut:        1,
				BlockedThreats:  0,
				SecretsRedacted: 2,
			},
			wantSpent:  1,
			wantSaved:  2,
			wantLoops:  2,
			wantBlock:  1,
			wantRedact: 3,
			line:       "~$2.00 saved from 2 retry loops cut",
		},
		{
			name:      "singular loop",
			delta:     Delta{SavedUSD: 0.5, LoopsCut: 1},
			wantSaved: 0.5,
			wantLoops: 1,
			line:      "~$0.50 saved from 1 retry loop cut",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Add(test.base, test.delta)
			if math.Abs(got.TotalSpentUSD-test.wantSpent) > 1e-9 ||
				math.Abs(got.EstimatedSavedUSD-test.wantSaved) > 1e-9 ||
				got.LoopsCut != test.wantLoops ||
				got.BlockedThreats != test.wantBlock ||
				got.BlockedRuns != test.wantRuns ||
				got.SecretsRedacted != test.wantRedact {
				t.Fatalf("stats = %+v", got)
			}
			if line := FormatSaved(got.EstimatedSavedUSD, got.LoopsCut); line != test.line {
				t.Fatalf("saved line = %q, want %q", line, test.line)
			}
		})
	}
}

func TestApplyPersistsCumulativeStats(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".kfuse", "stats.json")
	if _, err := Apply(path, Delta{
		SpentUSD: 1.25, SavedUSD: 38.50, LoopsCut: 3, BlockedThreats: 2, SecretsRedacted: 4,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := Apply(path, Delta{SpentUSD: 0.75, LoopsCut: 1, BlockedRuns: 1, SecretsRedacted: 1})
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(got.TotalSpentUSD-2) > 1e-9 || math.Abs(got.EstimatedSavedUSD-38.50) > 1e-9 {
		t.Fatalf("persisted money = %+v", got)
	}
	if got.LoopsCut != 4 || got.BlockedThreats != 2 || got.BlockedRuns != 1 || got.SecretsRedacted != 5 {
		t.Fatalf("persisted counts = %+v", got)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != got {
		t.Fatalf("reloaded = %+v, want %+v", loaded, got)
	}
	if _, err := Apply("", Delta{SpentUSD: 1}); err == nil {
		t.Fatal("expected empty path error")
	}
}

func TestPathNearUsesStateDirectory(t *testing.T) {
	got, err := PathNear(filepath.Join("tmp", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "stats.json" || filepath.Base(filepath.Dir(got)) != "tmp" {
		t.Fatalf("path = %s", got)
	}
}
