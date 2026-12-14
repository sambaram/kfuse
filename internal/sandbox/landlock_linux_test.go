//go:build linux

package sandbox

import "testing"

func TestLandlockABIProbe(t *testing.T) {
	abi := LandlockABI()
	if abi < 0 {
		t.Fatalf("ABI = %d", abi)
	}
	if abi > 0 {
		if mask := fsAccessMask(abi); mask == 0 {
			t.Fatal("filesystem access mask is empty")
		}
		if ro := readOnlyMask(abi); ro&^fsAccessMask(abi) != 0 {
			t.Fatal("read-only mask is not a subset of the handled mask")
		}
	} else {
		t.Log("Landlock unavailable on this kernel; graceful fallback is expected")
	}
}

func TestApplyRejectsMissingWorkspaceWhenLandlockPresent(t *testing.T) {
	if LandlockABI() == 0 {
		t.Skip("Landlock unavailable")
	}
	err := Apply(BuildSpec(t.TempDir()+"/does-not-exist", nil, false, 0))
	if err == nil {
		t.Fatal("expected an error for a missing workspace")
	}
}
