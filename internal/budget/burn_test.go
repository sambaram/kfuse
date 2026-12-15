package budget

import (
	"testing"
)

func testBurnTracker(t *testing.T, maxHourly, multiplier float64) *Tracker {
	t.Helper()
	tracker, err := NewTracker(1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetBurnClockForTest(1_700_000_000)
	if err := tracker.SetBurnFuse(maxHourly, multiplier, 300); err != nil {
		t.Fatal(err)
	}
	return tracker
}

func TestBurnFuseSteadyChargesDoNotTrip(t *testing.T) {
	tracker := testBurnTracker(t, 0, 100)
	for i := 0; i < 6; i++ {
		tracker.SetBurnClockForTest(1_700_000_000 + int64(i))
		if tracker.ChargeUSD(ProviderOpenAI, "m", 0.0001) {
			t.Fatalf("steady charge %d tripped", i+1)
		}
	}
	if tracker.Tripped() {
		t.Fatal("steady series tripped multiplier fuse")
	}
}

func TestBurnFuseSpikeTripsAfterWarmup(t *testing.T) {
	tracker := testBurnTracker(t, 0, 2)
	for i := 0; i < 5; i++ {
		tracker.SetBurnClockForTest(1_700_000_000 + int64(i))
		if tracker.ChargeUSD(ProviderOpenAI, "m", 0.0001) {
			t.Fatalf("warmup charge %d tripped early", i+1)
		}
	}
	tracker.SetBurnClockForTest(1_700_000_010)
	if !tracker.ChargeUSD(ProviderOpenAI, "m", 1.0) {
		t.Fatal("spike did not trip")
	}
	if got := tracker.Snapshot().TripReason; got != "burn_rate" {
		t.Fatalf("trip reason = %q", got)
	}
}

func TestMaxHourlyRateTripsWithoutWarmup(t *testing.T) {
	tracker := testBurnTracker(t, 10, 0)
	if !tracker.ChargeUSD(ProviderOpenAI, "m", 1.0) {
		t.Fatal("large charge did not trip max hourly fuse")
	}
	if got := tracker.Snapshot().TripReason; got != "burn_rate" {
		t.Fatalf("trip reason = %q", got)
	}
}

func TestBurnFuseDisabledNeverTrips(t *testing.T) {
	tracker := testBurnTracker(t, 0, 0)
	for i := 0; i < 6; i++ {
		if tracker.ChargeUSD(ProviderOpenAI, "m", 10) {
			t.Fatal("disabled fuse tripped")
		}
	}
}

func TestBurnFuseRejectsZeroWindowWhenEnabled(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetBurnFuse(1, 0, 0); err == nil {
		t.Fatal("enabled fuse accepted a zero window")
	}
	if err := tracker.SetBurnFuse(0, 2, 0); err == nil {
		t.Fatal("enabled multiplier accepted a zero window")
	}
	if err := tracker.SetBurnFuse(0, 0, 0); err != nil {
		t.Fatal(err)
	}
}

func TestBurnBucketNegativeClockDoesNotPanic(t *testing.T) {
	tracker := testBurnTracker(t, 10, 0)
	tracker.SetBurnClockForTest(-3)
	if tracker.ChargeUSD(ProviderOpenAI, "m", 0.0001) {
		t.Fatal("tiny charge at a negative clock tripped")
	}
	tracker.SetBurnClockForTest(-3)
	if !tracker.ChargeUSD(ProviderOpenAI, "m", 1) {
		t.Fatal("large charge at a negative clock did not trip")
	}
}

func TestPreflightBurnRateRejects(t *testing.T) {
	tracker := testBurnTracker(t, 1, 0)
	_, ok := tracker.PreflightPrice(ProviderOpenAI, "gpt-4o", 50_000_000)
	if ok {
		t.Fatal("preflight allowed burn-rate breach")
	}
	if got := tracker.Snapshot().TripReason; got != "burn_rate" {
		t.Fatalf("trip reason = %q", got)
	}
}
