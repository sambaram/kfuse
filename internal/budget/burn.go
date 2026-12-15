package budget

import (
	"fmt"
	"math"
	"sort"
	"time"
)

const completedChargeRingCap = 8

type burnBucket struct {
	unixSec int64
	usd     float64
}

// SetBurnFuse configures USD/hour burn breakers. Zero maxHourly and multiplier
// disables the corresponding check. windowSec is the sliding window length in
// seconds; it must be at least 1 when either fuse is enabled.
func (t *Tracker) SetBurnFuse(maxHourly, multiplier float64, windowSec int) error {
	if maxHourly < 0 || math.IsNaN(maxHourly) || math.IsInf(maxHourly, 0) {
		return fmt.Errorf("max hourly rate must be a non-negative finite USD amount")
	}
	if multiplier < 0 || math.IsNaN(multiplier) || math.IsInf(multiplier, 0) {
		return fmt.Errorf("burn rate multiplier must be a non-negative finite number")
	}
	if windowSec < 0 {
		return fmt.Errorf("burn rate window must be a non-negative integer")
	}
	enabled := maxHourly > 0 || multiplier > 0
	if enabled && windowSec < 1 {
		return fmt.Errorf("burn rate window must be at least 1 second when a burn fuse is enabled")
	}
	if !enabled && windowSec == 0 {
		windowSec = 300
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.maxHourlyRate = maxHourly
	t.burnRateMultiplier = multiplier
	t.burnWindowSec = windowSec
	if enabled && len(t.burnBuckets) != windowSec {
		t.burnBuckets = make([]burnBucket, windowSec)
	}
	if !enabled {
		t.burnBuckets = nil
	}
	if len(t.completedChargeRates) == 0 {
		t.completedChargeRates = make([]float64, completedChargeRingCap)
	}
	return nil
}

func (t *Tracker) burnFuseEnabledLocked() bool {
	return (t.maxHourlyRate > 0 || t.burnRateMultiplier > 0) && t.burnWindowSec > 0 && len(t.burnBuckets) > 0
}

func (t *Tracker) addBurnChargeLocked(cost float64, nowSec int64) {
	if !t.burnFuseEnabledLocked() || cost <= 0 {
		return
	}
	t.addToBurnBucketLocked(cost, nowSec)
	t.pushCompletedChargeLocked(cost, nowSec)
}

func (t *Tracker) addToBurnBucketLocked(usd float64, nowSec int64) {
	if len(t.burnBuckets) == 0 {
		return
	}
	window := int64(len(t.burnBuckets))
	// Go's remainder keeps the dividend's sign. A pre-epoch clock must not
	// become a negative slice index.
	idx64 := nowSec % window
	if idx64 < 0 {
		idx64 += window
	}
	idx := int(idx64)
	if t.burnBuckets[idx].unixSec != nowSec {
		t.burnBuckets[idx] = burnBucket{unixSec: nowSec, usd: usd}
		return
	}
	t.burnBuckets[idx].usd += usd
}

func (t *Tracker) pushCompletedChargeLocked(cost float64, nowSec int64) {
	if cost <= 0 {
		return
	}
	if len(t.completedChargeRates) == 0 {
		t.completedChargeRates = make([]float64, completedChargeRingCap)
	}
	delta := int64(1)
	if t.lastChargeUnix > 0 && nowSec > t.lastChargeUnix {
		delta = nowSec - t.lastChargeUnix
	}
	t.lastChargeUnix = nowSec
	implied := (cost / float64(delta)) * 3600
	cap := len(t.completedChargeRates)
	if t.completedChargeCount < cap {
		t.completedChargeRates[t.completedChargeCount] = implied
		t.completedChargeCount++
		return
	}
	copy(t.completedChargeRates, t.completedChargeRates[1:])
	t.completedChargeRates[cap-1] = implied
}

func (t *Tracker) burnWouldTripLocked(extraUSD float64, nowSec int64) bool {
	if !t.burnFuseEnabledLocked() {
		return false
	}
	rate := t.projectedHourlyRateLocked(extraUSD, nowSec)
	if t.maxHourlyRate > 0 && rate > t.maxHourlyRate+1e-12 {
		return true
	}
	if t.burnRateMultiplier <= 0 || t.completedChargeCount < 5 {
		return false
	}
	median := medianCompletedRatesLocked(t.completedChargeRates, t.completedChargeCount)
	if median <= 0 {
		return false
	}
	return rate > t.burnRateMultiplier*median+1e-12
}

func (t *Tracker) projectedHourlyRateLocked(extraUSD float64, nowSec int64) float64 {
	window := int64(len(t.burnBuckets))
	if window == 0 {
		return 0
	}
	cutoff := nowSec - window + 1
	var spend float64
	oldest := int64(0)
	found := false
	for _, bucket := range t.burnBuckets {
		if bucket.usd <= 0 || bucket.unixSec < cutoff {
			continue
		}
		spend += bucket.usd
		if !found || bucket.unixSec < oldest {
			oldest = bucket.unixSec
			found = true
		}
	}
	spend += extraUSD
	if spend <= 0 {
		return 0
	}
	effective := int64(1)
	if found {
		span := nowSec - oldest
		if span < 1 {
			span = 1
		}
		if span >= window {
			effective = window
		} else {
			effective = span
		}
	}
	return spend * (3600.0 / float64(effective))
}

func medianCompletedRatesLocked(rates []float64, count int) float64 {
	if count <= 0 || len(rates) == 0 {
		return 0
	}
	if count > len(rates) {
		count = len(rates)
	}
	buf := make([]float64, count)
	copy(buf, rates[:count])
	sort.Float64s(buf)
	mid := count / 2
	if count%2 == 1 {
		return buf[mid]
	}
	return (buf[mid-1] + buf[mid]) / 2
}

func (t *Tracker) nowUnixLocked() int64 {
	if t.burnTestNow != 0 {
		return t.burnTestNow
	}
	return time.Now().Unix()
}

// SetBurnClockForTest pins burn sampling to one unix second. Zero restores time.Now.
func (t *Tracker) SetBurnClockForTest(unixSec int64) {
	t.mu.Lock()
	t.burnTestNow = unixSec
	t.mu.Unlock()
}
