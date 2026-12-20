package audit

import (
	"context"
	"math/rand"
	"time"
)

// ShipFunc uploads one batch of hash-chained records. A nil error means the
// control plane accepted the batch.
type ShipFunc func(ctx context.Context, records []Record) error

// Shipper uploads unshipped queue records with exponential backoff and jitter.
type Shipper struct {
	QueuePath  string
	CursorPath string
	Ship       ShipFunc
	MinBackoff time.Duration
	MaxBackoff time.Duration
	Batch      int
}

// Run ships until ctx is cancelled. A failed upload retries; a successful
// upload advances the cursor and rotates acknowledged records.
func (s *Shipper) Run(ctx context.Context) {
	if s == nil || s.Ship == nil {
		return
	}
	if s.MinBackoff <= 0 {
		s.MinBackoff = 500 * time.Millisecond
	}
	if s.MaxBackoff <= 0 {
		s.MaxBackoff = 30 * time.Second
	}
	if s.Batch <= 0 {
		s.Batch = 64
	}
	backoff := s.MinBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		shipped, err := s.once(ctx)
		if err != nil || !shipped {
			sleep := backoff + time.Duration(rand.Int63n(int64(backoff/2)+1))
			timer := time.NewTimer(sleep)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > s.MaxBackoff {
				backoff = s.MaxBackoff
			}
			continue
		}
		backoff = s.MinBackoff
		timer := time.NewTimer(s.MinBackoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Shipper) once(ctx context.Context) (bool, error) {
	cursor, err := ReadCursor(s.CursorPath)
	if err != nil {
		return false, err
	}
	pending, err := Unshipped(s.QueuePath, cursor)
	if err != nil {
		return false, err
	}
	if len(pending) == 0 {
		return true, nil
	}
	if len(pending) > s.Batch {
		pending = pending[:s.Batch]
	}
	if err := s.Ship(ctx, pending); err != nil {
		return false, err
	}
	last := pending[len(pending)-1]
	if err := WriteCursorHash(s.CursorPath, last.Seq, last.Hash); err != nil {
		return false, err
	}
	lastSeq := last.Seq
	if err := RotateAcknowledged(s.QueuePath, lastSeq); err != nil {
		return false, err
	}
	return true, nil
}
