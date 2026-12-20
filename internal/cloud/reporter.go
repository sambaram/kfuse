package cloud

import (
	"context"
	"sync"
	"time"
)

// Event is one sanitized audit record uploaded to the control plane. The field
// set is closed: no prompt, request body, file path, identity, or secret value
// fits here.
type Event struct {
	Timestamp          string            `json:"timestamp"`
	EventType          string            `json:"event_type"`
	Provider           string            `json:"provider,omitempty"`
	Model              string            `json:"model,omitempty"`
	EstimatedCostUSD   float64           `json:"estimated_cost_usd,omitempty"`
	SecretType         string            `json:"secret_type,omitempty"`
	ActionTaken        string            `json:"action_taken,omitempty"`
	FallbackModel      string            `json:"fallback_model,omitempty"`
	RemainingBudgetUSD float64           `json:"remaining_budget_usd,omitempty"`
	Seq                int64             `json:"seq,omitempty"`
	PrevHash           string            `json:"prev_hash,omitempty"`
	Hash               string            `json:"hash,omitempty"`
	Agent              string            `json:"agent,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

// Reporter buffers sanitized events and uploads them off the proxy path. The
// queue is bounded and drop-oldest, so a slow or unreachable control plane can
// never slow down or block a request.
type Reporter struct {
	client   *Client
	interval time.Duration

	mu      sync.Mutex
	queue   []Event
	dropped uint64

	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// NewReporter starts a background uploader. A zero interval uses
// FlushInterval. A nil client disables reporting.
func NewReporter(client *Client, interval time.Duration) *Reporter {
	if client == nil {
		return nil
	}
	if interval <= 0 {
		interval = FlushInterval
	}
	r := &Reporter{
		client:   client,
		interval: interval,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	go r.run()
	return r
}

// Record queues one sanitized event. It never blocks on the network and drops
// the oldest event when the buffer is full.
func (r *Reporter) Record(event Event) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.queue = append(r.queue, event)
	if len(r.queue) > MaxQueuedEvents {
		r.queue = r.queue[1:]
		r.dropped++
	}
	r.mu.Unlock()
}

// Dropped reports how many events the bounded buffer discarded.
func (r *Reporter) Dropped() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}

// Flush uploads buffered events in batches until the queue is empty.
func (r *Reporter) Flush(ctx context.Context) error {
	if r == nil {
		return nil
	}
	for {
		batch := r.take(MaxBatchEvents)
		if len(batch) == 0 {
			return nil
		}
		if err := r.client.SendEvents(ctx, batch); err != nil {
			return err
		}
	}
}

// Close stops the uploader and makes one final bounded attempt to flush.
func (r *Reporter) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		close(r.stop)
		<-r.done
	})
	return r.Flush(ctx)
}

func (r *Reporter) run() {
	defer close(r.done)
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), DefaultTimeout)
			_ = r.Flush(ctx)
			cancel()
		}
	}
}

func (r *Reporter) take(limit int) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.queue) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(r.queue) {
		limit = len(r.queue)
	}
	batch := make([]Event, limit)
	copy(batch, r.queue[:limit])
	r.queue = r.queue[limit:]
	return batch
}
