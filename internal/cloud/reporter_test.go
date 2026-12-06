package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func newTestReporter(t *testing.T, handler http.HandlerFunc) (*Reporter, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	client, err := NewClient(Credentials{CloudURL: server.URL, Token: "tok_test"}, server.Client())
	if err != nil {
		server.Close()
		t.Fatalf("NewClient() error: %v", err)
	}
	return NewReporter(client, time.Hour), server
}

func TestReporterIsBoundedDropOldest(t *testing.T) {
	reporter, server := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	defer server.Close()

	for i := 0; i <= MaxQueuedEvents; i++ {
		reporter.Record(Event{EventType: "session_summary"})
	}
	if got := reporter.Dropped(); got != 1 {
		t.Fatalf("Dropped() = %d, want 1", got)
	}
	if buffered := len(reporter.take(MaxQueuedEvents + 1)); buffered != MaxQueuedEvents {
		t.Fatalf("buffered events = %d, want %d", buffered, MaxQueuedEvents)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := reporter.Close(ctx); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
}

func TestReporterFlushesInBatches(t *testing.T) {
	var mu sync.Mutex
	var batches []int
	reporter, server := newTestReporter(t, func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Events []Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch: %v", err)
		}
		mu.Lock()
		batches = append(batches, len(payload.Events))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	})
	defer server.Close()

	total := MaxBatchEvents + 7
	for i := 0; i < total; i++ {
		reporter.Record(Event{EventType: "session_summary"})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := reporter.Close(ctx); err != nil {
		t.Fatalf("Close() error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 2 || batches[0] != MaxBatchEvents || batches[1] != 7 {
		t.Fatalf("batches = %v, want [%d 7]", batches, MaxBatchEvents)
	}
}

func TestNilReporterIsSafe(t *testing.T) {
	var reporter *Reporter
	reporter.Record(Event{EventType: "loop_trip"})
	if got := reporter.Dropped(); got != 0 {
		t.Fatalf("Dropped() = %d", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := reporter.Close(ctx); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
}
