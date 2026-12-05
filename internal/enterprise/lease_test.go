package enterprise

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
)

func TestRequestLeaseUsesBearerAndParsesGrant(t *testing.T) {
	var (
		mu     sync.Mutex
		auth   string
		body   []byte
		path   string
		method string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		auth = r.Header.Get("Authorization")
		body = raw
		path = r.URL.Path
		method = r.Method
		mu.Unlock()
		_, _ = io.WriteString(w, `{"lease_id":"lease-1","granted_usd":10,"expires_at":"2026-12-04T13:00:00Z"}`)
	}))
	defer server.Close()

	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token-value",
		Client:          server.Client(),
		Now:             fixedNow,
		BatchInterval:   time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	lease, err := client.RequestLease(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if lease.ID != "lease-1" || lease.GrantedUSD != 10 ||
		!lease.ExpiresAt.Equal(time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)) {
		t.Fatalf("lease = %+v", lease)
	}

	mu.Lock()
	gotAuth, gotBody, gotPath, gotMethod := auth, append([]byte(nil), body...), path, method
	mu.Unlock()
	if gotMethod != http.MethodPost || gotPath != "/v1/lease" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer team-token-value" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	var request struct {
		RequestedUSD float64 `json:"requested_usd"`
	}
	if err := json.Unmarshal(gotBody, &request); err != nil || request.RequestedUSD != 5 {
		t.Fatalf("request body = %s / %v", gotBody, err)
	}
	if strings.Contains(string(gotBody), "team-token-value") ||
		strings.Contains(string(gotBody), "prompt") {
		t.Fatalf("lease request leaked sensitive data: %s", gotBody)
	}
}

func TestLeaseManagerCachesAllowanceAndRenewsAt80(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var grants int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&grants, 1)
		_, _ = io.WriteString(w, `{"lease_id":"lease-1","granted_usd":10,"expires_at":"2026-12-04T13:00:00Z"}`)
	}))
	defer server.Close()
	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token",
		Client:          server.Client(),
		Now:             func() time.Time { return now },
		BatchInterval:   time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	spend := 0.0
	manager := NewLeaseManager(LeaseOptions{
		Client:       client,
		Spend:        func() float64 { return spend },
		RequestedUSD: 5,
		Now:          func() time.Time { return now },
		PollInterval: time.Hour,
	})
	manager.renew(context.Background())
	if session, _, _ := manager.TopUps(); session != 10 {
		t.Fatalf("initial allowance = %v", session)
	}
	spend = 9
	if session, _, _ := manager.TopUps(); session != 1 {
		t.Fatalf("remaining allowance = %v", session)
	}
	if !manager.shouldRenew() {
		t.Fatal("80% utilization did not request renewal")
	}
	manager.renew(context.Background())
	if session, _, _ := manager.TopUps(); session != 11 {
		t.Fatalf("renewed allowance = %v", session)
	}
	if manager.shouldRenew() {
		t.Fatal("renewed allowance should not immediately renew again")
	}
	if got := atomic.LoadInt32(&grants); got != 2 {
		t.Fatalf("lease requests = %d", got)
	}

	now = now.Add(2 * time.Hour)
	if session, _, _ := manager.TopUps(); session != 0 {
		t.Fatalf("expired lease still grants %v", session)
	}
}

func TestLeaseManagerFailsOpen(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token",
		Client:          server.Client(),
		Now:             fixedNow,
		BatchInterval:   time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	manager := NewLeaseManager(LeaseOptions{
		Client: client,
		Spend:  func() float64 { return 0 },
		Now:    fixedNow,
		Warn:   io.Discard,
	})
	manager.renew(context.Background())
	if session, _, _ := manager.TopUps(); session != 0 {
		t.Fatalf("failed lease granted %v", session)
	}
}

func TestClientBatchesEventsAndDropsOldest(t *testing.T) {
	received := make(chan []byte, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		select {
		case received <- raw:
		default:
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token",
		Client:          server.Client(),
		Now:             fixedNow,
		BatchInterval:   20 * time.Millisecond,
		EventBufferSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.Notify(audit.Event{EventType: audit.EventSecretBlocked, SecretType: "FIRST"})
	client.Notify(audit.Event{EventType: audit.EventSecretBlocked, SecretType: "SECOND"})
	client.Notify(audit.Event{EventType: audit.EventLoopTrip, Model: "gpt-4o"})
	client.Close()

	var body []byte
	select {
	case body = <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("control plane received no batch")
	}
	var envelope struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Events) != 2 {
		t.Fatalf("batched events = %+v", envelope.Events)
	}
	if envelope.Events[0].SecretType != "SECOND" || envelope.Events[1].EventType != audit.EventLoopTrip {
		t.Fatalf("drop-oldest failed: %+v", envelope.Events)
	}
}
