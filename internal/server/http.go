package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

// HTTPConfig wires the authenticated organization API.
type HTTPConfig struct {
	Policies *PolicyManager
	Store    *EventStore
	Leases   *LeaseIssuer
	AdminKey string
	Now      func() time.Time
}

type httpAPI struct {
	policies *PolicyManager
	store    *EventStore
	leases   *LeaseIssuer
	adminKey string
	now      func() time.Time
}

// NewHTTPHandler builds the standalone control-plane handler.
func NewHTTPHandler(cfg HTTPConfig) (http.Handler, error) {
	if cfg.Policies == nil {
		return nil, fmt.Errorf("HTTP API requires a policy manager")
	}
	if cfg.Store == nil {
		return nil, fmt.Errorf("HTTP API requires an event store")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Leases == nil {
		cfg.Leases = NewLeaseIssuer(cfg.Now)
	}
	api := &httpAPI{
		policies: cfg.Policies,
		store:    cfg.Store,
		leases:   cfg.Leases,
		adminKey: cfg.AdminKey,
		now:      cfg.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/policy", api.getPolicy)
	mux.HandleFunc("POST /v1/lease", api.postLease)
	mux.HandleFunc("POST /v1/events", api.postEvent)
	mux.HandleFunc("GET /v1/summary", api.getSummary)
	return mux, nil
}

func (a *httpAPI) getPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.authenticateTeam(r); !ok {
		writeAPIError(w, http.StatusUnauthorized, "unknown team token")
		return
	}
	writeJSONResponse(w, http.StatusOK, a.policies.Snapshot().View())
}

func (a *httpAPI) postEvent(w http.ResponseWriter, r *http.Request) {
	developer, ok := a.authenticateTeam(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unknown team token")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxEventPayloadBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "event payload exceeds 64 KiB")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "could not read event payload")
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		writeAPIError(w, http.StatusBadRequest, "event payload is empty")
		return
	}

	submitted, err := decodeSubmittedEvents(body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "event payload must be sanitized JSON object(s)")
		return
	}
	if len(submitted) == 0 {
		writeAPIError(w, http.StatusBadRequest, "event payload contains no events")
		return
	}
	if len(submitted) > MaxBatchEvents {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "event batch exceeds the limit")
		return
	}
	events := make([]Event, 0, len(submitted))
	for _, item := range submitted {
		event, err := NewEvent(item, developer, a.now())
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		events = append(events, event)
	}
	for _, event := range events {
		if err := a.store.Append(event); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "could not store sanitized event")
			return
		}
	}
	writeJSONResponse(w, http.StatusCreated, map[string]any{
		"status":   "accepted",
		"accepted": len(events),
	})
}

// MaxBatchEvents bounds one batched audit upload.
const MaxBatchEvents = 512

func decodeSubmittedEvents(body []byte) ([]SubmittedEvent, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("event payload is empty")
	}
	if trimmed[0] == '[' {
		var list []SubmittedEvent
		if err := decodeStrictJSON(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var envelope struct {
		Events []SubmittedEvent `json:"events"`
	}
	if err := decodeStrictJSON(trimmed, &envelope); err == nil && envelope.Events != nil {
		return envelope.Events, nil
	}
	var single SubmittedEvent
	if err := decodeStrictJSON(trimmed, &single); err != nil {
		return nil, err
	}
	return []SubmittedEvent{single}, nil
}

func decodeStrictJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	return ensureJSONEOF(decoder)
}

func (a *httpAPI) postLease(w http.ResponseWriter, r *http.Request) {
	developer, ok := a.authenticateTeam(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unknown team token")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "could not read lease request")
		return
	}
	requested := 0.0
	if len(bytes.TrimSpace(body)) > 0 {
		var request struct {
			RequestedUSD float64 `json:"requested_usd"`
		}
		if err := decodeStrictJSON(body, &request); err != nil {
			writeAPIError(w, http.StatusBadRequest, "lease request must be a sanitized JSON object")
			return
		}
		requested = request.RequestedUSD
		if requested < 0 || math.IsNaN(requested) || math.IsInf(requested, 0) {
			writeAPIError(w, http.StatusBadRequest, "requested_usd must be a non-negative finite number")
			return
		}
	}

	policy := a.policies.Snapshot()
	grant := policy.LeaseGrantUSD
	if grant <= 0 {
		grant = policy.DailyBudget
	}
	ttl := policy.LeaseTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	now := a.now()
	if grant <= 0 {
		writeJSONResponse(w, http.StatusOK, leaseResponse{
			GrantedUSD: 0,
			ExpiresAt:  now.Add(ttl).UTC().Format(time.RFC3339),
		})
		return
	}
	if requested > 0 && requested < grant {
		grant = requested
	}
	lease, err := a.leases.Issue(developer, grant, ttl)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "could not issue lease")
		return
	}
	writeJSONResponse(w, http.StatusOK, leaseResponse{
		LeaseID:    lease.ID,
		GrantedUSD: lease.GrantedUSD,
		ExpiresAt:  lease.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

type leaseResponse struct {
	LeaseID    string  `json:"lease_id"`
	GrantedUSD float64 `json:"granted_usd"`
	ExpiresAt  string  `json:"expires_at"`
}

func (a *httpAPI) getSummary(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok || !constantTimeEqual(token, a.adminKey) || a.adminKey == "" {
		writeAPIError(w, http.StatusUnauthorized, "admin authorization required")
		return
	}
	events, err := a.store.ReadAll()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "could not read organization events")
		return
	}
	writeJSONResponse(w, http.StatusOK, AggregateSummary(events, a.now()))
}

func (a *httpAPI) authenticateTeam(r *http.Request) (string, bool) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		return "", false
	}
	return a.policies.DeveloperForToken(token)
}

func bearerToken(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func constantTimeEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return fmt.Errorf("multiple JSON values")
	}
	return err
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="kfuse-server"`)
	}
	writeJSONResponse(w, status, map[string]string{"error": message})
}
