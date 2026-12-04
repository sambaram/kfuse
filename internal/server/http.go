package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPConfig wires the authenticated organization API.
type HTTPConfig struct {
	Policies *PolicyManager
	Store    *EventStore
	AdminKey string
	Now      func() time.Time
}

type httpAPI struct {
	policies *PolicyManager
	store    *EventStore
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
	api := &httpAPI{
		policies: cfg.Policies,
		store:    cfg.Store,
		adminKey: cfg.AdminKey,
		now:      cfg.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/policy", api.getPolicy)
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

	var submitted SubmittedEvent
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&submitted); err != nil {
		writeAPIError(w, http.StatusBadRequest, "event payload must be one sanitized JSON object")
		return
	}
	if err := ensureJSONEOF(decoder); err != nil {
		writeAPIError(w, http.StatusBadRequest, "event payload must contain exactly one JSON object")
		return
	}
	event, err := NewEvent(submitted, developer, a.now())
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.Append(event); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "could not store sanitized event")
		return
	}
	writeJSONResponse(w, http.StatusCreated, map[string]string{"status": "accepted"})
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
