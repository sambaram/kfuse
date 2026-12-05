package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// ModelSpend is one model's accumulated spend.
type ModelSpend struct {
	Model    string  `json:"model"`
	SpendUSD float64 `json:"spend_usd"`
	Events   int     `json:"events"`
}

// PeriodSummary is an organization-wide summary for one time period.
type PeriodSummary struct {
	SpendUSD         float64      `json:"spend_usd"`
	TopModels        []ModelSpend `json:"top_models"`
	SecretLeakBlocks int          `json:"secret_leak_blocks"`
	LoopTrips        int          `json:"loop_trips"`
}

// Summary contains today's and all-time organization totals.
type Summary struct {
	Today   PeriodSummary `json:"today"`
	AllTime PeriodSummary `json:"all_time"`
}

// DeveloperReport is one developer group in the report command.
type DeveloperReport struct {
	Developer        string       `json:"developer"`
	SpendUSD         float64      `json:"spend_usd"`
	ModelBreakdown   []ModelSpend `json:"model_breakdown"`
	SecretLeakBlocks int          `json:"secret_leak_blocks"`
	LoopTrips        int          `json:"loop_trips"`
}

// Report is the aggregated, developer-grouped report written by the CLI.
type Report struct {
	Since      string            `json:"since,omitempty"`
	Developers []DeveloperReport `json:"developers"`
}

type developerAccumulator struct {
	developer string
	spend     float64
	models    map[string]*ModelSpend
	blocks    int
	trips     int
}

// BuildReport aggregates events by developer and applies an optional local
// midnight cutoff. Spend uses session summaries to avoid double counting the
// cumulative cost carried by budget-trip events.
func BuildReport(events []Event, since *time.Time) (Report, error) {
	report := Report{Developers: []DeveloperReport{}}
	if since != nil {
		report.Since = since.Format("2006-01-02")
	}
	grouped := make(map[string]*developerAccumulator)
	for _, event := range events {
		stamp, err := time.Parse(time.RFC3339, event.Timestamp)
		if err != nil {
			return Report{}, fmt.Errorf("invalid event timestamp %q", event.Timestamp)
		}
		if since != nil && stamp.Before(*since) {
			continue
		}
		developer := event.Developer
		if developer == "" {
			developer = "(unknown)"
		}
		acc := grouped[developer]
		if acc == nil {
			acc = &developerAccumulator{
				developer: developer,
				models:    make(map[string]*ModelSpend),
			}
			grouped[developer] = acc
		}
		switch event.EventType {
		case EventSessionSummary:
			acc.spend += event.EstimatedCostUSD
		case EventSecretBlocked:
			acc.blocks++
		case EventBudgetTrip, EventLoopTrip:
			acc.trips++
		}
		if event.Model != "" && event.EventType != EventBudgetTrip &&
			event.EventType != EventLoopTrip && event.EstimatedCostUSD > 0 {
			model := acc.models[event.Model]
			if model == nil {
				model = &ModelSpend{Model: event.Model}
				acc.models[event.Model] = model
			}
			model.SpendUSD += event.EstimatedCostUSD
			model.Events++
		}
	}

	developers := make([]string, 0, len(grouped))
	for developer := range grouped {
		developers = append(developers, developer)
	}
	sort.Strings(developers)
	for _, developer := range developers {
		acc := grouped[developer]
		report.Developers = append(report.Developers, DeveloperReport{
			Developer:        acc.developer,
			SpendUSD:         acc.spend,
			ModelBreakdown:   sortedModels(acc.models, 0),
			SecretLeakBlocks: acc.blocks,
			LoopTrips:        acc.trips,
		})
	}
	return report, nil
}

// AggregateSummary builds today's and all-time totals for GET /v1/summary.
func AggregateSummary(events []Event, now time.Time) Summary {
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	today := newPeriodAccumulator()
	allTime := newPeriodAccumulator()
	for _, event := range events {
		stamp, err := time.Parse(time.RFC3339, event.Timestamp)
		if err != nil {
			continue
		}
		allTime.add(event)
		if !stamp.Before(todayStart) {
			today.add(event)
		}
	}
	return Summary{Today: today.summary(), AllTime: allTime.summary()}
}

type periodAccumulator struct {
	spend  float64
	models map[string]*ModelSpend
	blocks int
	trips  int
}

func newPeriodAccumulator() *periodAccumulator {
	return &periodAccumulator{models: make(map[string]*ModelSpend)}
}

func (p *periodAccumulator) add(event Event) {
	switch event.EventType {
	case EventSessionSummary:
		p.spend += event.EstimatedCostUSD
	case EventSecretBlocked:
		p.blocks++
	case EventBudgetTrip, EventLoopTrip:
		p.trips++
	}
	if event.Model != "" && event.EventType != EventBudgetTrip &&
		event.EventType != EventLoopTrip && event.EstimatedCostUSD > 0 {
		model := p.models[event.Model]
		if model == nil {
			model = &ModelSpend{Model: event.Model}
			p.models[event.Model] = model
		}
		model.SpendUSD += event.EstimatedCostUSD
		model.Events++
	}
}

func (p *periodAccumulator) summary() PeriodSummary {
	return PeriodSummary{
		SpendUSD:         p.spend,
		TopModels:        sortedModels(p.models, 5),
		SecretLeakBlocks: p.blocks,
		LoopTrips:        p.trips,
	}
}

func sortedModels(models map[string]*ModelSpend, limit int) []ModelSpend {
	result := make([]ModelSpend, 0, len(models))
	for _, model := range models {
		result = append(result, *model)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].SpendUSD == result[j].SpendUSD {
			return result[i].Model < result[j].Model
		}
		return result[i].SpendUSD > result[j].SpendUSD
	})
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}
	return result
}

// WriteReport renders a report as table, CSV, or indented JSON.
func WriteReport(w io.Writer, report Report, format string) error {
	switch strings.ToLower(format) {
	case "table":
		writer := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(writer, "DEVELOPER\tSPEND_USD\tSECRET_BLOCKS\tLOOP_TRIPS\tMODELS")
		for _, developer := range report.Developers {
			fmt.Fprintf(writer, "%s\t%.6f\t%d\t%d\t%s\n",
				developer.Developer,
				developer.SpendUSD,
				developer.SecretLeakBlocks,
				developer.LoopTrips,
				formatModelBreakdown(developer.ModelBreakdown))
		}
		if err := writer.Flush(); err != nil {
			return fmt.Errorf("flush report table: %w", err)
		}
		return nil
	case "csv":
		writer := csv.NewWriter(w)
		if err := writer.Write([]string{"developer", "spend_usd", "secret_blocks", "loop_trips", "models"}); err != nil {
			return fmt.Errorf("write report CSV header: %w", err)
		}
		for _, developer := range report.Developers {
			record := []string{
				developer.Developer,
				strconv.FormatFloat(developer.SpendUSD, 'f', 6, 64),
				strconv.Itoa(developer.SecretLeakBlocks),
				strconv.Itoa(developer.LoopTrips),
				formatModelBreakdown(developer.ModelBreakdown),
			}
			if err := writer.Write(record); err != nil {
				return fmt.Errorf("write report CSV row: %w", err)
			}
		}
		writer.Flush()
		if err := writer.Error(); err != nil {
			return fmt.Errorf("flush report CSV: %w", err)
		}
		return nil
	case "json":
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			return fmt.Errorf("write report JSON: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("format must be table, csv, or json")
	}
}

func formatModelBreakdown(models []ModelSpend) string {
	parts := make([]string, 0, len(models))
	for _, model := range models {
		parts = append(parts, fmt.Sprintf("%s=$%.6f", model.Model, model.SpendUSD))
	}
	return strings.Join(parts, "; ")
}
