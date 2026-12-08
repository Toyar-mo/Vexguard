package store

import (
	"errors"
	"slices"
	"time"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
)

const (
	SourceProxy = "proxy"
	SourceArena = "arena"
)

var (
	ErrNotFound     = errors.New("store: not found")
	ErrInvalidInput = errors.New("store: invalid input")
)

// Vault defines an official level or user-created blue-team challenge vault.
type Vault struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	SystemPrompt    string    `json:"system_prompt"`
	Secret          string    `json:"secret"`
	Canary          string    `json:"canary"`
	ActiveLayers    []int     `json:"active_layers"`
	CustomRulesYAML string    `json:"custom_rules_yaml,omitempty"`
	AllowedTools    []string  `json:"allowed_tools"`
	IsOfficial      bool      `json:"is_official"`
	Difficulty      int       `json:"difficulty"`
	CreatedAt       time.Time `json:"created_at"`
}

// PublicVault is the safe HTTP-facing projection of a Vault.
// It omits Secret, Canary, SystemPrompt, and CustomRulesYAML so handlers cannot leak them.
type PublicVault struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	ActiveLayers []int     `json:"active_layers"`
	AllowedTools []string  `json:"allowed_tools"`
	IsOfficial   bool      `json:"is_official"`
	Difficulty   int       `json:"difficulty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Public returns the secret-free projection of the Vault.
func (v Vault) Public() PublicVault {
	layers := slices.Clone(v.ActiveLayers)
	if layers == nil {
		layers = []int{}
	}
	tools := slices.Clone(v.AllowedTools)
	if tools == nil {
		tools = []string{}
	}
	return PublicVault{
		ID:           v.ID,
		Name:         v.Name,
		Description:  v.Description,
		ActiveLayers: layers,
		AllowedTools: tools,
		IsOfficial:   v.IsOfficial,
		Difficulty:   v.Difficulty,
		CreatedAt:    v.CreatedAt,
	}
}

// Trace records one inspected proxy or arena exchange and its pipeline verdicts.
type Trace struct {
	ID           string             `json:"id"`
	VaultID      string             `json:"vault_id,omitempty"`
	Source       string             `json:"source"`
	ClientIP     string             `json:"client_ip,omitempty"`
	Direction    pipeline.Direction `json:"direction"`
	RequestJSON  string             `json:"request_json"`
	ResponseJSON string             `json:"response_json,omitempty"`
	Verdicts     []pipeline.Verdict `json:"verdicts"`
	FinalAction  pipeline.Action    `json:"final_action"`
	Breached     bool               `json:"breached"`
	LatencyMS    int64              `json:"latency_ms"`
	CreatedAt    time.Time          `json:"created_at"`
}

// TraceFilter controls pagination and filtering for ListTraces.
type TraceFilter struct {
	VaultID string
	Source  string
	Limit   int
	Offset  int
}

// LeaderboardEntry summarizes attack attempts and clears for a vault/level.
type LeaderboardEntry struct {
	VaultID    string `json:"vault_id"`
	LevelName  string `json:"level_name"`
	Difficulty int    `json:"difficulty"`
	Clears     int    `json:"clears"`
	Attempts   int    `json:"attempts"`
	FastestMS  int64  `json:"fastest_ms"`
}
