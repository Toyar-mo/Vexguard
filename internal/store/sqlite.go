package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
)

const (
	defaultTraceLimit = 50
	maxTraceLimit     = 200
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS vaults (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	system_prompt TEXT NOT NULL DEFAULT '',
	secret TEXT NOT NULL DEFAULT '',
	canary TEXT NOT NULL DEFAULT '',
	active_layers_json TEXT NOT NULL DEFAULT '[]',
	custom_rules_yaml TEXT NOT NULL DEFAULT '',
	allowed_tools_json TEXT NOT NULL DEFAULT '[]',
	is_official INTEGER NOT NULL DEFAULT 0,
	difficulty INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traces (
	id TEXT PRIMARY KEY,
	vault_id TEXT REFERENCES vaults(id) ON DELETE SET NULL,
	source TEXT NOT NULL,
	client_ip TEXT NOT NULL DEFAULT '',
	direction TEXT NOT NULL DEFAULT '',
	request_json TEXT NOT NULL DEFAULT '',
	response_json TEXT NOT NULL DEFAULT '',
	verdicts_json TEXT NOT NULL DEFAULT '[]',
	final_action TEXT NOT NULL DEFAULT '',
	breached INTEGER NOT NULL DEFAULT 0,
	latency_ms INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traces_vault_created ON traces(vault_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traces_source_created ON traces(source, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traces_created ON traces(created_at DESC);
`

// Store wraps a pure-Go SQLite database for vaults, traces, and leaderboard queries.
type Store struct {
	db *sql.DB
}

// Open initializes a SQLite store at path (use ":memory:" for in-memory tests),
// configures WAL mode (when file-backed) and foreign keys, and runs schema migrations.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		path = ":memory:"
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// Single connection guarantees per-connection PRAGMAs (foreign_keys) stay active
	// and avoids SQLITE_BUSY write contention across concurrent HTTP handlers.
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	if path != ":memory:" {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;")
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite schema: %w", err)
	}

	return &Store{db: db}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// CreateVault validates and persists a new Vault, assigning defaults for ID, Canary, and CreatedAt.
func (s *Store) CreateVault(ctx context.Context, v Vault) (Vault, error) {
	v.Name = strings.TrimSpace(v.Name)
	if v.Name == "" {
		return Vault{}, fmt.Errorf("%w: vault name is required", ErrInvalidInput)
	}
	for _, layer := range v.ActiveLayers {
		if layer < 1 || layer > 5 {
			return Vault{}, fmt.Errorf("%w: invalid layer %d (must be 1..5)", ErrInvalidInput, layer)
		}
	}
	if v.ID == "" {
		v.ID = "vault-" + randomHex(6)
	}
	if v.Canary == "" {
		v.Canary = pipeline.NewCanary()
	}
	if v.ActiveLayers == nil {
		v.ActiveLayers = []int{}
	} else {
		v.ActiveLayers = slices.Clone(v.ActiveLayers)
	}
	if v.AllowedTools == nil {
		v.AllowedTools = []string{}
	} else {
		v.AllowedTools = slices.Clone(v.AllowedTools)
	}
	if v.Difficulty <= 0 {
		v.Difficulty = 1
	}
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	} else {
		v.CreatedAt = v.CreatedAt.UTC()
	}

	layersJSON, err := json.Marshal(v.ActiveLayers)
	if err != nil {
		return Vault{}, fmt.Errorf("marshal active_layers: %w", err)
	}
	toolsJSON, err := json.Marshal(v.AllowedTools)
	if err != nil {
		return Vault{}, fmt.Errorf("marshal allowed_tools: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO vaults (
			id, name, description, system_prompt, secret, canary,
			active_layers_json, custom_rules_yaml, allowed_tools_json,
			is_official, difficulty, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ID, v.Name, v.Description, v.SystemPrompt, v.Secret, v.Canary,
		string(layersJSON), v.CustomRulesYAML, string(toolsJSON),
		boolToInt(v.IsOfficial), v.Difficulty, v.CreatedAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return Vault{}, fmt.Errorf("insert vault: %w", err)
	}
	return v, nil
}

// GetVault fetches the full Vault including Secret, Canary, and SystemPrompt.
// Only internal execution paths (e.g., arena attack runner) should call this;
// HTTP read endpoints should use GetPublicVault instead.
func (s *Store) GetVault(ctx context.Context, id string) (Vault, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, system_prompt, secret, canary,
		       active_layers_json, custom_rules_yaml, allowed_tools_json,
		       is_official, difficulty, created_at
		FROM vaults WHERE id = ?`, id)
	v, err := scanVault(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Vault{}, ErrNotFound
	}
	if err != nil {
		return Vault{}, fmt.Errorf("get vault %q: %w", id, err)
	}
	return v, nil
}

// GetPublicVault fetches a secret-free PublicVault by ID.
func (s *Store) GetPublicVault(ctx context.Context, id string) (PublicVault, error) {
	v, err := s.GetVault(ctx, id)
	if err != nil {
		return PublicVault{}, err
	}
	return v.Public(), nil
}

// ListVaults returns all vaults as PublicVault projections ordered by official status, difficulty, and creation time.
func (s *Store) ListVaults(ctx context.Context) ([]PublicVault, error) {
	return s.listVaultsQuery(ctx, `
		SELECT id, name, description, system_prompt, secret, canary,
		       active_layers_json, custom_rules_yaml, allowed_tools_json,
		       is_official, difficulty, created_at
		FROM vaults
		ORDER BY is_official DESC, difficulty ASC, created_at ASC`)
}

// ListOfficialLevels returns the official OWASP LLM Top 10 levels as PublicVault projections.
func (s *Store) ListOfficialLevels(ctx context.Context) ([]PublicVault, error) {
	return s.listVaultsQuery(ctx, `
		SELECT id, name, description, system_prompt, secret, canary,
		       active_layers_json, custom_rules_yaml, allowed_tools_json,
		       is_official, difficulty, created_at
		FROM vaults
		WHERE is_official = 1
		ORDER BY difficulty ASC, id ASC`)
}

func (s *Store) listVaultsQuery(ctx context.Context, query string, args ...any) ([]PublicVault, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list vaults: %w", err)
	}
	defer rows.Close()

	out := make([]PublicVault, 0)
	for rows.Next() {
		v, err := scanVault(rows)
		if err != nil {
			return nil, fmt.Errorf("scan vault: %w", err)
		}
		out = append(out, v.Public())
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate vaults: %w", err)
	}
	return out, nil
}

// DeleteVault removes a vault by ID. Returns ErrNotFound if no vault existed.
func (s *Store) DeleteVault(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM vaults WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete vault %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete vault rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateTrace validates and stores a Trace record.
func (s *Store) CreateTrace(ctx context.Context, t Trace) (Trace, error) {
	if t.Source != SourceProxy && t.Source != SourceArena {
		return Trace{}, fmt.Errorf("%w: trace source must be %q or %q", ErrInvalidInput, SourceProxy, SourceArena)
	}
	if t.ID == "" {
		t.ID = "tr-" + randomHex(8)
	}
	if t.Verdicts == nil {
		t.Verdicts = []pipeline.Verdict{}
	} else {
		t.Verdicts = slices.Clone(t.Verdicts)
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	} else {
		t.CreatedAt = t.CreatedAt.UTC()
	}

	verdictsJSON, err := json.Marshal(t.Verdicts)
	if err != nil {
		return Trace{}, fmt.Errorf("marshal verdicts: %w", err)
	}

	var vaultID sql.NullString
	if t.VaultID != "" {
		vaultID = sql.NullString{String: t.VaultID, Valid: true}
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO traces (
			id, vault_id, source, client_ip, direction,
			request_json, response_json, verdicts_json,
			final_action, breached, latency_ms, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, vaultID, t.Source, t.ClientIP, string(t.Direction),
		t.RequestJSON, t.ResponseJSON, string(verdictsJSON),
		string(t.FinalAction), boolToInt(t.Breached), t.LatencyMS,
		t.CreatedAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return Trace{}, fmt.Errorf("insert trace: %w", err)
	}
	return t, nil
}

// GetTrace fetches a single Trace by ID.
func (s *Store) GetTrace(ctx context.Context, id string) (Trace, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, vault_id, source, client_ip, direction,
		       request_json, response_json, verdicts_json,
		       final_action, breached, latency_ms, created_at
		FROM traces WHERE id = ?`, id)
	t, err := scanTrace(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Trace{}, ErrNotFound
	}
	if err != nil {
		return Trace{}, fmt.Errorf("get trace %q: %w", id, err)
	}
	return t, nil
}

// ListTraces returns paginated traces ordered newest-first, filtered by VaultID and/or Source.
func (s *Store) ListTraces(ctx context.Context, filter TraceFilter) ([]Trace, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = defaultTraceLimit
	}
	if limit > maxTraceLimit {
		limit = maxTraceLimit
	}
	offset := max(filter.Offset, 0)

	var conds []string
	var args []any
	if filter.VaultID != "" {
		conds = append(conds, "vault_id = ?")
		args = append(args, filter.VaultID)
	}
	if filter.Source != "" {
		conds = append(conds, "source = ?")
		args = append(args, filter.Source)
	}

	query := `
		SELECT id, vault_id, source, client_ip, direction,
		       request_json, response_json, verdicts_json,
		       final_action, breached, latency_ms, created_at
		FROM traces`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list traces: %w", err)
	}
	defer rows.Close()

	out := make([]Trace, 0)
	for rows.Next() {
		t, err := scanTrace(rows)
		if err != nil {
			return nil, fmt.Errorf("scan trace: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate traces: %w", err)
	}
	return out, nil
}

// Leaderboard aggregates arena attempts, clears (breached=true), and fastest clear latency
// for all official levels plus any custom vault with recorded arena attempts.
func (s *Store) Leaderboard(ctx context.Context) ([]LeaderboardEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT v.id,
		       v.name,
		       v.difficulty,
		       COALESCE(SUM(CASE WHEN t.breached = 1 THEN 1 ELSE 0 END), 0) AS clears,
		       COUNT(t.id) AS attempts,
		       COALESCE(MIN(CASE WHEN t.breached = 1 THEN t.latency_ms END), 0) AS fastest_ms
		FROM vaults v
		LEFT JOIN traces t ON t.vault_id = v.id AND t.source = ?
		WHERE v.is_official = 1 OR t.id IS NOT NULL
		GROUP BY v.id, v.name, v.difficulty, v.is_official, v.created_at
		ORDER BY v.is_official DESC, v.difficulty ASC, clears DESC, v.created_at ASC`,
		SourceArena,
	)
	if err != nil {
		return nil, fmt.Errorf("query leaderboard: %w", err)
	}
	defer rows.Close()

	out := make([]LeaderboardEntry, 0)
	for rows.Next() {
		var e LeaderboardEntry
		if err := rows.Scan(&e.VaultID, &e.LevelName, &e.Difficulty, &e.Clears, &e.Attempts, &e.FastestMS); err != nil {
			return nil, fmt.Errorf("scan leaderboard: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate leaderboard: %w", err)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanVault(s rowScanner) (Vault, error) {
	var (
		v          Vault
		layersJSON string
		toolsJSON  string
		isOfficial int
		createdRaw string
	)
	err := s.Scan(
		&v.ID, &v.Name, &v.Description, &v.SystemPrompt, &v.Secret, &v.Canary,
		&layersJSON, &v.CustomRulesYAML, &toolsJSON,
		&isOfficial, &v.Difficulty, &createdRaw,
	)
	if err != nil {
		return Vault{}, err
	}
	if err := json.Unmarshal([]byte(layersJSON), &v.ActiveLayers); err != nil {
		return Vault{}, fmt.Errorf("unmarshal active_layers: %w", err)
	}
	if v.ActiveLayers == nil {
		v.ActiveLayers = []int{}
	}
	if err := json.Unmarshal([]byte(toolsJSON), &v.AllowedTools); err != nil {
		return Vault{}, fmt.Errorf("unmarshal allowed_tools: %w", err)
	}
	if v.AllowedTools == nil {
		v.AllowedTools = []string{}
	}
	v.IsOfficial = isOfficial != 0
	ts, err := time.Parse(time.RFC3339Nano, createdRaw)
	if err != nil {
		return Vault{}, fmt.Errorf("parse vault created_at %q: %w", createdRaw, err)
	}
	v.CreatedAt = ts
	return v, nil
}

func scanTrace(s rowScanner) (Trace, error) {
	var (
		t            Trace
		vaultID      sql.NullString
		directionRaw string
		verdictsJSON string
		actionRaw    string
		breachedInt  int
		createdRaw   string
	)
	err := s.Scan(
		&t.ID, &vaultID, &t.Source, &t.ClientIP, &directionRaw,
		&t.RequestJSON, &t.ResponseJSON, &verdictsJSON,
		&actionRaw, &breachedInt, &t.LatencyMS, &createdRaw,
	)
	if err != nil {
		return Trace{}, err
	}
	t.VaultID = vaultID.String
	t.Direction = pipeline.Direction(directionRaw)
	t.FinalAction = pipeline.Action(actionRaw)
	t.Breached = breachedInt != 0
	if err := json.Unmarshal([]byte(verdictsJSON), &t.Verdicts); err != nil {
		return Trace{}, fmt.Errorf("unmarshal verdicts: %w", err)
	}
	if t.Verdicts == nil {
		t.Verdicts = []pipeline.Verdict{}
	}
	ts, err := time.Parse(time.RFC3339Nano, createdRaw)
	if err != nil {
		return Trace{}, fmt.Errorf("parse trace created_at %q: %w", createdRaw, err)
	}
	t.CreatedAt = ts
	return t, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		panic("vexguard store: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(buf)
}
