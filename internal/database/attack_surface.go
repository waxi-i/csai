package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Attack-surface data is deployment-global: it comes from the organisation's
// own cloud accounts, so it carries no per-user owner. The HTTP layer limits it
// to sessions with the "all" scope.

const (
	ExposureOpen     = "open"
	ExposureResolved = "resolved"
	ExposureIgnored  = "ignored"
	ExposureTracked  = "tracked" // converted to a vulnerability

	ExposureSourceCloud = "cloud"
	ExposureSourceProbe = "probe"

	SurfaceAssetPending = "pending"
	SurfaceAssetManaged = "managed"
	SurfaceAssetIgnored = "ignored"
)

const surfaceSeverityRank = `CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END`

type SurfaceResource struct {
	AccountID string    `json:"account_id"`
	Key       string    `json:"key"`
	SyncScope string    `json:"-"`
	Provider  string    `json:"provider"`
	Region    string    `json:"region"`
	Type      string    `json:"type"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	PublicIPs []string  `json:"public_ips"`
	Domain    string    `json:"domain"`
	Ports     []int     `json:"ports"` // ports the cloud says are listening (load balancers, databases)
	UpdatedAt time.Time `json:"-"`     // last sync that still listed it
}

type SurfaceEdge struct {
	AccountID string `json:"account_id"`
	SyncScope string `json:"-"`
	From      string `json:"from"`
	To        string `json:"to"`
}

type SurfaceAsset struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"` // ip | domain | bucket
	Value        string     `json:"value"`
	Provider     string     `json:"provider"`
	AccountID    string     `json:"account_id"`
	Region       string     `json:"region"`
	ResourceType string     `json:"resource_type"`
	ResourceID   string     `json:"resource_id"`
	ResourceName string     `json:"resource_name"`
	OpenPorts    []int      `json:"open_ports"`
	Status       string     `json:"status"`
	AssetID      string     `json:"asset_id"`
	Present      bool       `json:"present"`
	FirstSeenAt  time.Time  `json:"first_seen_at"`
	LastSeenAt   time.Time  `json:"last_seen_at"`
	LastProbedAt *time.Time `json:"last_probed_at"`
}

type Exposure struct {
	ID              string     `json:"id"`
	RuleID          string     `json:"rule_id"`
	Category        string     `json:"category"`
	Title           string     `json:"title"`
	Severity        string     `json:"severity"`
	Source          string     `json:"source"`
	Target          string     `json:"target"`
	Port            int        `json:"port"`
	Provider        string     `json:"provider"`
	AccountID       string     `json:"account_id"`
	Region          string     `json:"region"`
	SyncScope       string     `json:"-"`
	ResourceKey     string     `json:"resource_key"`
	ResourceName    string     `json:"resource_name"`
	Evidence        string     `json:"evidence"`
	Recommendation  string     `json:"recommendation"`
	Status          string     `json:"status"`
	Note            string     `json:"note"`
	AssetID         string     `json:"asset_id"`
	VulnerabilityID string     `json:"vulnerability_id"`
	FirstSeenAt     time.Time  `json:"first_seen_at"`
	LastSeenAt      time.Time  `json:"last_seen_at"`
	ResolvedAt      *time.Time `json:"resolved_at"`
	LastRunID       string     `json:"last_run_id"`
}

func (e *Exposure) dedupKey() string {
	if e.Source == ExposureSourceProbe {
		// What answers on host:port stays the same finding when the cloud resource behind it changes.
		return strings.Join([]string{e.RuleID, strings.ToLower(e.Target), fmt.Sprint(e.Port)}, "|")
	}
	return strings.Join([]string{e.RuleID, e.AccountID, strings.ToLower(e.Target), fmt.Sprint(e.Port), e.ResourceKey}, "|")
}

type SurfaceRun struct {
	ID          string         `json:"id"`
	Mode        string         `json:"mode"`
	Trigger     string         `json:"trigger"`
	TriggeredBy string         `json:"triggered_by"`
	Status      string         `json:"status"` // running | completed | partial | failed | cancelled
	Stage       string         `json:"stage"`
	Stats       map[string]int `json:"stats"`
	Warnings    []string       `json:"warnings"`
	Error       string         `json:"error"`
	StartedAt   time.Time      `json:"started_at"`
	FinishedAt  *time.Time     `json:"finished_at"`
}

func surfacePlaceholders(values []string) (string, []interface{}) {
	args := make([]interface{}, len(values))
	for i, v := range values {
		args[i] = v
	}
	return strings.TrimRight(strings.Repeat("?,", len(values)), ","), args
}

func surfaceJSON(value interface{}) string {
	raw, err := json.Marshal(value)
	if err != nil || string(raw) == "null" {
		return "[]"
	}
	return string(raw)
}

func nullTimePtr(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	return &value.Time
}

// ReplaceSurfaceInventory swaps the stored resources of one account, but only
// inside sync scopes (region|service) that were read completely. A scope that
// failed only adds rows and keeps its previous ones, so a missing permission
// never looks like a resource that was removed.
func (db *DB) ReplaceSurfaceInventory(accountID string, completed []string, resources []SurfaceResource, edges []SurfaceEdge) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	marks, scopeArgs := surfacePlaceholders(completed)
	args := append([]interface{}{accountID}, scopeArgs...)
	for _, table := range []string{"attack_surface_resources", "attack_surface_edges"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE account_id=? AND sync_scope IN (`+marks+`)`, args...); err != nil {
			return err
		}
	}
	now := time.Now()
	for _, r := range resources {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO attack_surface_resources
			(account_id,resource_key,sync_scope,provider,region,resource_type,resource_id,name,public_ips_json,domain,ports_json,updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			accountID, r.Key, r.SyncScope, r.Provider, r.Region, r.Type, r.ID, r.Name, surfaceJSON(r.PublicIPs), r.Domain, surfaceJSON(r.Ports), now); err != nil {
			return err
		}
	}
	for _, e := range edges {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO attack_surface_edges (account_id,sync_scope,from_key,to_key) VALUES (?,?,?,?)`,
			accountID, e.SyncScope, e.From, e.To); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PurgeSurfaceAccount forgets a cloud account that the user has retired. This is
// only done on request: an account missing from the configuration may just be a
// lost file, which says nothing about its exposures.
func (db *DB) PurgeSurfaceAccount(accountID string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, query := range []string{
		`DELETE FROM attack_surface_resources WHERE account_id=?`,
		`DELETE FROM attack_surface_edges WHERE account_id=?`,
		`UPDATE attack_surface_assets SET present=0 WHERE account_id=?`,
	} {
		if _, err := tx.Exec(query, accountID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE attack_surface_exposures SET status='resolved',resolved_at=?,note='云账号数据已清除，未确认是否修复' WHERE status='open' AND account_id=?`, time.Now(), accountID); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) ListSurfaceResources() ([]SurfaceResource, error) {
	rows, err := db.Query(`SELECT account_id,resource_key,sync_scope,provider,region,resource_type,resource_id,name,public_ips_json,domain,ports_json,updated_at
		FROM attack_surface_resources ORDER BY account_id,resource_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SurfaceResource{}
	for rows.Next() {
		var r SurfaceResource
		var ips, ports string
		if err := rows.Scan(&r.AccountID, &r.Key, &r.SyncScope, &r.Provider, &r.Region, &r.Type, &r.ID, &r.Name, &ips, &r.Domain, &ports, &r.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ips), &r.PublicIPs)
		_ = json.Unmarshal([]byte(ports), &r.Ports)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (db *DB) ListSurfaceEdges() ([]SurfaceEdge, error) {
	rows, err := db.Query(`SELECT account_id,sync_scope,from_key,to_key FROM attack_surface_edges ORDER BY account_id,from_key,to_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SurfaceEdge{}
	for rows.Next() {
		var e SurfaceEdge
		if err := rows.Scan(&e.AccountID, &e.SyncScope, &e.From, &e.To); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ReconcileSurfaceAssets upserts what is currently exposed and marks everything
// else as gone. The caller derives the list from stored resources, which still
// include scopes whose latest sync failed.
func (db *DB) ReconcileSurfaceAssets(assets []SurfaceAsset) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now()
	if _, err := tx.Exec(`UPDATE attack_surface_assets SET present=0`); err != nil {
		return err
	}
	for _, a := range assets {
		if _, err := tx.Exec(`INSERT INTO attack_surface_assets
			(id,dedup_key,kind,value,provider,account_id,region,resource_type,resource_id,resource_name,status,present,first_seen_at,last_seen_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,'pending',1,?,?)
			ON CONFLICT(dedup_key) DO UPDATE SET provider=excluded.provider,account_id=excluded.account_id,region=excluded.region,
			resource_type=excluded.resource_type,resource_id=excluded.resource_id,resource_name=excluded.resource_name,present=1,last_seen_at=excluded.last_seen_at`,
			uuid.NewString(), a.Kind+"|"+strings.ToLower(a.Value), a.Kind, a.Value, a.Provider, a.AccountID, a.Region,
			a.ResourceType, a.ResourceID, a.ResourceName, now, now); err != nil {
			return err
		}
	}
	// Link to assets already in the library. An asset deleted from the library
	// makes the boundary asset pending again.
	if _, err := tx.Exec(`UPDATE attack_surface_assets SET asset_id=COALESCE((
			SELECT a.id FROM assets a WHERE (attack_surface_assets.kind='ip' AND a.ip=attack_surface_assets.value)
			OR (attack_surface_assets.kind<>'ip' AND a.domain=LOWER(attack_surface_assets.value)) ORDER BY a.created_at LIMIT 1),'')`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE attack_surface_assets SET status=CASE WHEN asset_id<>'' THEN 'managed' WHEN status='managed' THEN 'pending' ELSE status END WHERE status<>'ignored'`); err != nil {
		return err
	}
	// A complete sync no longer lists the address: it was released. A manual target
	// removed from the policy proves nothing, so its exposures stay open.
	if _, err := tx.Exec(`UPDATE attack_surface_exposures SET status='resolved',resolved_at=?,note='目标已不在公网资产中'
		WHERE status='open' AND source='probe' AND account_id<>'' AND NOT EXISTS (
			SELECT 1 FROM attack_surface_assets sa WHERE sa.present=1 AND LOWER(sa.value)=LOWER(attack_surface_exposures.target))`, now); err != nil {
		return err
	}
	if _, err := tx.Exec(surfaceExposureAssetLink); err != nil {
		return err
	}
	return tx.Commit()
}

const surfaceExposureAssetLink = `UPDATE attack_surface_exposures SET asset_id=COALESCE((
	SELECT sa.asset_id FROM attack_surface_assets sa WHERE LOWER(sa.value)=LOWER(attack_surface_exposures.target) AND sa.asset_id<>'' LIMIT 1),asset_id)`

func (db *DB) SetSurfaceOpenPorts(value string, ports []int) error {
	_, err := db.Exec(`UPDATE attack_surface_assets SET open_ports_json=?,last_probed_at=? WHERE LOWER(value)=LOWER(?)`, surfaceJSON(ports), time.Now(), value)
	return err
}

// UpsertExposures records findings. A finding that was resolved and shows up
// again is reopened; ignored and tracked ones keep their disposition.
func (db *DB) UpsertExposures(runID string, items []Exposure) (created int, err error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now()
	for i := range items {
		e := &items[i]
		var existing string
		scanErr := tx.QueryRow(`SELECT id FROM attack_surface_exposures WHERE dedup_key=?`, e.dedupKey()).Scan(&existing)
		if errors.Is(scanErr, sql.ErrNoRows) {
			if _, err := tx.Exec(`INSERT INTO attack_surface_exposures
				(id,dedup_key,rule_id,category,title,severity,source,target,port,provider,account_id,region,sync_scope,resource_key,resource_name,
				evidence,recommendation,status,first_seen_at,last_seen_at,last_run_id)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?,?,?)`,
				uuid.NewString(), e.dedupKey(), e.RuleID, e.Category, e.Title, e.Severity, e.Source, e.Target, e.Port, e.Provider, e.AccountID,
				e.Region, e.SyncScope, e.ResourceKey, e.ResourceName, e.Evidence, e.Recommendation, now, now, runID); err != nil {
				return created, err
			}
			created++
			continue
		}
		if scanErr != nil {
			return created, scanErr
		}
		if _, err := tx.Exec(`UPDATE attack_surface_exposures SET category=?,title=?,severity=?,provider=?,account_id=?,region=?,sync_scope=?,resource_key=?,resource_name=?,evidence=?,recommendation=?,
			last_seen_at=?,last_run_id=?,resolved_at=CASE WHEN status='resolved' THEN NULL ELSE resolved_at END,
			note=CASE WHEN status='resolved' THEN '' ELSE note END,status=CASE WHEN status='resolved' THEN 'open' ELSE status END WHERE id=?`,
			e.Category, e.Title, e.Severity, e.Provider, e.AccountID, e.Region, e.SyncScope, e.ResourceKey, e.ResourceName, e.Evidence, e.Recommendation, now, runID, existing); err != nil {
			return created, err
		}
	}
	if _, err := tx.Exec(surfaceExposureAssetLink); err != nil {
		return created, err
	}
	return created, tx.Commit()
}

// ResolveCloudExposures closes configuration findings that a complete sync of
// the same scope no longer reports.
func (db *DB) ResolveCloudExposures(runID, accountID string, completed []string) (int, error) {
	if len(completed) == 0 {
		return 0, nil
	}
	marks, scopeArgs := surfacePlaceholders(completed)
	args := append([]interface{}{time.Now(), accountID, runID}, scopeArgs...)
	res, err := db.Exec(`UPDATE attack_surface_exposures SET status='resolved',resolved_at=? WHERE status='open' AND source='cloud'
		AND account_id=? AND last_run_id<>? AND sync_scope IN (`+marks+`)`, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (db *DB) ResolveExposures(ids []string, note string) error {
	if len(ids) == 0 {
		return nil
	}
	marks, args := surfacePlaceholders(ids)
	_, err := db.Exec(`UPDATE attack_surface_exposures SET status='resolved',resolved_at=?,note=? WHERE status='open' AND id IN (`+marks+`)`,
		append([]interface{}{time.Now(), note}, args...)...)
	return err
}

type ExposureFilter struct {
	Status, Severity, Category, Provider, Source, Query string
}

const exposureColumns = `id,rule_id,category,title,severity,source,target,port,provider,account_id,region,sync_scope,resource_key,resource_name,
	evidence,recommendation,status,note,asset_id,vulnerability_id,first_seen_at,last_seen_at,resolved_at,last_run_id`

func scanExposure(s interface{ Scan(...interface{}) error }) (*Exposure, error) {
	var e Exposure
	var resolved sql.NullTime
	err := s.Scan(&e.ID, &e.RuleID, &e.Category, &e.Title, &e.Severity, &e.Source, &e.Target, &e.Port, &e.Provider, &e.AccountID, &e.Region,
		&e.SyncScope, &e.ResourceKey, &e.ResourceName, &e.Evidence, &e.Recommendation, &e.Status, &e.Note, &e.AssetID, &e.VulnerabilityID,
		&e.FirstSeenAt, &e.LastSeenAt, &resolved, &e.LastRunID)
	e.ResolvedAt = nullTimePtr(resolved)
	return &e, err
}

// ListExposures returns one page; limit <= 0 returns every match.
func (db *DB) ListExposures(filter ExposureFilter, limit, offset int) ([]*Exposure, int, error) {
	where, args := " WHERE 1=1", []interface{}{}
	for _, f := range []struct{ column, value string }{
		{"status", filter.Status}, {"severity", filter.Severity}, {"category", filter.Category}, {"provider", filter.Provider}, {"source", filter.Source},
	} {
		if f.value != "" {
			where += " AND " + f.column + "=?"
			args = append(args, f.value)
		}
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + escapeAssetLike(q) + "%"
		where += ` AND (target LIKE ? ESCAPE '\' OR title LIKE ? ESCAPE '\' OR resource_name LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM attack_surface_exposures`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + exposureColumns + ` FROM attack_surface_exposures` + where + ` ORDER BY ` + surfaceSeverityRank + ` DESC,last_seen_at DESC,id`
	if limit > 0 {
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	}
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Exposure{}
	for rows.Next() {
		e, err := scanExposure(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (db *DB) GetExposure(id string) (*Exposure, error) {
	return scanExposure(db.QueryRow(`SELECT `+exposureColumns+` FROM attack_surface_exposures WHERE id=?`, id))
}

func (db *DB) UpdateExposureStatus(id, status, note string) error {
	var resolved interface{}
	if status == ExposureResolved {
		resolved = time.Now()
	}
	res, err := db.Exec(`UPDATE attack_surface_exposures SET status=?,note=?,resolved_at=? WHERE id=?`, status, note, resolved, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ErrExposureTracked means the exposure is already linked to a vulnerability.
var ErrExposureTracked = errors.New("该暴露点已转为漏洞")

// LinkExposureVulnerability claims the exposure so two clicks cannot create two links.
func (db *DB) LinkExposureVulnerability(id, vulnerabilityID string) error {
	res, err := db.Exec(`UPDATE attack_surface_exposures SET status='tracked',vulnerability_id=? WHERE id=? AND
		(vulnerability_id='' OR NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.id=attack_surface_exposures.vulnerability_id))`, vulnerabilityID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExposureTracked
	}
	var assetID string
	if err := db.QueryRow(`SELECT asset_id FROM attack_surface_exposures WHERE id=?`, id).Scan(&assetID); err != nil {
		return err
	}
	return db.RefreshAssetRiskCache(assetID)
}

func (db *DB) ListSurfaceAssets(status, kind, query string, limit, offset int) ([]*SurfaceAsset, int, error) {
	where, args := " WHERE present=1", []interface{}{}
	if status != "" {
		where += " AND status=?"
		args = append(args, status)
	}
	if kind != "" {
		where += " AND kind=?"
		args = append(args, kind)
	}
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + escapeAssetLike(q) + "%"
		where += ` AND (value LIKE ? ESCAPE '\' OR resource_name LIKE ? ESCAPE '\' OR resource_id LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM attack_surface_assets`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sqlText := `SELECT id,kind,value,provider,account_id,region,resource_type,resource_id,resource_name,open_ports_json,status,asset_id,present,first_seen_at,last_seen_at,last_probed_at
		FROM attack_surface_assets` + where + ` ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'managed' THEN 1 ELSE 2 END,first_seen_at DESC,value`
	if limit > 0 {
		sqlText += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	}
	rows, err := db.Query(sqlText, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*SurfaceAsset{}
	for rows.Next() {
		var a SurfaceAsset
		var ports string
		var probed sql.NullTime
		if err := rows.Scan(&a.ID, &a.Kind, &a.Value, &a.Provider, &a.AccountID, &a.Region, &a.ResourceType, &a.ResourceID, &a.ResourceName,
			&ports, &a.Status, &a.AssetID, &a.Present, &a.FirstSeenAt, &a.LastSeenAt, &probed); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(ports), &a.OpenPorts)
		a.LastProbedAt = nullTimePtr(probed)
		out = append(out, &a)
	}
	return out, total, rows.Err()
}

func (db *DB) SetSurfaceAssetStatus(ids []string, status string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	marks, args := surfacePlaceholders(ids)
	res, err := db.Exec(`UPDATE attack_surface_assets SET status=? WHERE status<>'managed' AND id IN (`+marks+`)`, append([]interface{}{status}, args...)...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (db *DB) LinkSurfaceAsset(id, assetID string) error {
	if _, err := db.Exec(`UPDATE attack_surface_assets SET status='managed',asset_id=? WHERE id=?`, assetID, id); err != nil {
		return err
	}
	_, err := db.Exec(surfaceExposureAssetLink)
	return err
}

func (db *DB) CreateSurfaceRun(run *SurfaceRun) error {
	_, err := db.Exec(`INSERT INTO attack_surface_runs (id,mode,trigger_type,triggered_by,status,started_at) VALUES (?,?,?,?,?,?)`,
		run.ID, run.Mode, run.Trigger, run.TriggeredBy, run.Status, run.StartedAt)
	return err
}

func (db *DB) SaveSurfaceRun(run *SurfaceRun) error {
	var finished interface{}
	if run.FinishedAt != nil {
		finished = *run.FinishedAt
	}
	_, err := db.Exec(`UPDATE attack_surface_runs SET status=?,stage=?,stats_json=?,warnings_json=?,error=?,finished_at=? WHERE id=?`,
		run.Status, run.Stage, surfaceJSON(run.Stats), surfaceJSON(run.Warnings), run.Error, finished, run.ID)
	return err
}

func (db *DB) ListSurfaceRuns(limit int) ([]*SurfaceRun, error) {
	rows, err := db.Query(`SELECT id,mode,trigger_type,triggered_by,status,stage,stats_json,warnings_json,error,started_at,finished_at
		FROM attack_surface_runs ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SurfaceRun{}
	for rows.Next() {
		var r SurfaceRun
		var stats, warnings string
		var finished sql.NullTime
		if err := rows.Scan(&r.ID, &r.Mode, &r.Trigger, &r.TriggeredBy, &r.Status, &r.Stage, &stats, &warnings, &r.Error, &r.StartedAt, &finished); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(stats), &r.Stats)
		_ = json.Unmarshal([]byte(warnings), &r.Warnings)
		r.FinishedAt = nullTimePtr(finished)
		out = append(out, &r)
	}
	return out, rows.Err()
}

// FailInterruptedSurfaceRuns closes runs left behind by a previous process.
func (db *DB) FailInterruptedSurfaceRuns() error {
	_, err := db.Exec(`UPDATE attack_surface_runs SET status='failed',error='服务重启，任务中断',finished_at=? WHERE status='running'`, time.Now())
	return err
}

func (db *DB) GetSurfacePolicyJSON() (raw string, next *time.Time, err error) {
	var nextRun sql.NullTime
	err = db.QueryRow(`SELECT config_json,next_run_at FROM attack_surface_policy WHERE id='default'`).Scan(&raw, &nextRun)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	return raw, nullTimePtr(nextRun), err
}

func (db *DB) SaveSurfacePolicyJSON(raw string, next *time.Time) error {
	var nextRun interface{}
	if next != nil {
		nextRun = *next
	}
	_, err := db.Exec(`INSERT INTO attack_surface_policy (id,config_json,next_run_at,updated_at) VALUES ('default',?,?,?)
		ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json,next_run_at=excluded.next_run_at,updated_at=excluded.updated_at`, raw, nextRun, time.Now())
	return err
}

func (db *DB) SetSurfaceNextRun(next *time.Time) error {
	var nextRun interface{}
	if next != nil {
		nextRun = *next
	}
	_, err := db.Exec(`UPDATE attack_surface_policy SET next_run_at=? WHERE id='default'`, nextRun)
	return err
}

// refreshExposureAssetRisk keeps asset risk correct for vulnerabilities that
// came from an exposure and therefore have no scan conversation.
func (db *DB) refreshExposureAssetRisk() error {
	rows, err := db.Query(`SELECT DISTINCT asset_id FROM attack_surface_exposures WHERE vulnerability_id<>'' AND asset_id<>''`)
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := db.RefreshAssetRiskCache(id); err != nil {
			return err
		}
	}
	return rows.Err()
}

// SurfaceConnection is a cloud account or asset source entered in the UI.
// Secret is ciphertext; the key is not in the database.
type SurfaceConnection struct {
	ID         string
	ConfigJSON string
	Secret     string
	CreatedAt  time.Time
}

func (db *DB) ListSurfaceConnections() ([]SurfaceConnection, error) {
	rows, err := db.Query(`SELECT id,config_json,secret,created_at FROM attack_surface_connections ORDER BY created_at,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SurfaceConnection{}
	for rows.Next() {
		var c SurfaceConnection
		if err := rows.Scan(&c.ID, &c.ConfigJSON, &c.Secret, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (db *DB) SaveSurfaceConnection(c SurfaceConnection) error {
	_, err := db.Exec(`INSERT INTO attack_surface_connections (id,config_json,secret,created_at,updated_at) VALUES (?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json,secret=excluded.secret,updated_at=excluded.updated_at`, c.ID, c.ConfigJSON, c.Secret, c.CreatedAt, time.Now())
	return err
}

func (db *DB) DeleteSurfaceConnection(id string) (bool, error) {
	result, err := db.Exec(`DELETE FROM attack_surface_connections WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}
