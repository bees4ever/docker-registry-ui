// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of docker-registry-ui (fork with Trivy scanning).

package main

import (
	"database/sql"
	"encoding/json"
	"strconv"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type Settings struct {
	Enabled         bool `json:"enabled"`
	IntervalMinutes int  `json:"intervalMinutes"`
	IgnoreUnfixed   bool `json:"ignoreUnfixed"`
}

type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

type Vulnerability struct {
	ID               string `json:"id"`
	Target           string `json:"target"`
	PkgName          string `json:"pkgName"`
	InstalledVersion string `json:"installedVersion"`
	FixedVersion     string `json:"fixedVersion,omitempty"`
	Severity         string `json:"severity"`
	Title            string `json:"title,omitempty"`
	PrimaryURL       string `json:"primaryUrl,omitempty"`
}

type Result struct {
	Repo      string    `json:"repo"`
	Tag       string    `json:"tag"`
	Digest    string    `json:"digest"`
	Status    string    `json:"status"` // ok | error
	Error     string    `json:"error,omitempty"`
	OS        string    `json:"os,omitempty"`
	ScannedAt time.Time `json:"scannedAt"`
	Counts    Counts    `json:"counts"`
	// Only filled for single-result reads.
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

type Run struct {
	ID         int64      `json:"id"`
	Trigger    string     `json:"trigger"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	Total      int        `json:"total"`
	Scanned    int        `json:"scanned"`
	Failed     int        `json:"failed"`
	Error      string     `json:"error,omitempty"`
}

func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS results (
  repo TEXT NOT NULL, tag TEXT NOT NULL, digest TEXT NOT NULL,
  status TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '',
  scanned_at INTEGER NOT NULL,
  critical INTEGER NOT NULL DEFAULT 0, high INTEGER NOT NULL DEFAULT 0, medium INTEGER NOT NULL DEFAULT 0,
  low INTEGER NOT NULL DEFAULT 0, unknown INTEGER NOT NULL DEFAULT 0,
  vulnerabilities TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (repo, tag)
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, trigger TEXT NOT NULL,
  started_at INTEGER NOT NULL, finished_at INTEGER,
  total INTEGER NOT NULL DEFAULT 0, scanned INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT ''
);`)
	if err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) get(key string) (string, bool) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	return v, err == nil
}

func (s *Store) set(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Settings returns stored settings, falling back to defaults.
func (s *Store) Settings(def Settings) Settings {
	out := def
	if v, ok := s.get("enabled"); ok {
		out.Enabled = v == "true"
	}
	if v, ok := s.get("intervalMinutes"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			out.IntervalMinutes = n
		}
	}
	if v, ok := s.get("ignoreUnfixed"); ok {
		out.IgnoreUnfixed = v == "true"
	}
	return out
}

func (s *Store) SaveSettings(st Settings) error {
	if err := s.set("enabled", strconv.FormatBool(st.Enabled)); err != nil {
		return err
	}
	if err := s.set("intervalMinutes", strconv.Itoa(st.IntervalMinutes)); err != nil {
		return err
	}
	return s.set("ignoreUnfixed", strconv.FormatBool(st.IgnoreUnfixed))
}

func (s *Store) SaveResult(r Result) error {
	vulns, err := json.Marshal(r.Vulnerabilities)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO results
(repo, tag, digest, status, error, os, scanned_at, critical, high, medium, low, unknown, vulnerabilities)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(repo, tag) DO UPDATE SET digest=excluded.digest, status=excluded.status, error=excluded.error,
os=excluded.os, scanned_at=excluded.scanned_at, critical=excluded.critical, high=excluded.high,
medium=excluded.medium, low=excluded.low, unknown=excluded.unknown, vulnerabilities=excluded.vulnerabilities`,
		r.Repo, r.Tag, r.Digest, r.Status, r.Error, r.OS, r.ScannedAt.Unix(),
		r.Counts.Critical, r.Counts.High, r.Counts.Medium, r.Counts.Low, r.Counts.Unknown, string(vulns))
	return err
}

const resultCols = `repo, tag, digest, status, error, os, scanned_at, critical, high, medium, low, unknown`

func scanResult(row interface{ Scan(...any) error }, extra ...any) (Result, error) {
	var r Result
	var ts int64
	dest := []any{&r.Repo, &r.Tag, &r.Digest, &r.Status, &r.Error, &r.OS, &ts,
		&r.Counts.Critical, &r.Counts.High, &r.Counts.Medium, &r.Counts.Low, &r.Counts.Unknown}
	err := row.Scan(append(dest, extra...)...)
	r.ScannedAt = time.Unix(ts, 0).UTC()
	return r, err
}

// Results lists summaries, for one repository or for all when repo is empty.
func (s *Store) Results(repo string) ([]Result, error) {
	q := `SELECT ` + resultCols + ` FROM results`
	args := []any{}
	if repo != "" {
		q += ` WHERE repo = ?`
		args = append(args, repo)
	}
	rows, err := s.db.Query(q+` ORDER BY repo, tag`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Result{}
	for rows.Next() {
		r, err := scanResult(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Result returns one result with its vulnerability list.
func (s *Store) Result(repo, tag string) (*Result, error) {
	var vulns string
	r, err := scanResult(s.db.QueryRow(`SELECT `+resultCols+`, vulnerabilities FROM results WHERE repo = ? AND tag = ?`, repo, tag), &vulns)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(vulns), &r.Vulnerabilities); err != nil {
		return nil, err
	}
	return &r, nil
}

// Prune removes results whose tag no longer exists in the registry.
func (s *Store) Prune(existing map[string]bool) (int, error) {
	rows, err := s.db.Query(`SELECT repo, tag FROM results`)
	if err != nil {
		return 0, err
	}
	var stale [][2]string
	for rows.Next() {
		var repo, tag string
		if err := rows.Scan(&repo, &tag); err != nil {
			rows.Close()
			return 0, err
		}
		if !existing[repo+":"+tag] {
			stale = append(stale, [2]string{repo, tag})
		}
	}
	rows.Close()
	for _, k := range stale {
		if _, err := s.db.Exec(`DELETE FROM results WHERE repo = ? AND tag = ?`, k[0], k[1]); err != nil {
			return 0, err
		}
	}
	return len(stale), nil
}

func (s *Store) StartRun(trigger string, total int) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO runs (trigger, started_at, total) VALUES (?, ?, ?)`, trigger, time.Now().Unix(), total)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateRun(id int64, total, scanned, failed int) error {
	_, err := s.db.Exec(`UPDATE runs SET total = ?, scanned = ?, failed = ? WHERE id = ?`, total, scanned, failed, id)
	return err
}

func (s *Store) FinishRun(id int64, errMsg string) error {
	_, err := s.db.Exec(`UPDATE runs SET finished_at = ?, error = ? WHERE id = ?`, time.Now().Unix(), errMsg, id)
	return err
}

// LastFullRun returns the start time of the last finished scheduled or manual full run.
func (s *Store) LastFullRun() (time.Time, bool) {
	var ts int64
	err := s.db.QueryRow(`SELECT started_at FROM runs WHERE trigger IN ('schedule', 'manual') AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&ts)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(ts, 0), true
}

func (s *Store) Runs(limit int) ([]Run, error) {
	rows, err := s.db.Query(`SELECT id, trigger, started_at, finished_at, total, scanned, failed, error FROM runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		var r Run
		var started int64
		var finished sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Trigger, &started, &finished, &r.Total, &r.Scanned, &r.Failed, &r.Error); err != nil {
			return nil, err
		}
		r.StartedAt = time.Unix(started, 0).UTC()
		if finished.Valid {
			t := time.Unix(finished.Int64, 0).UTC()
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AbandonOpenRuns marks runs left open by a crash or restart as finished.
func (s *Store) AbandonOpenRuns() error {
	_, err := s.db.Exec(`UPDATE runs SET finished_at = started_at, error = 'interrupted by restart' WHERE finished_at IS NULL`)
	return err
}
