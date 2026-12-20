// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of docker-registry-ui (fork with Trivy scanning).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Target is one image tag to scan.
type Target struct {
	Repo string `json:"repo"`
	Tag  string `json:"tag"`
}

// Job is a full registry scan (Targets empty) or a scan of given tags.
type Job struct {
	Trigger string
	Targets []Target
}

// Progress describes the run in flight.
type Progress struct {
	RunID   int64   `json:"runId"`
	Trigger string  `json:"trigger"`
	Total   int     `json:"total"`
	Done    int     `json:"done"`
	Current *Target `json:"current,omitempty"`
}

type Scanner struct {
	cfg      Config
	store    *Store
	registry *Registry
	log      *slog.Logger

	jobs   chan Job
	wake   chan struct{} // settings changed: recompute the schedule
	mu     sync.Mutex
	active *Progress
	queued int
	next   time.Time
}

func NewScanner(cfg Config, store *Store, registry *Registry, log *slog.Logger) *Scanner {
	return &Scanner{
		cfg:      cfg,
		store:    store,
		registry: registry,
		log:      log,
		jobs:     make(chan Job, 64),
		wake:     make(chan struct{}, 1),
	}
}

// Enqueue adds a job; it fails when the queue is full.
func (s *Scanner) Enqueue(j Job) error {
	select {
	case s.jobs <- j:
		s.mu.Lock()
		s.queued++
		s.mu.Unlock()
		return nil
	default:
		return fmt.Errorf("scan queue is full")
	}
}

// Reschedule makes the scheduler re-read the settings.
func (s *Scanner) Reschedule() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Scanner) Status() (active *Progress, queued int, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		p := *s.active
		active = &p
	}
	return active, s.queued, s.next
}

// Run starts the scheduler and the worker; it blocks until ctx ends.
func (s *Scanner) Run(ctx context.Context) {
	go s.schedule(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.jobs:
			s.mu.Lock()
			s.queued--
			s.mu.Unlock()
			s.runJob(ctx, j)
		}
	}
}

func (s *Scanner) schedule(ctx context.Context) {
	for {
		st := s.store.Settings(s.cfg.Defaults)
		var wait <-chan time.Time
		if st.Enabled && st.IntervalMinutes > 0 {
			interval := time.Duration(st.IntervalMinutes) * time.Minute
			next := time.Now().Add(s.cfg.StartDelay)
			if last, ok := s.store.LastFullRun(); ok && last.Add(interval).After(next) {
				next = last.Add(interval)
			}
			s.setNext(next)
			wait = time.After(time.Until(next))
		} else {
			s.setNext(time.Time{})
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			continue
		case <-wait:
			if err := s.Enqueue(Job{Trigger: "schedule"}); err != nil {
				s.log.Warn("scheduled scan skipped", "err", err)
			}
			// Do not schedule again before this run has been recorded.
			s.waitIdle(ctx)
		}
	}
}

func (s *Scanner) setNext(t time.Time) {
	s.mu.Lock()
	s.next = t
	s.mu.Unlock()
}

func (s *Scanner) waitIdle(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			idle := s.active == nil && s.queued == 0
			s.mu.Unlock()
			if idle {
				return
			}
		}
	}
}

func (s *Scanner) runJob(ctx context.Context, j Job) {
	targets := j.Targets
	full := len(targets) == 0
	runID, err := s.store.StartRun(j.Trigger, len(targets))
	if err != nil {
		s.log.Error("start run", "err", err)
		return
	}
	s.mu.Lock()
	s.active = &Progress{RunID: runID, Trigger: j.Trigger, Total: len(targets)}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = nil
		s.mu.Unlock()
	}()

	if full {
		targets, err = s.allTargets(ctx)
		if err != nil {
			s.log.Error("list registry", "err", err)
			_ = s.store.FinishRun(runID, err.Error())
			return
		}
		existing := map[string]bool{}
		for _, t := range targets {
			existing[t.Repo+":"+t.Tag] = true
		}
		if n, err := s.store.Prune(existing); err != nil {
			s.log.Warn("prune", "err", err)
		} else if n > 0 {
			s.log.Info("pruned results of deleted tags", "count", n)
		}
	}
	s.log.Info("scan run started", "run", runID, "trigger", j.Trigger, "targets", len(targets))
	if err := s.waitForTrivy(ctx); err != nil {
		s.log.Error("trivy server not ready", "err", err)
		_ = s.store.UpdateRun(runID, len(targets), 0, 0)
		_ = s.store.FinishRun(runID, err.Error())
		return
	}

	settings := s.store.Settings(s.cfg.Defaults)
	byDigest := map[string]Result{} // a digest shared by several tags is scanned once
	scanned, failed := 0, 0
	for i, t := range targets {
		if ctx.Err() != nil {
			break
		}
		t := t
		s.mu.Lock()
		s.active.Total, s.active.Done, s.active.Current = len(targets), i, &t
		s.mu.Unlock()

		res := s.scanTarget(ctx, t, settings, byDigest)
		if res.Status != "ok" && s.keepPrevious(res) {
			// A transient failure must not hide the last good report of the same image.
			failed++
			s.log.Warn("scan failed, keeping previous report", "image", t.Repo+":"+t.Tag, "err", res.Error)
			_ = s.store.UpdateRun(runID, len(targets), scanned, failed)
			continue
		}
		if err := s.store.SaveResult(res); err != nil {
			s.log.Error("save result", "err", err)
		}
		if res.Status == "ok" {
			scanned++
		} else {
			failed++
			s.log.Warn("scan failed", "image", t.Repo+":"+t.Tag, "err", res.Error)
		}
		_ = s.store.UpdateRun(runID, len(targets), scanned, failed)
	}
	_ = s.store.FinishRun(runID, "")
	s.log.Info("scan run finished", "run", runID, "scanned", scanned, "failed", failed)
}

func (s *Scanner) keepPrevious(res Result) bool {
	prev, err := s.store.Result(res.Repo, res.Tag)
	return err == nil && prev != nil && prev.Status == "ok" && (res.Digest == "" || prev.Digest == res.Digest)
}

// waitForTrivy waits until the Trivy server answers; on first start it
// downloads its vulnerability database before it listens.
func (s *Scanner) waitForTrivy(ctx context.Context) error {
	if s.cfg.TrivyServer == "" {
		return nil
	}
	url := strings.TrimRight(s.cfg.TrivyServer, "/") + "/healthz"
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(s.cfg.TrivyWait)
	for {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: %w", url, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *Scanner) allTargets(ctx context.Context) ([]Target, error) {
	repos, err := s.registry.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	var out []Target
	for _, repo := range repos {
		tags, err := s.registry.Tags(ctx, repo)
		if err != nil {
			s.log.Warn("list tags", "repo", repo, "err", err)
			continue
		}
		for _, tag := range tags {
			out = append(out, Target{Repo: repo, Tag: tag})
		}
	}
	return out, nil
}

func (s *Scanner) scanTarget(ctx context.Context, t Target, st Settings, byDigest map[string]Result) Result {
	res := Result{Repo: t.Repo, Tag: t.Tag, ScannedAt: time.Now().UTC()}
	digest, err := s.registry.Digest(ctx, t.Repo, t.Tag)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	res.Digest = digest
	if prev, ok := byDigest[digest]; ok {
		prev.Repo, prev.Tag = t.Repo, t.Tag
		return prev
	}
	report, err := s.trivy(ctx, s.registry.Host()+"/"+t.Repo+"@"+digest, st)
	if err != nil {
		res.Status, res.Error = "error", err.Error()
		return res
	}
	res.Status = "ok"
	res.OS = report.os()
	res.Vulnerabilities = report.vulnerabilities()
	res.Counts = countSeverities(res.Vulnerabilities)
	byDigest[digest] = res
	return res
}

type trivyReport struct {
	Metadata struct {
		OS *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func (r trivyReport) os() string {
	if r.Metadata.OS == nil {
		return ""
	}
	return strings.TrimSpace(r.Metadata.OS.Family + " " + r.Metadata.OS.Name)
}

func (r trivyReport) vulnerabilities() []Vulnerability {
	out := []Vulnerability{}
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			out = append(out, Vulnerability{
				ID: v.VulnerabilityID, Target: res.Target, PkgName: v.PkgName,
				InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion,
				Severity: v.Severity, Title: v.Title, PrimaryURL: v.PrimaryURL,
			})
		}
	}
	return out
}

func countSeverities(vs []Vulnerability) Counts {
	var c Counts
	for _, v := range vs {
		switch v.Severity {
		case "CRITICAL":
			c.Critical++
		case "HIGH":
			c.High++
		case "MEDIUM":
			c.Medium++
		case "LOW":
			c.Low++
		default:
			c.Unknown++
		}
	}
	return c
}

// trivy runs the Trivy CLI as a client of the Trivy server.
func (s *Scanner) trivy(ctx context.Context, ref string, st Settings) (*trivyReport, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.ScanTimeout+time.Minute)
	defer cancel()
	args := []string{
		"image", "--quiet", "--format", "json", "--scanners", "vuln",
		"--timeout", s.cfg.ScanTimeout.String(),
		"--cache-dir", s.cfg.CacheDir,
		"--image-src", "remote",
	}
	if s.cfg.TrivyServer != "" {
		args = append(args, "--server", s.cfg.TrivyServer)
	}
	if st.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	if s.registry.Insecure() {
		args = append(args, "--insecure")
	}
	args = append(args, ref)

	cmd := exec.CommandContext(ctx, s.cfg.TrivyBin, args...)
	cmd.Env = append(os.Environ(),
		"TRIVY_USERNAME="+s.registry.username,
		"TRIVY_PASSWORD="+s.registry.password,
	)
	if s.cfg.TrivyToken != "" {
		cmd.Env = append(cmd.Env, "TRIVY_TOKEN="+s.cfg.TrivyToken)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		return nil, fmt.Errorf("trivy: %v: %s", err, msg)
	}
	var report trivyReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return nil, fmt.Errorf("trivy output: %w", err)
	}
	return &report, nil
}
