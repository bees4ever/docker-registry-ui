// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of docker-registry-ui (fork with Trivy scanning).

package main

import (
	"path/filepath"
	"testing"
)

func TestNextLink(t *testing.T) {
	got := nextLink(`</v2/_catalog?last=foo&n=1000>; rel="next"`)
	if got != "/v2/_catalog?last=foo&n=1000" {
		t.Fatalf("got %q", got)
	}
	if nextLink("") != "" {
		t.Fatal("empty link should give empty path")
	}
}

func TestCountSeverities(t *testing.T) {
	c := countSeverities([]Vulnerability{{Severity: "CRITICAL"}, {Severity: "HIGH"}, {Severity: "HIGH"}, {Severity: "X"}})
	if c.Critical != 1 || c.High != 2 || c.Unknown != 1 {
		t.Fatalf("got %+v", c)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	def := Settings{Enabled: true, IntervalMinutes: 360}
	if got := s.Settings(def); got != def {
		t.Fatalf("defaults: %+v", got)
	}
	want := Settings{Enabled: false, IntervalMinutes: 60, IgnoreUnfixed: true}
	if err := s.SaveSettings(want); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings(def); got != want {
		t.Fatalf("saved: %+v", got)
	}
	r := Result{Repo: "a/b", Tag: "1", Digest: "sha256:x", Status: "ok",
		Vulnerabilities: []Vulnerability{{ID: "CVE-1", Severity: "HIGH"}}, Counts: Counts{High: 1}}
	if err := s.SaveResult(r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Result("a/b", "1")
	if err != nil || got == nil || len(got.Vulnerabilities) != 1 || got.Counts.High != 1 {
		t.Fatalf("result: %+v %v", got, err)
	}
	n, err := s.Prune(map[string]bool{})
	if err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
}
