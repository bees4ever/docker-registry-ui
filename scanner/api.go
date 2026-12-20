// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of docker-registry-ui (fork with Trivy scanning).

package main

import (
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

type API struct {
	cfg      Config
	store    *Store
	registry *Registry
	scanner  *Scanner
	log      *slog.Logger

	authMu    sync.Mutex
	authCache map[[32]byte]time.Time
}

func NewAPI(cfg Config, store *Store, registry *Registry, scanner *Scanner, log *slog.Logger) *API {
	return &API{cfg: cfg, store: store, registry: registry, scanner: scanner, log: log, authCache: map[[32]byte]time.Time{}}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.Handle("GET /api/status", a.auth(a.status))
	mux.Handle("PUT /api/settings", a.auth(a.saveSettings))
	mux.Handle("POST /api/scan", a.auth(a.scan))
	mux.Handle("GET /api/results", a.auth(a.results))
	mux.Handle("GET /api/result", a.auth(a.result))
	return mux
}

// auth lets a request through when the registry accepts its credentials, so
// the UI needs no login of its own.
func (a *API) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		key := sha256.Sum256([]byte(header))
		a.authMu.Lock()
		exp, ok := a.authCache[key]
		a.authMu.Unlock()
		if ok && time.Now().Before(exp) {
			next(w, r)
			return
		}
		code, challenge, err := a.registry.CheckAuth(r.Context(), header)
		if err != nil {
			writeError(w, http.StatusBadGateway, "registry unreachable: "+err.Error())
			return
		}
		if code != http.StatusOK {
			if challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			writeError(w, http.StatusUnauthorized, "registry credentials required")
			return
		}
		a.authMu.Lock()
		if len(a.authCache) > 1000 {
			a.authCache = map[[32]byte]time.Time{}
		}
		a.authCache[key] = time.Now().Add(time.Minute)
		a.authMu.Unlock()
		next(w, r)
	})
}

func (a *API) status(w http.ResponseWriter, r *http.Request) {
	active, queued, next := a.scanner.Status()
	runs, err := a.store.Runs(10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{
		"settings": a.store.Settings(a.cfg.Defaults),
		"active":   active,
		"queued":   queued,
		"runs":     runs,
	}
	if !next.IsZero() {
		resp["nextRun"] = next.UTC()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) saveSettings(w http.ResponseWriter, r *http.Request) {
	var st Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&st); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if st.IntervalMinutes < 15 || st.IntervalMinutes > 60*24*30 {
		writeError(w, http.StatusBadRequest, "intervalMinutes must be between 15 and 43200")
		return
	}
	if err := a.store.SaveSettings(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.scanner.Reschedule()
	writeJSON(w, http.StatusOK, st)
}

func (a *API) scan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Targets []Target `json:"targets"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	for _, t := range body.Targets {
		if t.Repo == "" || t.Tag == "" {
			writeError(w, http.StatusBadRequest, "each target needs repo and tag")
			return
		}
	}
	trigger := "manual"
	if len(body.Targets) > 0 {
		trigger = "manual-tags"
	}
	if err := a.scanner.Enqueue(Job{Trigger: trigger, Targets: body.Targets}); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": true})
}

func (a *API) results(w http.ResponseWriter, r *http.Request) {
	res, err := a.store.Results(r.URL.Query().Get("repo"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) result(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := a.store.Result(q.Get("repo"), q.Get("tag"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if res == nil {
		writeError(w, http.StatusNotFound, "not scanned yet")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
