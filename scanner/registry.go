// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of docker-registry-ui (fork with Trivy scanning).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Registry talks to a Docker Registry HTTP API V2 with Basic auth.
type Registry struct {
	base     string // e.g. http://registry:5000
	username string
	password string
	client   *http.Client
}

func NewRegistry(base, username, password string) *Registry {
	return &Registry{
		base:     strings.TrimRight(base, "/"),
		username: username,
		password: password,
		client:   &http.Client{Timeout: 30 * time.Second},
	}
}

// Host returns the host:port part used in image references.
func (r *Registry) Host() string {
	u, err := url.Parse(r.base)
	if err != nil {
		return r.base
	}
	return u.Host
}

// Insecure reports whether the registry is reached over plain HTTP.
func (r *Registry) Insecure() bool {
	return strings.HasPrefix(r.base, "http://")
}

func (r *Registry) do(ctx context.Context, method, path string, header http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, r.base+path, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if r.username != "" {
		req.SetBasicAuth(r.username, r.password)
	}
	return r.client.Do(req)
}

// Catalog lists all repositories, following pagination.
func (r *Registry) Catalog(ctx context.Context) ([]string, error) {
	var all []string
	path := "/v2/_catalog?n=1000"
	for path != "" {
		resp, err := r.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var body struct {
			Repositories []string `json:"repositories"`
		}
		err = decode(resp, &body)
		if err != nil {
			return nil, fmt.Errorf("catalog: %w", err)
		}
		all = append(all, body.Repositories...)
		path = nextLink(resp.Header.Get("Link"))
	}
	return all, nil
}

// Tags lists all tags of a repository.
func (r *Registry) Tags(ctx context.Context, repo string) ([]string, error) {
	resp, err := r.do(ctx, http.MethodGet, "/v2/"+repo+"/tags/list", nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Tags []string `json:"tags"`
	}
	if err := decode(resp, &body); err != nil {
		return nil, fmt.Errorf("tags of %s: %w", repo, err)
	}
	return body.Tags, nil
}

var manifestAccept = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

// Digest returns the manifest digest a tag points to.
func (r *Registry) Digest(ctx context.Context, repo, tag string) (string, error) {
	resp, err := r.do(ctx, http.MethodHead, "/v2/"+repo+"/manifests/"+tag, http.Header{"Accept": {manifestAccept}})
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("manifest %s:%s: HTTP %d", repo, tag, resp.StatusCode)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if d == "" {
		return "", fmt.Errorf("manifest %s:%s: no Docker-Content-Digest header", repo, tag)
	}
	return d, nil
}

// CheckAuth forwards a client's Authorization header to the registry and
// returns the status code and the WWW-Authenticate challenge, if any.
func (r *Registry) CheckAuth(ctx context.Context, authorization string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+"/v2/", nil)
	if err != nil {
		return 0, "", err
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), nil
}

func decode(resp *http.Response, v any) error {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// nextLink parses `</v2/_catalog?last=x&n=1000>; rel="next"`.
func nextLink(link string) string {
	if link == "" {
		return ""
	}
	start, end := strings.Index(link, "<"), strings.Index(link, ">")
	if start < 0 || end <= start {
		return ""
	}
	return link[start+1 : end]
}
