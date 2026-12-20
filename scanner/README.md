# Trivy scanner for Docker Registry UI

This fork adds vulnerability scanning to Docker Registry UI. A small Go service (`scanner`) scans every tag in the registry with [Trivy](https://trivy.dev) on a schedule. The UI shows the results.

```
browser ──► registry-ui (nginx) ──/v2/──────────► registry:5000
                              └──/v2/_scanner/──► scanner:8080 ──► trivy server:4954
                                                     │                 (vuln DB)
                                                     └── SQLite in /data
```

- **Tag list:** a *Vulns* column with critical/high badges, or a button that scans the tag now.
- **Report page:** the CVE list of a tag, filterable by severity and "only with fix". Opened by clicking a badge.
- **Settings page:** opened with the shield icon in the header. It sets the interval (1 h … 1 week) and the option to ignore unfixed vulnerabilities, and has a "Scan all now" button. It also shows the progress and the last runs.

The scanner checks every API call against the registry. It forwards the browser's Basic auth to `registry/v2/`. Anyone who can log in to the registry can therefore see and use the scanner, and nobody else can. The API sits under `/v2/_scanner/`, so the browser sends the credentials it already uses for the registry, and no second login is needed.

## Compose example

```yaml
services:
  registry:
    image: registry:2
    # … unchanged …

  trivy:
    image: aquasec/trivy:0.76.2 # same version as the scanner image
    restart: always
    command: ["server", "--listen", "0.0.0.0:4954", "--cache-dir", "/cache", "--token", "${TRIVY_SERVER_TOKEN}"]
    volumes:
      - trivy-cache:/cache

  scanner:
    image: ghcr.io/bees4ever/docker-registry-ui-scanner:main
    restart: always
    depends_on: [registry, trivy]
    environment:
      REGISTRY_URL: http://registry:5000
      REGISTRY_USERNAME: ${SCANNER_REGISTRY_USERNAME}
      REGISTRY_PASSWORD: ${SCANNER_REGISTRY_PASSWORD}
      TRIVY_SERVER: http://trivy:4954
      TRIVY_SERVER_TOKEN: ${TRIVY_SERVER_TOKEN}
      SCAN_INTERVAL_MINUTES: "360"
    volumes:
      - scanner-data:/data

  registry-ui:
    image: ghcr.io/bees4ever/docker-registry-ui:main
    restart: always
    depends_on: [registry, scanner]
    environment:
      SINGLE_REGISTRY: "true"
      NGINX_PROXY_PASS_URL: http://registry:5000
      SCANNER_URL: http://scanner:8080
      REGISTRY_SECURED: "true"

volumes:
  trivy-cache:
  scanner-data:
```

## Scanner configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `REGISTRY_URL` | `http://registry:5000` | Registry reached from the scanner. Plain `http://` makes Trivy run with `--insecure`. |
| `REGISTRY_USERNAME` / `REGISTRY_PASSWORD` | – | A registry account with read access. |
| `TRIVY_SERVER` | – | Trivy server URL. When empty, Trivy runs standalone and downloads its own DB into `/data`. |
| `TRIVY_SERVER_TOKEN` | – | Must match the server's `--token`. |
| `SCAN_ENABLED` | `true` | Default for the schedule. The UI setting overrides it. |
| `SCAN_INTERVAL_MINUTES` | `360` | Default interval. The UI setting overrides it (15 min … 30 days). |
| `SCAN_IGNORE_UNFIXED` | `false` | Default for "ignore vulnerabilities without a fix". |
| `SCAN_TIMEOUT` | `15m` | Timeout for one image. |
| `SCAN_START_DELAY` | `1m` | Earliest first scheduled run after start. |
| `TRIVY_WAIT` | `15m` | How long a run waits for the Trivy server, which downloads its DB on first start. |
| `DATA_DIR` | `/data` | SQLite database and Trivy layer cache. |

## UI configuration

| Variable | Meaning |
| --- | --- |
| `SCANNER_URL` | Enables the integration and proxies `/v2/_scanner/` to this URL. Requires `NGINX_PROXY_PASS_URL`. |

## Behaviour

- A full run lists all repositories and tags. Tags that point to the same digest are scanned only once. Results of deleted tags are removed.
- When a scan fails, for example because Trivy is not reachable, the last good report of the same digest is kept.
- Runs never overlap. Manual scans and single-tag scans are queued.

## API

All endpoints except `/healthz` need registry credentials.

| Method | Path | |
| --- | --- | --- |
| GET | `/api/status` | Settings, active run, queue, next run, last 10 runs |
| PUT | `/api/settings` | `{"enabled":true,"intervalMinutes":360,"ignoreUnfixed":false}` |
| POST | `/api/scan` | Empty body = full scan; `{"targets":[{"repo":"a/b","tag":"1.0"}]}` = those tags |
| GET | `/api/results?repo=a/b` | Summaries (all repositories when `repo` is empty) |
| GET | `/api/result?repo=a/b&tag=1.0` | One report with all vulnerabilities |
