/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Client for the Trivy scanner service (see scanner/ in this repository).
 * nginx proxies `/v2/_scanner/` to the scanner, so the browser sends the
 * registry Basic auth it already has for `/v2/`.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'];

function scannerBase(registryUrl) {
  return `${(registryUrl || '').replace(/\/$/, '')}/v2/_scanner/api`;
}

async function request(registryUrl, path, options = {}) {
  const res = await fetch(scannerBase(registryUrl) + path, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  let body;
  try {
    body = await res.json();
  } catch (e) {
    body = undefined;
  }
  if (!res.ok) {
    const err = new Error((body && body.error) || `Scanner: HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return body;
}

export function getStatus(registryUrl) {
  return request(registryUrl, '/status');
}

export function saveSettings(registryUrl, settings) {
  return request(registryUrl, '/settings', { method: 'PUT', body: JSON.stringify(settings) });
}

export function triggerScan(registryUrl, targets) {
  return request(registryUrl, '/scan', { method: 'POST', body: JSON.stringify({ targets: targets || [] }) });
}

/** Returns a Map tag -> result summary for one repository. */
export async function getResults(registryUrl, repo) {
  const results = await request(registryUrl, `/results?repo=${encodeURIComponent(repo)}`);
  return new Map((results || []).map((r) => [r.tag, r]));
}

export function getResult(registryUrl, repo, tag) {
  return request(registryUrl, `/result?repo=${encodeURIComponent(repo)}&tag=${encodeURIComponent(tag)}`);
}

export function formatDate(value) {
  if (!value) {
    return '–';
  }
  const d = new Date(value);
  return isNaN(d.getTime()) ? '–' : d.toLocaleString();
}
