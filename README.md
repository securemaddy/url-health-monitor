# SitePulse

SitePulse is a public-facing, anonymous website performance checker. A visitor enters a public HTTP(S) URL and gets a one-time Chromium report with page-load timing, Core Web Vitals, and a short list of useful investigation leads.

It is a diagnostic snapshot, not a guarantee of availability or a substitute for real-user monitoring. The first release runs one visit from one region; it does not save submitted URLs, reports, screenshots, or browser sessions.

## Run locally

Requirements: Docker Desktop with Compose.

```sh
docker compose up --build
```

Open <http://127.0.0.1:8081>. The local port is `8081` to avoid common development-server port conflicts. To stop the app:

```sh
docker compose down
```

For development without Docker, use Node.js 22 or later:

```sh
npm ci
npx playwright install chromium
npm start
```

Set `PORT` if `8081` is already in use. Run the focused checks with `npm test` and `npm run lint`.

## What a report measures

- First Contentful Paint (FCP), Largest Contentful Paint (LCP), and Cumulative Layout Shift (CLS)
- DNS, TCP, TLS, Time to First Byte (TTFB), response download, DOM interactive, DOM content loaded, and load-event timings
- HTTP status, request count, approximate response bytes, and the eight slowest resources (host only, never path or query)
- Threshold-based next steps for slow origin response, LCP, CLS, large transfers, and timeouts

INP is intentionally marked “not measured”: a one-time page load does not exercise real interactions. Resource transfer sizes reported by the browser may be incomplete for cross-origin assets. The report shows one synthetic run and must not be interpreted as field data or an SLO.

## Design and safety

```mermaid
flowchart LR
    V[Visitor] -->|URL, same-origin API| A[SitePulse API]
    A -->|fresh context| C[Chromium]
    C -->|HTTP proxy only| E[Per-run egress guard]
    E -->|public IP, pinned connection| W[Public website]
    C -->|ephemeral report| A
    A -->|no-store response| V
```

- Bare domains are upgraded to HTTPS. Only HTTP(S) on ports 80 and 443 are accepted; embedded credentials are rejected.
- DNS answers are checked before connecting. Every HTTP request, redirect, and HTTPS tunnel goes through a per-run proxy that resolves once, rejects private/reserved addresses, and connects directly to the validated IP.
- Chromium runs in a fresh, sandboxed context. Compose applies the version-matched Playwright seccomp profile so Chromium can create user namespaces while retaining a default-deny syscall policy. All capabilities are dropped except `SYS_CHROOT`, which Chromium needs for its sandbox; do not replace the profile with `seccomp=unconfined`. Requests are capped at 80, response bytes at 15 MiB, navigation at 25 seconds, and concurrent analyses at two.
- The anonymous API allows three attempts per client IP per 10 minutes. Limits are in memory and reset on restart.
- Submitted URLs and reports are not persisted or written to application logs. The client IP is used only in the in-memory rate limiter; hosting infrastructure may apply its own connection logging and retention.
- Browser-based analysis of untrusted pages is security-sensitive. Keep the container non-root and isolated; for a high-traffic production service, put browser workers in a separate, disposable worker pool with network egress restricted to the guarded proxy.

## Public deployment

The app is packaged as a Docker web service and can be deployed on a container host that supports outbound DNS and TCP 80/443, writable temporary memory, and at least 2 GiB of RAM. Configure the host to provide `PORT` and enable `TRUST_PROXY=true` only when traffic comes through the host’s trusted load balancer. Preserve the Chromium sandbox, `SYS_CHROOT`, and an equivalent seccomp profile that permits user namespaces; do not expose the per-run egress proxy, which binds to loopback inside the service. Browser workers should have no direct outbound network access except through the guarded proxy.

The deployment provider and public domain have not been selected, and this repository has not been deployed. Before sharing a LinkedIn link, deploy the image behind HTTPS, test it from an external network, and confirm the provider’s resource limits and privacy/log-retention behavior.

The seccomp profile in `security/` is from Microsoft Playwright v1.66.1, licensed under Apache-2.0; see `security/NOTICE.txt` and the included license.

## Project checks

```sh
npm run lint
npm test
docker build -t sitepulse .
```
