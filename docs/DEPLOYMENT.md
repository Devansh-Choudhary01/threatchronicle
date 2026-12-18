# Deploying ThreatChronicle publicly

**Status (18 December 2026):** the code supports a public deployment behind an HTTPS tunnel or reverse proxy. No deployment has been made, and none of the steps below has been run against a live server or a real domain.

## How the public setup works

```
Visitor ──HTTPS──> Cloudflare (TLS, free managed WAF, rate-limit rule)
                     │  tunnel, no open inbound port
                     ▼
            cloudflared on the server ──> server.py on 127.0.0.1:8000 (TC_ENV=production)
                                               │
            systemd timer every 15 min ──> sync.py due ──> SQLite in /var/lib/threatchronicle
```

- `server.py` still listens only on `127.0.0.1`. The public reaches it only through the tunnel or a proxy on the same machine. Do not change the bind address.
- With `TC_ENV=production` the server:
  - answers only the host names in `TC_PUBLIC_HOSTS`;
  - counts rate limits per visitor, using the address in `TC_TRUSTED_PROXY_HEADER` (trusted only from a loopback peer; IPv6 grouped by /64), under whole-server ceilings;
  - accepts AI requests only from `https://` on the public host names;
  - sends `Strict-Transport-Security` (`TC_HSTS_MAX_AGE`, default one day; `includeSubDomains` only with `TC_HSTS_INCLUDE_SUBDOMAINS=1`);
  - returns 404 for `/api/sync` and every `/api/admin/*` route. Administration uses `sync.py` and `incident_admin.py` over SSH;
  - does not run sync jobs in the web process. `sync.py due` runs them from a timer, including the daily verified `backup` and `health` jobs.
- Development behaviour is unchanged: loopback only, proxy headers ignored, Vite origin allowed.

### Per-visitor limits (per minute)

| Kind | Per visitor | Whole server |
| --- | --- | --- |
| Reads (`/api/*` GET) | 240 | 6,000 |
| Live NVD lookups (`/api/cves/{id}`) | 6 | 15 |
| AI questions | 20 | 120 |
| Research graph and history | 60 | 600 |

The AI engine also keeps its own hourly per-visitor limit and daily request budget. Add a Cloudflare rate limiting rule on `/api/` as a first line of defence; these in-app limits are the backstop.

## Hosting options

| Option | Cost | Runs without your PC | Effort | Notes |
| --- | --- | --- | --- | --- |
| **A. Small always-free Linux VM + Cloudflare Tunnel** (recommended) | Free within the providers' free tiers | Yes | Low: uses this code as is | [Google Cloud](https://docs.cloud.google.com/free) lists one e2-micro VM, 30 GB-months of standard disk, in us-west1, us-central1 or us-east1. [Oracle](https://docs.oracle.com/iaas/Content/FreeTier/resourceref.htm) Always Free reportedly cut its Arm allowance in 2026; confirm in the console. The e2-micro has 1 GB of memory, so watch memory during syncs. |
| B. This PC + Cloudflare Tunnel | Free | No | Lowest | Good for a soft launch. The site goes down whenever the PC sleeps or restarts. |
| C. Cloudflare Workers + D1 + static assets | Free within Workers Free limits | Yes | High: rewrite the Python API in TypeScript | The roadmap's long-term design. Verify the [Workers](https://developers.cloudflare.com/workers/platform/pricing/) and [D1](https://developers.cloudflare.com/d1/platform/limits/) limits against the 282 MB archive first. |

All options need a domain name on Cloudflare. A domain usually costs money each year; that is the one expense this setup cannot avoid. Confirm current free limits yourself before signing up: they change, and the figures above come from provider pages checked on 18 December 2026.

## Steps for option A (Ubuntu 24.04)

1. Create the VM in a free-tier region. Do not open any inbound port except SSH.
2. Install Python 3.12, Node.js 22 and `cloudflared`. Create a `threatchronicle` system user.
3. Put the code in `/opt/threatchronicle`. Build the frontend on your PC or in CI (`cd apps/web && npm ci && npm run build`) and copy `apps/web/dist` across: a 1 GB VM can run out of memory during the build.
4. Create `/var/lib/threatchronicle` (owned by `threatchronicle`). Copy the database there with the SQLite backup API (not a raw file copy while it is open), then run `PRAGMA integrity_check`.
5. Copy `deploy/production.env.example` to `/etc/threatchronicle/production.env`, fill it in, `chmod 600`.
6. Install the units from `deploy/systemd/`, then `systemctl enable --now threatchronicle-web threatchronicle-sync.timer`.
7. Create the tunnel from `deploy/cloudflared/config.example.yml` and run `cloudflared` as a service.
8. In Cloudflare: SSL mode Full, "Always Use HTTPS" on, the free managed ruleset on, and a rate limiting rule on `/api/`.
9. Check from outside: every page loads over HTTPS; `curl -I https://<domain>/` shows `Strict-Transport-Security`; `POST /api/sync` returns 404; an AI question works.
10. Copy the nightly backups off the VM (for example an encrypted copy to another free storage account) and test one restore.

## Secret scanning and CI

`.github/workflows/ci.yml` runs the Python tests, the frontend tests and build, `npm audit` for high-severity issues, and gitleaks on the full history. The gitleaks action is free for personal-account repositories; an organization-owned repository needs a `GITLEAKS_LICENSE` secret. `.github/dependabot.yml` opens weekly npm update PRs. Turn on GitHub secret scanning and push protection in the repository settings if your plan offers them.
