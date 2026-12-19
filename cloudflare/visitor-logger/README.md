# Visitor analytics and scanner protection

This Cloudflare Worker fronts `matspoems.com`. It forwards normal traffic to
GitHub Pages, records top-level HTML page visits in D1, and blocks
high-confidence vulnerability scanners and automated tools.

Page records include the timestamp, IP address, approximate Cloudflare
location, path without query parameters, sanitized referrer, user agent,
network, and classification evidence. Blocked requests are stored separately in
`security_events`. All visit, security, session, profile, engagement, and
classification records are retained indefinitely in D1. The scheduled job does
not delete old records. Cookie expiry does not expire stored evidence.

The authenticated `GET /_visitor-export?table=visits` endpoint exports every
record with keyset pagination, including bots. Supported tables are `visits`,
`security_events`, `analytics_events`, `classification_events`, `sessions`, and
`visitor_profiles`. Follow `next_cursor` as `after` and preserve `through` from
the first response until `next_cursor` is null. `limit` is capped at 500 per
response, not per export. New rows above the initial high-water mark are left
for the next export. Session and profile values can change during an export.

Use `export-logs.ps1 -OutputDirectory <private-folder>` for a complete timestamped
JSONL snapshot with row counts and SHA256 checksums. Store snapshots privately;
they contain raw visitor data. D1 storage quotas still apply; indefinite
retention means no application expiry, not unlimited provider capacity. Records
already deleted by the previous retention job cannot be recreated from current
tables; older backups must be inspected separately.

Daily reporting uses a conservative session classifier. Visits are split after
30 minutes of inactivity; single browser-looking requests remain uncertain;
and impossible page velocity or rapid route sweeps are classified as automated.
Target-area visits are highlighted only after session-level evaluation.

The site assigns a random 30-day first-party visitor identifier and a 30-minute session identifier.
An allowlisted beacon records page visibility milestones and internal link
clicks. Referral attribution combines the HTTP referrer, browser referrer, and
`utm_source`, `utm_medium`, and `utm_campaign`; other query parameters are not
stored. Each request observation, browser event, classification transition, and
alert is retained as versioned evidence for later re-evaluation. A session sends
one real-time email when it first crosses the probable-human threshold.
UTM and browser-referrer values remain attribution claims; only a server-observed
external HTTP referrer establishes durable referral history. Scheduled runs
retry recent human sessions whose real-time email was not delivered.

Authenticated audit access is available at
`/_visitor-audit?session_id=<uuid>`. It returns the session, visits, engagement
events, classification history, visitor profile, and related security events.

An authenticated `POST /_visitor-retro-report` generates an emailed `retro-v2`
lookback grouped by every exact IP with a server-recorded external referral.
Historical rows are classified as HTML pages, assets, or technical probes before
session reconstruction. Only HTML pages contribute page, route, and page-span
metrics; assets are excluded, while scanner and discovery paths remain automation
evidence. Add `?email=0` to return the protected report text without sending it.
The report uses only evidence present in historical rows and labels IP groups
likely human, uncertain, mixed, or likely automated. An IP is explicitly treated
as a low-quality grouping key rather than a person-level identity.

Run `npm test` for the observed-traffic classifier fixtures.

The `/_visitor-logs` endpoint and both email-test query parameters require
`Authorization: Bearer <LOG_API_TOKEN>`. Keep that token and `RESEND_API_KEY` in
Wrangler secrets; never commit them.

## Existing database upgrade

Apply this once before deploying the hardened Worker:

```powershell
npx wrangler@latest d1 execute matspoems-visitors --remote --file migrations/0001_harden_logging.sql
```

Fresh databases can instead be initialized with `schema.sql`.

## Validate and deploy

```powershell
npm install
npm run check
npm run deploy
```

Raw IP addresses may constitute personal data. The public site links to a
privacy notice. Keep Cloudflare access restricted and use these records only for
the disclosed security and audience-measurement purposes. Classification is
probabilistic and does not identify a visitor as a real-world person.
