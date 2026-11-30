# skimwatch

**skimwatch watches online stores for client-side attacks**: card skimmers, malicious redirects,
cryptominers and compromised third-party scripts. It runs every night, compares each store with
the previous night, and fails loudly when something new and dangerous shows up.

It started from a real finding. While building [SmartCart](https://github.com/aviollaz/SmartCart),
a supermarket price scraper, I found a payment-card skimmer hidden in the product descriptions
of Jumbo, Disco and Vea (Cencosud Argentina, October 2026): an `<img onerror="eval(atob(...))">`
that hooked the checkout and sent card data to an outside server. I reported it and it was taken
down. skimwatch is the tool I wish had been watching those stores.

## How it works

Every page goes through five independent layers. An attacker who evades one still has to get
past the others.

```mermaid
flowchart LR
    T[targets.yaml] --> F[Polite fetcher<br/>robots.txt, rate limit]
    F --> S[1 · Static analysis<br/>HTML + JS, decoded payloads]
    F --> R[2 · Runtime analysis<br/>headless Chrome + canaries]
    S --> B[3 · Baseline<br/>script fingerprints vs. last scan]
    R --> B
    S --> I[4 · Threat intel<br/>blocklists, look-alikes, domain age]
    R --> I
    F --> P[5 · Hardening<br/>CSP, HSTS, SRI]
    B & I & P --> DB[(Postgres / Neon)]
    DB --> REP[HTML report + CI exit code]
```

| Layer | What it catches | How |
|---|---|---|
| **Static** | Injected skimmers, obfuscated payloads, miners, cloaked redirects, hidden iframes, card forms posting elsewhere | Parses the HTML, extracts every script, event handler and `javascript:` URL, recursively decodes base64, `fromCharCode` and escape sequences, then correlates behaviors: *reads card fields or hooks fetch/XHR* **and** *sends data to a host the store doesn't control* = probable skimmer. WebRTC gets its own rules, because a data channel names no HTTP host: code that runs what arrives over a data channel, or pushes form data through one, is critical |
| **Runtime** | Skimmers that only appear after the page loads, data actually leaving the browser | Loads each page in headless Chrome with an instrumentation script that records every `eval`, every listener on inputs and every request. Then it **types canary values** (a test card number, a fake email) into the page's forms, **moves the pointer over the pay buttons** (never clicking) for skimmers that wait for that moment, and checks whether the canaries show up in any request, WebSocket frame or **WebRTC data channel** to another host, raw, URL-encoded or base64-encoded. That is evidence, not a heuristic. It also records every WebRTC server and peer the page sets up |
| **Baseline** | Supply-chain attacks (a trusted script replaced with a malicious version), new third-party code | Fingerprints every script with SHA-256 and compares it with the previous scan. Also flags scripts that a server sends differently to a browser than to a plain HTTP client, a trick skimmers use to hide from scanners. Scripts served from someone's GitHub repo or npm package through a public CDN are judged by their account, not by the CDN |
| **Intel** | Known-malicious infrastructure, look-alike domains, throwaway domains | Blocklists (a seed list plus abuse.ch URLhaus nightly), look-alike detection against about 80 trusted providers (`google-analytlcs.com`, `googletagmanager-cdn.com`, homoglyphs like `rn` → `m`), RDAP registration dates (skimmer domains are usually days old), bare IP addresses, and URL indicators from published attack reports, which catch one attacker's repository on jsDelivr without blocklisting jsDelivr |
| **Hardening** | Missing defenses | CSP that would or wouldn't stop exfiltration, HSTS, frame protection, third-party scripts without Subresource Integrity |

Every finding has a severity, a plain-language explanation, where it was found and a truncated
evidence snippet. Findings are fingerprinted across scans, so the report separates **new** problems
from known ones, and CI only fails on new ones. "New" means absent from every scan of that store
in the last two weeks, not just from last night's: the browser loads a different set of scripts
on each visit, and bundler chunks are renamed on every deploy, so a one-night comparison kept
re-reporting the same findings. Chunk findings are matched by directory and code, not file name.

<p align="center">
  <img src="docs/report_ejemplo.png" width="760" alt="skimwatch HTML report: four stores, three flagged critical (encoded skimmer in an event handler, payment skimmers, a cryptominer and a cloaked redirect) and one clean">
  <br><sub>The report, generated from the test fixtures in <code>testdata/</code> against made-up
  <code>.invalid</code> stores: a defanged page modeled on the real Vea skimmer, a Magecart-style checkout
  hook, a miner, a cloaked redirect and a clean store.</sub>
</p>

## Results

- **October 2026:** the skimmer in Jumbo, Disco and Vea's product descriptions, reported
  to Cencosud's security team and taken down
  ([write-up](https://www.brodersendarknews.com/p/disco-jumbo-y-vea-un-estudiante-de)).
- **Follow-up:** a full-catalog sweep of **35 Argentine VTEX stores, 318,000+
  products**, using the full-catalog approach described below. It found a
  **stored XSS** on a bank-owned marketplace, reported privately; details stay private
  until it's fixed.

## Deep catalog scan

The nightly scan watches the pages listed in `targets.yaml`. The Cencosud skimmer lived
somewhere else: inside product descriptions, which no page list covers. `deep_scan.py`
walks a VTEX store's **entire catalog** and checks every text field of every product.
It uses only Python's standard library, and ships configured for Jumbo, Disco, Vea and
Carrefour (`STORES` at the top of the file).

- **VTEX stops paginating at item 2,500**, so a large category is split by subcategory
  and, if that isn't enough, by price range (bisection) until every slice fits.
- **Search hides out-of-stock products**, which an attacker's payload doesn't care
  about. A second pass reads the product sitemap and fetches anything the first pass
  missed.
- Every string is HTML-unescaped and recursively decoded (base64, `fromCharCode`,
  escapes) before the same rules as the static layer run on it.

```bash
python deep-scan/deep_scan.py --stores jumbo,vea
```

## Problems I ran into

- **The same finding, every night.** Comparing with the previous night only kept
  re-reporting old findings: the browser loads a different set of scripts on each
  visit, and bundlers rename chunks on every deploy. "New" now means absent from every
  scan in the last two weeks, and chunk findings are matched by directory and code
  rather than file name.
- **Scripts that hide from scanners.** Some servers send one script to a browser and
  another to a plain HTTP client. The baseline compares both and flags the difference.
- **Attacks without a URL to block.** PaperCut (below) loaded its skimmer from an
  attacker's GitHub account through jsDelivr; blocklisting jsDelivr isn't an option. CDN
  scripts are now judged by the account they come from.
- **Testing an attack safely.** The suite needs a real skimmer stealing a real-looking
  card, so it builds a fake internet with `httptest` and every sample points at
  `.invalid` domains that can never resolve.

## Shared checkouts

In November 2026 [Guardio Labs reported PaperCut](https://guard.io/labs/papercut---80-us-newspaper-websites-served-a-credit-card-stealer):
one `<script>` tag added to a payment processor's hosted card form, which about 80 US
newspapers embed. None of the newspapers' own sites changed. The tag loaded a fake
`jQuery.1.3.1.js` from a throwaway GitHub account through jsDelivr; that loader opened a
WebRTC data channel, received the actual skimmer per visitor and sent cards back the same way,
so no file ever contained the skimmer and no HTTP request ever carried a card.

Forms shared like that are where one compromise pays off most, so they are a target kind of
their own:

```yaml
- name: some-hosted-form
  kind: shared-checkout
  pages: [https://forms.processor.example/hosted/card-form]
  used_by: [diario-a, diario-b]
```

A shared checkout is always treated as a page that takes card data, its baseline is raised a
level (one new script on a payment form is the whole signal), and every finding names the
merchants in `used_by`, so the report says who is affected. Every layer has a check for one
part of PaperCut: `user-hosted-script` (fake library from a personal repo on a moving branch),
`webrtc-loader` (runs code received over a data channel), `canary-webrtc` (the card actually
leaving over WebRTC, after hovering the pay button), `webrtc-peer-external` and the IOCs in
`data/blocklist.txt`. The end-to-end test replays the attack against a fake hosted form.

## Quick start

Requires Go 1.24+ and Chrome or Chromium.

```bash
go run ./cmd/skimwatch scan -config targets.yaml -report out/report.html
```

Without a database it keeps history in `.skimwatch/`. With `DATABASE_URL` set (any Postgres; Neon's
free tier works) it stores every scan and finding, keeping the date each finding was first seen.

To check a single suspicious file without touching the network:

```bash
go run ./cmd/skimwatch analyze -url https://www.store.com.ar/ suspicious.js saved-page.html
```

### Flags

| Flag | Default | |
|---|---|---|
| `-config` | `targets.yaml` | Stores to scan |
| `-db` | `$DATABASE_URL` | Postgres for history; empty uses `-state` |
| `-report` / `-json` | `report.html` / none | Outputs |
| `-blocklist` | `data/blocklist.txt` | Repeatable |
| `-no-browser` | false | Skip the runtime layer |
| `-fail-on` | `high` | Exit 1 when a **new** finding reaches this severity |

Exit codes: `0` nothing new at or above `-fail-on`, `1` new findings, `2` the scan couldn't run.

## Running it every night

`.github/workflows/scan.yml` runs the scan daily on GitHub Actions, using the runner's Chrome
and a Neon database for the baseline. Add a `DATABASE_URL` repository secret. When a new high or
critical finding appears, the job fails and GitHub emails you. The report is uploaded as a
private artifact, not published: it describes weaknesses in other people's stores.

## Testing

The test suite builds a small fake internet with `httptest`: a clean store, a store with a
skimmer injected into a product description, a CDN that gets compromised between two scans, and
an attacker's collector server. Chrome is pointed at it with `--host-resolver-rules`.

```bash
SKIMWATCH_CHROME=$(which google-chrome) go test -race ./...
SKIMWATCH_TEST_DB=postgres://... go test ./internal/store/   # optional, runs the Postgres store
```

The end-to-end test checks that, across two simulated nights, the clean store stays clean, the
injected skimmer is critical on night one, and on night two the swapped CDN script is reported as
changed, recognized as a skimmer, and caught stealing the canary card number. Attack samples in
`testdata/` are defanged: they send data to `.invalid` domains, which can never resolve.

## Responsible use

skimwatch only reads public pages, waits between requests, honors `robots.txt` and identifies
itself in its user agent. In the browser it blocks every form submission, so typing canary values
can never place an order. The canary card is the standard Visa test number.

If it finds something on a store you don't own, report it privately to the store's security team
first, and give them time to fix it before saying anything publicly.

## Limitations

- **Heuristics have false positives.** Monitoring tools wrap `fetch`; payment providers read card
  fields. That's why the allowlist exists and why the strongest verdicts require several signals
  together. Canary leaks are the one finding that is evidence on its own.
- **Static analysis can be evaded** by sufficiently clever obfuscation. The runtime layer exists for
  that, but a skimmer that only activates for real users (by geolocation, time of day or a real
  checkout session) can stay invisible to any external scanner.
- **Only the pages you list are scanned.** The checkout itself often requires a session, so the
  tool watches the pages that load the same scripts.
- `KnownGood` trusts major providers' domains. Attackers occasionally abuse those platforms
  (Google Tag Manager containers, cloud storage), which this tool would underrate. GTM containers
  and code served from personal repositories on jsDelivr, unpkg and GitHub are the exceptions it
  already makes.
- **WebRTC payloads can't be read.** The runtime layer records what page code passes to
  `send()` and which servers it configures, but a skimmer delivered over a data channel only
  arrives if the attacker's server answers the scanner, and a careful one won't.
- **Fraud-detection scripts use WebRTC too**, to learn the visitor's IP through a public STUN
  server. That alone stays informational; data channels, unknown relays and code that comes
  back are what raise the severity.

## Project layout

```
cmd/skimwatch       CLI: scan and analyze
internal/fetch      polite HTTP client (robots.txt, per-host delay, size caps)
internal/static     HTML parsing, JS heuristics, payload decoding
internal/runtime    headless Chrome instrumentation and canary detection
internal/baseline   script fingerprints and change detection
internal/intel      blocklists, look-alike domains, RDAP domain age
internal/posture    CSP, HSTS, SRI and frame checks
internal/store      file and Postgres history
internal/report     HTML report
internal/scan       wires the layers together
```
