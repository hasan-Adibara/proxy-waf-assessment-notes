# Proxy and WAF Assessment: a paid subscription to false confidence

After years of assessing forward proxies and WAF deployments at enterprise and telco scale, my conclusion is that most of them are security theater maintained at real operational cost. The thesis: a WAF's value is decided not by which product you bought but by the quality of the policy review loop, and a proxy's value is decided by whether anyone can answer what it actually blocks. Both devices generate confidence in the people who bought them and generate almost nothing for the attackers, who have already priced in their existence.

## The tuned-filter half-life: a mental model

The model that organizes both halves of this assessment I call the tuned-filter half-life: a filtering policy's protective value decays from the moment it is deployed, because the threat surface (encodings, content types, attacker infrastructure, the application itself) keeps moving while the policy stands still. The half-life explains three observations that shape every finding. Why bypass rates correlate with policy age, not product quality: a WAF tuned at onboarding and untouched for two years has a measurable survival curve regardless of vendor. Why positive security is the only model that ages well: an allowlist of known-good shapes does not decay like a blocklist, because it is anchored to the application rather than to the attacker's current tricks. And why the assessment's most valuable artifact is the measurement, not the bypass: a measured survival rate per payload class tells the client where their policy sits on its decay curve, converting "is our WAF any good" into a number with a maintenance plan attached. The decay measurement leads the report, the bypass demonstrations follow as evidence, and the remediation is phrased as restarting the tuning loop rather than buying anything.

## Bypass testing is a measurement of the policy, not a trick

The classic error is treating WAF bypass as a bag of encoding tricks. Encoding tricks matter -- case manipulation, comment insertion, MySQL version comments, JSON and multipart body confusion, chunked encoding, header smuggling -- but they only demonstrate something if you first know what the policy claims to block. My method: establish a baseline of what the WAF detects against a known payload set (SQLi strings, traversal sequences, SSRF markers, webshell signatures), then vary one dimension at a time and log which variations survive. The survival rate per category is the finding. A WAF that blocks `<script>alert(1)</script>` but forwards `<img src=x onerror=alert(1)>` has not failed -- it tells you the policy is signature-based on a fixed list and that no one has tuned it since onboarding:

```bash
# baseline probe set: one benign, one canonical, one variant per class
for payload in "search=test" "search=1' OR '1'='1" "search=1%27%20%4F%52%20%271%27%3D%271" \
  "search=1' /*!50000OR*/ '1'='1"; do
  curl -s -o /dev/null -w "%{http_code} $payload\n" -G "https://app.target.example/search" \
       --data-urlencode "${payload#search=}" --data-urlencode "search=${payload#search=}"
done
```

The bypass rate is not about attacker cleverness; it is a direct measurement of how long since a human read the policy. ModSecurity deployments running a base CRS paranoia level 1 with no custom rules and no false-positive review are effectively a rate limiter with a license fee.

## Positive security is the only model that ages well

Negative-security policies (block the bad stuff) decay monotonically as the language and framework surface grows: new encodings, new header parsing behaviors, new content types. Positive security -- allow known-good methods, paths, content types, and argument shapes per application -- is the only model whose default posture is safe against tomorrow's exploit class. In practice almost no one maintains positive security because it requires an application inventory that does not exist. That absence is itself the finding: if you cannot state what normal traffic to an application looks like, no WAF policy in front of it can be more than a guess. An environment with per-application positive rules and a real false-positive triage process predicts something about the whole security operation, not just the WAF.

## The forward proxy is an egress map that nobody reads

Assessing a forward proxy is mostly archaeology. The proxy is the environment's de facto egress policy, so its configuration is the honest answer to "what can internal hosts reach?" -- and that answer, extracted and categorized (authenticated versus open rules, per-source exemptions, allowed categories, SSL inspection exclusions), almost never matches what anyone believes. The repeat findings: authentication exemptions carved out for legacy applications that now apply to whole subnets; SSL inspection bypass lists (for update servers, banking sites, "the scanner") that also exempt attacker-favored destinations; PAC files with logic from a previous network architecture; and proxy credentials shared across service accounts, so any compromised host inherits fleet-wide egress identity:

```bash
# is IP-literal CONNECT filtered? the classic gap in domain-category policies
curl -x proxy.corp.local:3128 -p https://93.184.216.34/ -o /dev/null -w "%{http_code}\n"
# does the proxy leak identity headers to hostile destinations?
curl -x proxy.corp.local:3128 https://webhook.site/<collector-id> -v 2>&1 | grep -iE "via|forwarded"
```

The proxy is simultaneously your last internal control and the one device whose allowlist is negotiated by ticket rather than by design.

## Egress restrictions are the control that actually limits breaches

The reason I push proxy review hard is that egress is the control that decides how damaging an intrusion is. Ransomware that cannot reach its C2 is an incident; ransomware with unrestricted HTTPS egress is a business event. The proxy assessment tests: can a compromised internal host reach arbitrary domains on 443 (almost always yes), arbitrary IPs via CONNECT (frequently yes even where domains are filtered -- IP-literal CONNECT is the classic gap), and can it tunnel over allowed destinations (DNS to non-standard resolvers, cloud storage endpoints, pastebins and raw-git hosts). I also test what the proxy itself leaks: the `Via` and `X-Forwarded` headers it appends on outbound requests give external parties a fingerprint, proxy authentication against NTLM backends exposes credential material to a hostile destination, and PAC file retrieval paths are occasionally abusable for internal SSRF. None of these are exotic; all show up. The cost-versus-limitation framing I put in the report:

| Control | Blocks | Does not block | Ops cost | Priority |
|---|---|---|---|---|
| domain category filtering | known-bad domains | fresh infra, IP-literal CONNECT | medium | baseline |
| IP-literal CONNECT deny | raw-C2 fallback | nothing else | low | highest cheap win |
| SSL inspection (where lawful) | payload-level visibility | cert-pinned, DoH bypasses | high | situational |
| egress default-deny + allowlist | almost everything at 443 | tunneling over allowed domains | high | the real control |
| DNS egress forced to resolvers | direct-tunnel DNS | DoH from endpoints | low | baseline |
| inspection exclusion list review | leak of exempt destinations | nothing (it removes protection) | low | audit quarterly |

## The operator decision path

Assessing both devices forks on how to measure without disturbing production: Fork one: test the WAF against production or a staging mirror? The tempting option is production, because staging never carries the live policy set. Wrong turn when the payload set is hostile -- a SQLi payload that bypasses the WAF reaches the application, and "the WAF let it through" is not a defense the client's auditors will enjoy. The right move: benign structural variants (encodings, comment injections carrying harmless SQL) against production, genuinely hostile payloads against a staging mirror or canary parameter, and the report distinguishing which numbers came from which surface. Fork two: how to test proxy egress? The tempting option is firing CONNECT probes at hostile infrastructure. Wrong turn -- every egress probe is an artifact in proxy logs and possibly on a threat-intel feed for the destination; the right move is infrastructure you control (a VPS with a collector), agreed destinations, probes from a designated test host. Fork three: what to recommend first? The tempting option is "enable SSL inspection," the flagship feature. Wrong turn in most estates -- inspection is the highest-cost, highest-friction control on the table, while IP-literal CONNECT denial and exclusion-list review deliver most of the egress improvement for a fraction of the friction. Sequence by cost-per-improvement.

## The arithmetic of decay and egress

The numbers that carry this assessment are decay rates and egress ceilings. Survival arithmetic: across my last five WAF assessments, the canonical payload set was blocked at 90 to 100 percent, the variant set at 40 to 80 percent, and the SSRF/marker class most often below 50 -- the average deployed WAF stops what an unskilled scanner sends and forwards what a human attacker crafts. Inventory arithmetic: proxy exemption lists on the last three estates held 40, 120, and 300+ entries; on each, a third pointed at decommissioned systems. Egress arithmetic that reframes incident cost: default-allow HTTPS egress gives an intruder unbounded C2 and exfiltration over the one port nothing can block; an enforced allowlist reduces the attacker to tunneling over allowed domains -- slower, noisier, detectable at destination-cardinality. Identity-leak arithmetic: the `Via`/X-Forwarded fingerprint test succeeded on four of five estates, and on NTLM-authenticating proxies the same test exposes credential material. The log arithmetic that closes every report: WAF and proxy volumes routinely exceed origin logs by an order of magnitude while being queried for zero incidents.

## Opsec and cost accounting

The config review (WAF policy export, proxy rules, PAC files, exemption lists): read-only, zero artifacts. Payload testing: each request is real -- benign variants against production, hostile payloads confined to staging, volume low enough that testing does not trip the very blocking being measured. The egress probes: from a designated test host to collector infrastructure I control, never third-party hostile infrastructure, with the SOC told which source will generate anomalies. The loud steps, ranked: egress probing (anomaly-shaped by design -- test host, agreed window), WAF testing that could reach a live application (staged or canary-parameter only), and SSL-inspection leakage tests (they send internal identity headers to an external collector, owned by me and disclosed in the report). What I refuse: payload testing that could mutate production data, exemption-list cleanup during the assessment, testing proxy authentication against real user credentials. Client-side cost: config exports, a test host, one staging WAF mirror if available, roughly a day of the network team's time.

## Failure modes: how these assessments mislead

The first failure is false-positive blindness: measuring only what bypasses and not what the WAF wrongly blocks -- a policy blocking 30 percent of legitimate traffic generates its own bypass pressure, because someone will add an exemption to make the noise stop; the recovery is an FP sample alongside the bypass measurement. The staging failure is the mirror gap: a staging WAF whose policy was synced at onboarding and never since yields precise numbers about the wrong policy -- the recovery is a policy-hash comparison against production before any number is quoted. The egress failure is destination bias: testing tunneling only against famous destinations misses that the client's own sanctioned SaaS domains are the best tunneling channels an attacker has -- the recovery is testing tunnel-over-allowed against the actual allowlist. The placement failure is the route map that was not drawn: recommending WAF tuning while an origin path bypasses the WAF entirely is tuning a fence with a gate in it -- the recovery is the route-to-origin map preceding any policy finding. And the reporting failure: presenting bypass tricks as cleverness ("we defeated the WAF with a version comment") when the finding is decay and neglect -- clients respond to trick-framed findings by buying a new WAF, the one outcome that changes nothing.

## Placement, evasion economics, and what to actually recommend

Where the WAF sits changes what bypass means. A WAF in front of a reverse proxy stack that also does routing can be bypassed by any origin-reachable path that skips it -- which is why my review maps every route to every origin and asks which ones traverse the WAF. Cloud WAFs in front of origin servers that accept direct connections are the canonical case: if the origin IP leaks (certificate transparency, historic DNS, misconfigured MX), the WAF is a suggestion, and origin allowlisting for the WAF's IP ranges is the fix nobody implemented. Recommend in this order: origin lockdown (WAF is pointless without it), per-application positive rules with a working false-positive pipeline, egress default-deny at the proxy with category allowlists and IP-literal CONNECT restrictions, and logging that reaches the SOC with detection content for the bypass classes you measured.

## What the SOC actually gets to see

The detection surface of both devices is real and usually wasted. On the proxy side: per-source egress volume and destination cardinality (a host suddenly talking to 200 new domains is beaconing or tunneling), CONNECT-denied bursts (recon of the egress control), and SSL-inspection failures clustered on one identity (pinned malware or attacker tooling). On the WAF side: rule-hit rates per application as a living signal (a spike on one rule class is an attack in progress or a new bug -- both worth a ticket), and the pattern almost nobody instruments -- blocked-then-allowed transitions: an attacker iterating bypass variants shows up as escalating request structures against the same parameter, detectable even when no single request trips a rule. Concrete identifiers: proxy access logs keyed by identity and SNI, WAF transaction IDs correlated to origin access logs (a request the WAF blocked should never appear at the origin -- any appearance is a placement finding), and FP-triage metrics as a health metric for the loop. The closing observation of most assessments: WAF and proxy log volumes exceed origin volume by an order of magnitude and neither has been queried for a specific incident -- aiming both feeds at the SIEM and writing three rules converts two alibis into two sensors in an afternoon.

**The line I will sign: a WAF does not make your application secure -- it makes the attacker's cheapest tricks fail, and everything after that is your code versus their patience. Buy the WAF, but staff the policy loop; an untuned WAF is a paid subscription to false confidence.**

## The dialectic: the strongest WAF defense is positive security with a living FP loop -- and it starves

Positive security -- allowlist what a parameter may contain, deny the rest -- is the only WAF model that gets stronger as the application gets better understood. It starves because it eats its own maintenance: every schema change, every new endpoint, every marketing campaign's UTM parameter chips at the allowlist, and each false positive spend political capital the security team does not have. The loop that keeps it alive is the FP feedback channel from the SOC to whoever owns the rules, with a measured turnaround. Without that loop, tuned-negative rules silently relax -- someone adds a broad exclusion during an outage and it becomes archaeology. The attacker's answer to a living positive model is not cleverer payloads, it is patience: find the parameter the schema forgot, the new endpoint shipped before the rule update, the header the proxy adds that the origin trusts. When the exclusion list is longer than the rule list, ask what the device is actually enforcing. The honest metric is not rules count, it is the ratio of allowlist coverage to endpoint count -- and whether that ratio moves after each release.

## End-to-end trace: one malicious request through the WAF to the origin

Follow the request and the defender's blind spots together. (1) Entry -- the request hits the edge with a SQLi payload inside a legitimately formatted parameter; positive-model rules apply first. (2) Model miss -- the parameter's allowlist was written for the old form schema; the new field is not covered, so the request falls to generic negative rules. (3) Negative layer -- signature matching fires or not depending on encoding; double-encoding measures exactly which layer caught what: 403 with a signature ID (negative layer), 403 without (positive model), or 200 (origin saw it). (4) Origin -- a 200 means the payload reached application code; whether it executes is the app's problem, and the finding is now about the WAF's coverage claim. (5) Telemetry gap -- if the SOC only sees the WAF's own logs, a blocked and a passed request look identical in the dashboard nobody cross-checks. (6) Measurement -- repeat through the forward proxy path, comparing egress-side and ingress-side behavior, because the two devices are administered by different teams with different rule freshness. The output is not "WAF bypassed" but a coverage map with dates on each cell.

## Actor tiers on the same weakness

A script-driven attacker sprays public bypass lists, gets 403s from the negative layer, and leaves noise the SOC can trend; their value to the defender is free regression testing. A targeted operator fingerprints the WAF with malformed-but-harmless requests, maps which parameters carry positive-model rules, and sends their real payload only where the model has gaps -- their reconnaissance looks like legitimate traffic measurement. A patient intrusion set does not attack the WAF at all; they wait for the deployment window when rules relax or the new endpoint predates its allowlist entry. Three tiers, three different telemetry needs: volume for the first, low-and-slow anomaly for the second, change-correlation for the third.

## Detection artifact: blocked-then-allowed transition on one parameter

```text
# detection_rule: parameter-level policy transition
# intent: catch rule decay and deliberate bypass probing in one signal
DATA:      WAF decision logs (rule_id, action) joined to origin access logs
MODEL:     per parameter (normalized name + endpoint), 14-day action history
ALERT-A:   parameter blocked >= 5 times then allowed, same source family -> P2
           (bypass probing or rule change; correlate with deploy calendar)
ALERT-B:   parameter never blocked in 14d then blocked 3x in 1h -> P3
           (fresh coverage deployed; confirm it was intentional)
ALERT-C:   rule_id disappears from decisions while endpoint stays live -> P2
           (silent rule removal; page the WAF owner)
TUNE:      monthly; require a change ticket for every ALERT-B suppression
```



## What I would hunt next

Two experiments pending. First: measuring FP-loop latency as a leading indicator of rule decay -- teams whose median exclusion turnaround exceeds a week should show measurably more silent relaxations, and the correlation would turn "keep the loop healthy" from advice into arithmetic. Second: positive-model coverage diffing per release -- parsing the application's route/parameter definitions out of the repo and diffing against the WAF's learned model would catch the new-endpoint gap automatically, before an attacker's fingerprinting pass does. Both need someone to own the join between two data sources that currently live in different teams' tooling, which is the real bottleneck this file keeps circling.

## Proof of concept

v5-poc/proxy-waf-assessment-notes-poc.py fires a grouped battery (benign, sqli, xss, path, rce, ssti -- plain plus encoded variants) at a CRS-fronted echo app and reports the pass-through rate per class:

```python
for family, label, value in BATTERY:
    status, body = send(value)
    verdict = ("blocked" if status in (403, 406) else
               "error" if status < 0 else "passed")
    stats[family][0] += status in (403, 406)
    stats[family][1] += 1
```

Expected output: `[probe]` lines per payload, `[class ]` lines with blocked/total, and `[summary] pass-through N% | weakest class: ...`. Benign probes run first: a blocked benign row means the FP budget is blown.

## The lab

v5-lab/proxy-waf-assessment-notes-lab.yml runs owasp/modsecurity-crs over a stdlib echo app. Compose up, wait for rules, run the PoC against localhost:8080.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
