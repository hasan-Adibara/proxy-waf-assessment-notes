# Proxy and WAF Assessment: a paid subscription to false confidence

After years of assessing forward proxies and WAF deployments at enterprise and telco scale, my conclusion is that most of them are security theater maintained at real operational cost. The thesis: a WAF's value is decided not by which product you bought but by the quality of the policy review loop, and a proxy's value is decided by whether anyone can answer what it actually blocks. Both devices generate confidence in the people who bought them and generate almost nothing for the attackers, who have already priced in their existence.

## Bypass testing is a measurement of the policy, not a trick

The classic error is treating WAF bypass as a bag of encoding tricks. Encoding tricks matter -- case manipulation, comment insertion, `/*!50000SELECT*/`-style MySQL version comments, JSON and multipart body confusion, chunked encoding, header smuggling -- but they only demonstrate something if you first know what the policy claims to block. My method: establish a baseline of what the WAF detects against a known payload set (SQLi strings, traversal sequences, SSRF markers, known webshell signatures), then vary one dimension at a time and log which variations survive. The survival rate per category is the finding. A WAF that blocks `<script>alert(1)</script>` but forwards `<img src=x onerror=alert(1)>` has not failed -- it tells you the policy is signature-based on a fixed list and that no one has tuned it since onboarding:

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

Negative-security policies (block the bad stuff) decay monotonically as the language and framework surface grows: new encodings, new header parsing behaviors, new content types. Positive security -- allow known-good methods, paths, content types, and argument shapes per application -- is the only model whose default posture is safe against tomorrow's exploit class. In practice almost no one maintains positive security because it requires an application inventory that does not exist. That absence is itself the assessment finding: if you cannot state what normal traffic to a given application looks like, no WAF policy in front of it can be more than a guess. When I find an environment with per-application positive rules and an actual false-positive triage process, it predicts something about the whole security operation, not just the WAF.

## The forward proxy is an egress map that nobody reads

Assessing a forward proxy is mostly archaeology. The proxy is the environment's de facto egress policy, so its configuration is the honest answer to "what can internal hosts reach?" -- and that answer, extracted and categorized (authenticated versus open rules, per-source exemptions, allowed categories, SSL inspection exclusions), almost never matches what anyone believes. The repeat findings: authentication exemptions carved out for legacy applications that now apply to whole subnets; SSL inspection bypass lists (for update servers, banking sites, "the scanner") that also exempt attacker-favored destinations; PAC files with logic from a previous network architecture; and proxy credentials shared across service accounts, which means any compromised host inherits fleet-wide egress identity:

```bash
# is IP-literal CONNECT filtered? the classic gap in domain-category policies
curl -x proxy.corp.local:3128 -p https://93.184.216.34/ -o /dev/null -w "%{http_code}\n"
# does the proxy leak identity headers to hostile destinations?
curl -x proxy.corp.local:3128 https://webhook.site/<collector-id> -v 2>&1 | grep -iE "via|forwarded"
```

The proxy is simultaneously your last internal control and the one device whose allowlist is negotiated by ticket rather than by design. An attacker doing post-exploitation planning reads your proxy config the way you should have.

## Egress restrictions are the control that actually limits breaches

The reason I push proxy review hard is that egress is the control that decides how damaging an intrusion is. Ransomware that cannot reach its C2 is an incident; ransomware with unrestricted HTTPS egress is a business event. The proxy assessment therefore tests: can a compromised internal host reach arbitrary domains on 443 (almost always yes), arbitrary IPs via CONNECT (frequently yes even where domains are filtered -- IP-literal CONNECT is the classic gap), and can it tunnel over allowed destinations (DNS to non-standard resolvers, cloud storage endpoints, developer tooling domains like pastebins and raw-git hosts). I also test what the proxy itself leaks: the `Via` and `X-Forwarded` headers it appends on outbound requests give external parties a fingerprint, proxy authentication against NTLM backends exposes credential material to a hostile destination, and PAC file retrieval paths are occasionally abusable for internal SSRF. None of these are exotic; all of them show up. The cost-versus-limitation framing I put in the report:

| Control | Blocks | Does not block | Ops cost | Priority |
|---|---|---|---|---|
| domain category filtering | known-bad domains | fresh infra, IP-literal CONNECT | medium | baseline |
| IP-literal CONNECT deny | raw-C2 fallback | nothing else | low | highest cheap win |
| SSL inspection (where lawful) | payload-level visibility | cert-pinned, DoH bypasses | high | situational |
| egress default-deny + allowlist | almost everything at 443 | tunneling over allowed domains | high | the real control |
| DNS egress forced to resolvers | direct-tunnel DNS | DoH from endpoints | low | baseline |
| inspection exclusion list review | leak of exempt destinations | nothing (it removes protection) | low | audit quarterly |

## Placement, evasion economics, and what to actually recommend

Where the WAF sits changes what bypass means. A WAF in front of a reverse proxy stack that also does routing can be bypassed by any origin-reachable path that skips it -- which is why my review maps every route to every origin and asks which ones traverse the WAF. Cloud WAFs in front of origin servers that accept direct connections are the canonical case: if the origin IP leaks (certificate transparency for other hostnames, historic DNS, misconfigured MX), the WAF is a suggestion, and origin allowlisting for the WAF's IP ranges is the fix nobody implemented. Recommend in this order: origin lockdown (WAF is pointless without it), per-application positive rules with a working false-positive pipeline, egress default-deny at the proxy with category allowlists and IP-literal CONNECT restrictions, and logging that actually reaches the SOC with detection content for the bypass classes you measured. A WAF whose logs no one reads is not a control, it is an alibi.

## What the SOC actually gets to see

The detection surface of both devices is real and usually wasted. On the proxy side: per-user/per-source egress volume and destination cardinality (a host suddenly talking to 200 new domains is beaconing or tunneling), CONNECT-denied bursts (reconnaissance of the egress control), and SSL-inspection failures clustered on one identity (pinned malware or attacker tooling). On the WAF side: rule-hit rates per application as a living signal (a spike on one rule class is either an attack in progress or a new bug in the app -- both worth a ticket), and -- the pattern almost nobody instruments -- blocked-then-allowed transitions: an attacker iterating bypass variants shows up as escalating request structures against the same parameter, which is detectable even when no single request trips a rule. Concrete identifiers: proxy access logs keyed by user identity and SNI, WAF transaction IDs correlated to origin access logs (the request the WAF blocked should never appear at the origin -- any appearance is a placement finding in itself), and false-positive triage metrics as a health metric for the whole loop. The observation that closes most of these assessments: on the majority of estates, the WAF log volume exceeds the origin log volume by an order of magnitude, and neither has ever been queried for a specific incident. The devices are logging diligently into a void -- the assessment's cheapest recommendation is usually just to aim those logs at the SIEM and write three rules, which converts two alibis into two sensors in an afternoon.

The line I will sign: a WAF does not make your application secure -- it makes the attacker's cheapest tricks fail, and everything after that is your code versus their patience. Buy the WAF, but staff the policy loop; an untuned WAF is a paid subscription to false confidence.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
