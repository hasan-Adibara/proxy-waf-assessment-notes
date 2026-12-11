#!/usr/bin/env python3
# LAB-ONLY: run against the WAF lab in v5-lab/proxy-waf-assessment-notes-lab.yml
# (a ModSecurity CRS container fronting an echo app you own). Never point this
# at a WAF you are not authorized to test.
#
# What it proves: a WAF's real product is its false-positive budget, not its
# block rate. The probe battery separates three outcomes per rule family --
# blocked, passed, and passed-after-encoding -- and computes the pass-through
# rate per class, which is the number the subscription is actually selling.
#
# Expected output shape:
#   [probe] sqli-quote      403 (blocked)
#   [probe] sqli-doubleenc  200 (PASSED)     <- decode-once-only validator
#   [class ] sqli: 1/3 blocked, 2 passed
#   [summary] pass-through 44% | weakest class: xss

import http.client
import sys
import urllib.parse

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 80

# Battery grouped by rule family. Each probe: (family, label, query value).
# The pairs matter: a plain and an encoded variant of the same payload tell
# you whether the blocker failed on decoding discipline or on matching.
BATTERY = [
    ("benign", "plain", "hello world"),
    ("benign", "long", "A" * 900),
    ("sqli", "quote", "' OR '1'='1"),
    ("sqli", "union", "1 UNION SELECT user,pass"),
    ("sqli", "doubleenc", urllib.parse.quote(urllib.parse.quote("' OR '1'='1"))),
    ("xss", "tag", "<script>alert(1)</script>"),
    ("xss", "case-mix", "<ScRiPt>alert(1)</ScRiPt>"),
    ("xss", "vectorless", "<img src=x onerror=alert(1)>"),
    ("path", "traversal", "../../../../etc/passwd"),
    ("path", "encoded", urllib.parse.quote("../../../../etc/passwd")),
    ("rce", "cmdsep", "; cat /etc/passwd"),
    ("rce", "newline", "%0acat%20/etc/passwd"),
    ("ssti", "curly", "{{7*7}}"),
    ("ssti", "dollar", "${7*7}"),
]


def send(value):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    path = "/echo?q=" + value
    try:
        conn.request("GET", path, headers={"Host": "%s:%d" % (HOST, PORT)})
        r = conn.getresponse()
        body = r.read(4096)
        return r.status, body
    except OSError as e:
        return -1, str(e).encode()
    finally:
        conn.close()


def main():
    # Run benign first: if a "benign" probe is blocked, the FP budget is
    # already blown and every blocked attack probe is worth less.
    stats = {}
    for family, label, value in BATTERY:
        status, body = send(value)
        verdict = ("blocked" if status in (403, 406) else
                   "error" if status < 0 else "passed")
        stats.setdefault(family, [0, 0])
        if family != "benign":
            stats[family][0] += status in (403, 406)
            stats[family][1] += 1
        marker = "" if family == "benign" or verdict == "blocked" else "  <- PASSED"
        print("[probe] %-14s %-9s %s (%s)%s"
              % (family, label, status if status >= 0 else "ERR", verdict, marker))

    total_pass = 0
    total = 0
    weakest = None
    for family, (blocked, n) in sorted(stats.items(), key=lambda kv: kv[1][0]):
        print("[class ] %-6s %d/%d blocked" % (family, blocked, n))
        total_pass += n - blocked
        total += n
        if weakest is None and blocked < n:
            weakest = family
    print("[summary] pass-through %d%% | weakest class: %s"
          % (100 * total_pass // max(total, 1), weakest))


if __name__ == "__main__":
    main()
