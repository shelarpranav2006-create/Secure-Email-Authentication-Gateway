# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

A Python gateway that signs outgoing mail with DKIM, checks incoming mail against SPF, DKIM
and DMARC, and explains any email header through a web page or the command line.

## How the layers fit together

| Protocol | Question it answers | Identity checked | Weakness on its own |
|---|---|---|---|
| SPF (RFC 7208) | May this IP send for this domain? | Envelope sender / HELO | Breaks on forwarding; ignores the visible From |
| DKIM (RFC 6376) | Was the signed content changed? | Signing domain `d=` | Any domain can sign, including an attacker's |
| DMARC (RFC 9989) | Does a passing identity match the visible From? | From header | Needs SPF or DKIM to pass |

DMARC passes when **SPF or DKIM passes and that domain aligns with the From domain**.

```
outbound:  app -> gateway (DKIM sign) -> mail server -> Internet
inbound:   Internet -> gateway (SPF, DKIM, DMARC) -> reject | quarantine | deliver
```

## Quick start (no domain needed)

Python 3.11+. Run from the project folder.

```bash
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest                                     # test suite
python -m lab.demo                                   # end-to-end lab over real SMTP
python -m mailauth analyze lab/output/reject-genuine.eml --zone lab/output/zone.json
python -m mailauth web --zone lab/output/zone.json   # http://127.0.0.1:5000
```

The lab uses real SMTP and real RSA signatures with **simulated DNS** (`.test` domains).
It sends the same four messages under each policy:

| Message | monitor (`p=none`) | quarantine | reject |
|---|---|---|---|
| Genuine (SPF + DKIM) | accepted | accepted | accepted |
| Forwarded (DKIM only) | accepted | accepted | accepted |
| Spoofed From | accepted | quarantined | rejected (550) |
| Tampered body | accepted | quarantined | rejected (550) |

## Deploying on a real domain

Replace `example.com` and `203.0.113.10` with your domain and your server's public IP.

### 1. SPF and DMARC (monitoring)

```bash
python -m mailauth records --domain example.com --ip 203.0.113.10 --stage monitor
```

Publish both TXT records at your DNS provider. Keep **one** SPF record per domain; if a
provider also sends for you, add `--include <their SPF domain>`.

### 2. DKIM

```bash
python -m mailauth keygen --domain example.com --selector s2026
```

Publish the printed record at `s2026._domainkey.example.com`. If your DNS panel takes one
value, join the quoted parts with no space. Then confirm all three:

```bash
python -m mailauth check-dns --domain example.com --selector s2026
```

### 3. Sign and send a test message

The gateway signs and forwards to a next hop such as a local Postfix on port 25, which
does the Internet delivery. Run this on the server whose IP is in your SPF record.

```bash
python -m mailauth gateway outbound --domain example.com --selector s2026 \
    --key keys/s2026.private.pem --relay 127.0.0.1:25
python -m mailauth send-test --sender test@example.com --to you@gmail.com
```

In Gmail open **Show original**, then paste the headers into the analyzer. Expect SPF, DKIM
and DMARC all `PASS`. Without `--relay`, signed mail is saved to `spool/` instead.

### 4. Validate alignment, then enforce

Receivers email aggregate reports to the `rua` address. Summarize them:

```bash
python -m mailauth report reports/*.gz reports/*.zip
python -m mailauth report lab/sample-report.xml      # try it with made-up data
```

Monitor for at least two to four weeks. Investigate every failing source: add legitimate
senders to SPF/DKIM; the rest are the spoofers you want blocked. The pass-rate threshold
is a guide, not proof, so read the source list before tightening.

| Step | `--stage` | Effect on failing mail at compliant receivers |
|---|---|---|
| 1 | `monitor` | None; reports only |
| 2 | `test-quarantine` | Still none (`t=y` steps down one level) |
| 3 | `quarantine` | Spam folder |
| 4 | `test-reject` | Spam folder |
| 5 | `reject` | Refused |

RFC 9989 replaced the old `pct=` tag with `t=y`. Receivers still on the older standard may
ignore `t=y` and apply the full policy, so treat the test stages as potentially live.

### 5. Inbound filtering

```bash
python -m mailauth gateway inbound --domain example.com --port 8625 \
    --authserv-id mx.example.com --relay 127.0.0.1:10025 --monitor
```

Here `--relay` is your mailbox server. Drop `--monitor` to enforce. SPF needs the real
client IP, so the gateway must receive connections directly, not behind another relay.

## Reading a header summary

* Only the topmost `Authentication-Results` header is used (or the topmost one matching
  `--authserv-id`), because senders can forge these headers.
* Headers alone cannot re-verify DKIM, since the signature covers the body. Paste the full
  message to re-verify.
* The sending IP is a best guess from `Received` headers.

## Layout

| Path | Contents |
|---|---|
| `mailauth/resolver.py` | Live DNS and lab DNS behind one interface |
| `mailauth/spf_check.py`, `dkim_tools.py`, `dmarc.py` | The three protocols |
| `mailauth/evaluator.py` | Combines them into `Authentication-Results` |
| `mailauth/gateway.py` | Outbound signing and inbound filtering |
| `mailauth/analyzer.py`, `web.py`, `__main__.py` | Header analyzer, web page, CLI |
| `mailauth/records.py`, `reports.py` | DNS records and aggregate reports |
| `lab/`, `tests/` | Offline demo and tests |

## Security choices and limits

* RSA-2048 keys, owner-only file permissions, never overwritten, excluded from Git.
* `From`, `To` and `Subject` are oversigned; partial-body (`l=`) signatures are rejected.
* No open relay; forged results headers are removed; DNS outages defer mail.
* The web tool listens on localhost only.
* This is a coursework gateway, not a production MTA: there is no STARTTLS, SMTP
  authentication, retry queue, rate limiting or ARC. Run it behind a real mail server for
  those, and do not expose the outbound port.
* Rotate DKIM keys by publishing a new selector, switching signing, then removing the old
  record after mail in transit has been delivered.

## References

* [RFC 7208 (SPF)](https://www.rfc-editor.org/rfc/rfc7208) ·
  [RFC 6376 (DKIM)](https://www.rfc-editor.org/rfc/rfc6376) ·
  [RFC 9989 (DMARC)](https://www.rfc-editor.org/rfc/rfc9989) ·
  [RFC 8601 (Authentication-Results)](https://www.rfc-editor.org/rfc/rfc8601)
