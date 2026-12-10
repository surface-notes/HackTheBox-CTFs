# HTB — Easy Phish

| **Category** | **Difficulty** | **Platform** | **Date compiled** |
|---|---|---|---|
| OSINT (email authentication) | Very Easy | Hack The Box | March 2026 |

**Skills demonstrated:** DNS TXT enumeration, SPF/DMARC analysis, and email-spoofing reasoning.

> **Challenge title note:** The earlier draft titled this write-up **“The Suspicious Domain,”** but the domain (`secure-startup.com`) and flag below correspond to HTB's **Easy Phish** challenge. Confirm the exact name shown by your instance and title the repository entry to match. A reader searching for “Easy Phish” may not find a file named “The Suspicious Domain,” and the mismatch can undermine the write-up's credibility.

---

## Table of Contents

- [Summary](#summary)
- [Walkthrough](#walkthrough)
  - [1. SPF Record](#1-spf-record)
  - [2. DMARC Record](#2-dmarc-record)
  - [3. Combine the Flag](#3-combine-the-flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)

---

## Summary

The challenge brief asks:

> “Customers of `secure-startup.com` have been receiving convincing phishing emails — can you figure out why?”

The answer is in the domain's email-authentication DNS records.

A permissive SPF qualifier (`?all`, neutral) combined with a non-enforcing DMARC policy (`p=none`) means receivers are not instructed to reject forged mail, making the domain trivially spoofable. The flag is split across the two TXT records.

---

## Walkthrough

### 1. SPF Record

Query the domain's TXT records:

```bash
dig secure-startup.com TXT
```

Observed output:

```text
secure-startup.com. IN TXT "v=spf1 a mx ?all - HTB{RIP_SPF_Always_2nd"
```

The SPF record `v=spf1 a mx ?all` authorizes the domain's A and MX hosts, but `?all` is the **neutral** qualifier: everything else is neither passed nor failed. A neutral SPF result gives receivers no basis to reject the message, so SPF provides no real protection here.

The record also carries the first half of the flag.

### 2. DMARC Record

Query the DMARC TXT record:

```bash
dig _dmarc.secure-startup.com TXT
```

Observed output:

```text
_dmarc.secure-startup.com. IN TXT "v=DMARC1;p=none;_F1ddl3_2_DMARC}"
```

The `p=none` policy is **monitor-only**: even when SPF or DKIM checks fail, receivers are told to take no action. Combined with neutral SPF, there is no enforcement to prevent forged `From: @secure-startup.com` messages from getting through.

The record carries the second half of the flag.

### 3. Combine the Flag

Concatenating the two fragments gives the flag:

```text
HTB{REDACTED}
```

---

## Root Cause

The root cause is **email-authentication misconfiguration**, resulting in no effective anti-spoofing protection.

- SPF with `?all` expresses no policy on unlisted senders.
- DMARC with `p=none` enforces no action.
- There is no DKIM signing record in the records examined.

As a result, neither SPF nor DMARC stops a spoofed sender, and the domain can be impersonated in phishing messages directed at its own customers.

---

## Defensive Takeaways

| **Control** | **Weak configuration observed** | **Hardened configuration** |
|---|---|---|
| SPF | `?all` (neutral) | `-all` (hard fail), once all legitimate senders are listed |
| DMARC | `p=none` | Move from `p=quarantine` to `p=reject` after monitoring |
| DKIM | Absent | Sign outbound mail and publish the public key |
| Monitoring | None | Set `rua=` / `ruf=` to receive DMARC aggregate / forensic reports |

Move to enforcement gradually: start at `p=none` with `rua` reporting to identify legitimate senders, then raise the policy to `quarantine` and `reject` once SPF/DKIM alignment is confirmed. This helps avoid dropping valid mail.

---

## Key Lessons

- `?all` and `p=none` together mean “we authenticate nothing.” The combination, rather than either record alone, is what makes the domain spoofable.
- Email-security OSINT lives in TXT records: SPF at the domain apex, DMARC at `_dmarc.<domain>`, and DKIM at `<selector>._domainkey.<domain>`.
- Here, the flag was literally split across the SPF and DMARC records. Always read the full TXT content, not just the policy tokens.

---

## References

- HTB Easy Phish — community write-up (7rocky)
- [RFC 7208 — Sender Policy Framework (SPF)](https://www.rfc-editor.org/rfc/rfc7208)
- [RFC 7489 — DMARC](https://www.rfc-editor.org/rfc/rfc7489)
- MXToolbox — SPF/DMARC lookup

---

*Performed against an HTB challenge for educational purposes.*
