# HTB — Follow The Money

| Field | Details |
|---|---|
| **Category** | OSINT (blockchain forensics) |
| **Difficulty** | Easy |
| **Platform** | Hack The Box |
| **Date compiled** | March 2026 |

**Skills demonstrated:** Blockchain transaction tracing, address clustering, mixer detection, exchange-KYC attribution, and tool chaining across a provided analytics environment.

---

## Table of Contents

- [Overview](#overview)
- [Investigation Environment](#investigation-environment)
- [Investigation Workflow](#investigation-workflow)
  - [Question and Evidence Matrix](#question-and-evidence-matrix)
  - [Starting Point](#starting-point)
  - [Question 2 — Amount Verification](#question-2--amount-verification)
- [Methodology Notes](#methodology-notes)
- [Takeaways](#takeaways)
  - [Why Pseudonymity Fails Here](#why-pseudonymity-fails-here)
  - [Detection: Compliance and Blue-Team Perspective](#detection-compliance-and-blue-team-perspective)
- [References](#references)
- [Disclaimer](#disclaimer)

---

## Overview

The scenario is a cryptocurrency-fraud investigation: trace funds from a seized Bitcoin wallet, de-anonymize the suspect, and answer six evidence questions.

The HTB lab provides an in-browser investigation environment with commercial-grade analytics tools, so the work is performed inside that environment rather than with external scripts. Each answer unlocks the context for the next, following the standard money-trail progression: cluster the addresses, quantify the fraud, detect obfuscation, then pivot from on-chain data to the suspect's real-world identity and location through exchange KYC records.

## Investigation Environment

The lab's browser provides access to the following tools. All are reached from the challenge portal; no external setup is required.

| Tool | Purpose |
|---|---|
| **Crystal Analytics** | Network graphing and address clustering; identifies the funding exchange. |
| **OXT Advanced** | Transaction-pattern analysis; detects CoinJoin and other mixing activity. |
| **Chainalysis KYT** | Know-Your-Transaction attribution; links an address to registration data. |
| **Arkham Intelligence** | Entity and metadata resolution; provides geographic and temporal context. |

## Investigation Workflow

Work the case in order: each finding feeds the next.

### Question and Evidence Matrix

| Question | Tool | Where to Look | Answer |
|---:|---|---|---|
| **1. Primary funding-source exchange** | Crystal Analytics | Paste the primary suspect address into **Network Graph**; trace inbound funds to the originating exchange. | `[REDACTED]` |
| **2. Total victim payment amount (BTC)** | Crystal Analytics | In **Transaction Analysis**, sum the victim-related inbound amounts in the cluster. | `[REDACTED — confirm; see note]` |
| **3. Obfuscation method** | OXT Advanced | Analyze a key transaction hash and identify the mixing signature. | **CoinJoin** |
| **4. Associated email** | Chainalysis KYT | Query the suspect address and read the registration data linked through KYC. | `[REDACTED]` |
| **5. Suspect full name** | Chainalysis KYT / Crystal Analytics | Cross-reference the KYC identity against the cluster. | `[REDACTED]` |
| **6. Geographic location** | Arkham Intelligence | Resolve the address cluster's KYC-verified location to coordinates. | `[REDACTED]` |

### Starting Point

The primary suspect address is provided in the case brief under **Case Overview / Wallet Seizure Data**. Begin with the output of the first "clean" transaction and work outward through the cluster.

### Question 2 — Amount Verification

**Verify the total against your own Transaction Analysis view before publishing a number.** This writeup records **12.47 BTC**, but another public writeup of the same challenge reports a much smaller total, on the order of **0.0189 BTC**, built from several sub-0.01 BTC inputs.

Either the instance values are randomized per spawn or one figure is a transcription error. Confirm the amount in the challenge environment rather than treating either figure as definitive.

## Methodology Notes

The investigation follows the classic money-trail sequence:

1. **Start broad.** Graph the full address cluster. Do not trace transactions one by one in a raw explorer; clustering is what makes the links visible.
2. **Quantify impact.** Sum victim flows, watching decimal places carefully.
3. **Identify evasion.** Detect the mixing signature. CoinJoin breaks naive hop-by-hop tracing.
4. **Pivot to identity.** A mixer is not necessarily the end of the trail; exchange KYC data collected at registration can link the pseudonymous address to a person.
5. **Correlate off-chain.** Resolve the KYC identity to a name and a location.

## Takeaways

### Why Pseudonymity Fails Here

Bitcoin is pseudonymous, not anonymous. The public ledger, combined with a single KYC touchpoint at a centralized exchange, can be enough to connect an address cluster to a real identity.

A mixer slows tracing but does not defeat it once the funds pass through a KYC-gated service.

### Detection: Compliance and Blue-Team Perspective

In production, this type of trail may be identified through:

- Exchange-side KYT alerts on clustered, high-velocity transfers.
- Analytics platforms flagging CoinJoin participation.
- Correlation between on-chain activity and the KYC records held at the fiat on/off-ramp.

## References

- Chainalysis — Crypto Investigations / Reactor
- Arkham Intelligence — Blockchain Explorer

---

## Disclaimer

Performed against an HTB challenge for educational purposes.
