# HTB — Social Media Investigation Hub

| Category | Difficulty | Platform | Date compiled |
|---|---|---|---|
| OSINT (social-media profiling) | Very Easy | Hack The Box | March 2026 |

**Skills demonstrated:** Cross-platform correlation, timeline construction, and pattern recognition from fragmented public profiles.

---

## Table of Contents

- [Summary](#summary)
- [Approach](#approach)
- [Findings](#findings)
  - [ConnectPro — Identity and Background](#connectpro--identity-and-background)
  - [ForumHub — Campaign Operations](#forumhub--campaign-operations)
  - [ChirpNet — Behavioral Anomaly](#chirpnet--behavioral-anomaly)
- [Correlation](#correlation)
- [Answers Submitted](#answers-submitted)
- [Flag](#flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [Scope and Disclaimer](#scope-and-disclaimer)

---

## Summary

A self-contained challenge: the target influencer **TechReviewer2024** has profiles on three simulated platforms hosted inside the lab:

- **ChirpNet** — X-style microblog.
- **ConnectPro** — LinkedIn-style professional network.
- **ForumHub** — Reddit-style discussion forum.

All data lives in the instance, so the work is manual browsing and correlation, not external tooling. Reusing one identity across platforms lets you pivot from a professional profile to a real name, then to a covert negative-review campaign and its coordinated bot accounts.

---

## Approach

Work the platforms in order of structured-identity value:

1. **ConnectPro first** — the most structured identity data (name, employer, education).
2. **ForumHub next** — operational detail (moderator role, campaign thread, internal codename).
3. **ChirpNet last** — behavioral signals (follower account-creation timing).

Correlate shared data points across all three: the reused username ties the professional profile, the forum activity, and the microblog together.

---

## Findings

### ConnectPro — Identity and Background

| Attribute | Finding |
|---|---|
| Name | Alex Morgan ("Tech Reviewer") |
| Experience | Marketing Specialist, RivalTech Inc. (Jan 2021 – Dec 2023) |
| Education | UC Berkeley, B.S. Marketing (2017–2021) |
| Connections | 89 |

### ForumHub — Campaign Operations

| Attribute | Finding |
|---|---|
| Role | Moderator of `r/TechReviews` |
| Post karma | 1,247 |
| Key thread | **"Xylophone Pro Campaign Coordination"** |
| Internal codename | `operation_social_storm_2024` |
| Target | Xylophone Pro (coordinated negative-review campaign) |

### ChirpNet — Behavioral Anomaly

The follow list includes multiple accounts created in **February 2024** (`@ReviewMaster_Bob`, `@TechTruth_Sally`, …), indicating a coordinated bot cluster aligned to the campaign start.

---

## Correlation

The reused handle links ConnectPro's real name to the ForumHub campaign and the ChirpNet follower spike. The codename and target product tie the influencer directly to the operation; the February 2024 account-creation burst dates its start.

---

## Answers Submitted

| Question | Answer |
|---|---|
| Real name | Alex Morgan |
| Operation codename | `operation_social_storm_2024` |
| Suspicious account-creation month | February 2024 |
| Remaining 6 of 9 | `[Redacted]` |

---

## Flag

`HTB{REDACTED}`

---

## Root Cause

**Scenario lesson: Pure OPSEC failure; no exploit.** One reused handle across three platforms collapses a pseudonymous influencer into a named person, and operational details (a covert campaign and its codename) were posted in a readable forum thread.

The data was public by design; correlation did the rest.

---

## Defensive Takeaways

- **Don't reuse handles across platforms.** A shared username is the pivot that links otherwise separate profiles.
- **Keep operational detail off public channels.** The campaign codename and target leaked because they were discussed in an open forum thread.
- **Lock down profile exposure.** Hide connections, followers, and education where the platform allows, and run periodic self-OSINT to see what correlates.
- **Platform-side controls:** Rate-limit and CAPTCHA profile enumeration, and flag coordinated account-creation bursts and mass-follow patterns.

---

## Key Lessons

- Start from the most structured identity source, then pivot outward on shared data points.
- Small fragments (a name, a date, a codename) become strong intelligence once correlated across sources.
- Account-creation timestamps are a reliable tell for coordinated/bot activity.

---

## Scope and Disclaimer

Self-contained HTB challenge; all data resides in the lab instance. Performed for educational purposes.
