# HTB Sherlock — Dream Job-2 (Tasks 11–12)

| Field | Details |
|---|---|
| **Category** | DFIR / Malware Analysis |
| **Type** | Sherlock |
| **Platform** | Hack The Box |
| **Date compiled** | March 2026 |
| **Skills demonstrated** | OOXML document forensics, metadata extraction, static VBA macro analysis with `oletools`, MITRE ATT&CK mapping |
| **Scope** | Tasks 11 and 12 only |

> **Scope note:** This write-up covers Tasks 11 and 12 only. Earlier tasks were threat-intelligence questions answered from open-source research and are summarized under [Threat-Intelligence Context](#threat-intelligence-context).

## Table of Contents

- [Summary](#summary)
- [Tools](#tools)
- [Investigation](#investigation)
  - [Task 11 — Who Last Modified the Lure Document?](#task-11--who-last-modified-the-lure-document)
  - [Task 12 — Which Directory Does `17.dotm` Create?](#task-12--which-directory-does-17dotm-create)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Threat-Intelligence Context](#threat-intelligence-context)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)
- [Methodology and Scope](#methodology-and-scope)

---

## Summary

The Sherlock models the Lazarus Group **Operation Dream Job** campaign, which uses fake job offers as phishing lures. Two lure artifacts were analyzed statically on Kali Linux without being executed:

- **Task 11:** The `.docx` lure's OOXML core properties record **Challenger** as the last modifier.
- **Task 12:** The `17.dotm` macro-enabled template contains a VBA macro that creates the Word startup directory `AppData\Roaming\Microsoft\Word\STARTUP`. Templates placed there load automatically each time Word starts, which provides persistence.

---

## Tools

| Tool | Use |
|---|---|
| `unzip` | Extracting parts from the OOXML (ZIP) container |
| `exiftool` | Reading document metadata |
| `oletools` (`olevba`, `oleid`) | Extracting and decompressing VBA macro source; indicator triage |
| `strings`, `grep` | Initial artifact search (limited on compressed content; see below) |

---

## Investigation

### Task 11 — Who Last Modified the Lure Document?

**File:** `Salary_Lockheed_Martin_job_opportunities_confidential.docx`

`.docx` files are ZIP archives, so `strings` on the raw file misses metadata stored in Deflate-compressed XML parts. The last-modifier value is in `docProps/core.xml`.

```bash
# Method 1: read the core properties part directly
unzip -p Salary_Lockheed_Martin_job_opportunities_confidential.docx docProps/core.xml \
  | grep -oP '(?<=<cp:lastModifiedBy>)[^<]+'

# Method 2: exiftool
exiftool Salary_Lockheed_Martin_job_opportunities_confidential.docx | grep "Last Modified By"
```

**Finding:** `Challenger`. Both methods returned the same value.

**Interpretation:** `lastModifiedBy` is populated from the Office user name on the authoring system and can be set to any value. It shows which account name last saved the file. It does not establish the author's identity, and on its own is not evidence of deliberate forgery.

### Task 12 — Which Directory Does `17.dotm` Create?

**File:** `17.dotm` (macro-enabled Word template)

As in Task 11, `strings` on the raw file fails because the VBA project is inside the ZIP container. Extracting `word/vbaProject.bin` does not fully solve this either: the VBA source in that OLE file is stored with MS-OVBA compression, so `strings` sees only fragments. `olevba` decompresses the modules and prints the source.

```bash
# Confirm the file contains a VBA project
unzip -l 17.dotm | grep -i vbaProject.bin
oleid 17.dotm

# Extract and decompress macro source, with indicator analysis
olevba --decode 17.dotm

# Focus on filesystem operations
olevba 17.dotm | grep -iE 'MkDir|CreateFolder|AppData|STARTUP'
```

**Finding:** The macro creates the directory `C:\Users\<USER>\AppData\Roaming\Microsoft\Word\STARTUP`, submitted in the task's `<USER>` placeholder format.

**Interpretation:** Word loads templates in its startup folder as global templates whenever it starts. Creating this directory prepares a location for a template that runs on every Word launch, which maps to **ATT&CK T1137.001 (Office Template Macros)**.

---

## MITRE ATT&CK Mapping

### Observed in the Analyzed Artifacts

| Technique | Evidence |
|---|---|
| **T1566.001 — Phishing: Spearphishing Attachment** | Job-lure `.docx` themed around a defense contractor |
| **T1204.002 — User Execution: Malicious File** | Lure depends on the recipient opening the document and enabling content |
| **T1137.001 — Office Application Startup: Office Template Macros** | `17.dotm` macro creates the Word `STARTUP` directory |

### Campaign-Level Context Only

**T1547.001 — Registry Run Keys / Startup Folder** is campaign-level context only and was **not observed in these tasks**. ATT&CK records Lazarus placing LNK files in the Windows startup folder during Operation Dream Job, but nothing in Tasks 11–12 showed it.

---

## Threat-Intelligence Context

**Sources checked as of 2026-11-22.**

- **Lazarus Group (G0032):** Described by ATT&CK as a North Korean state-sponsored group attributed to the Reconnaissance General Bureau.
- **Operation Dream Job (C0022):** ATT&CK records activity from September 2019 to August 2020, with Operation North Star and Operation Interception as associated names.
- Vendors continue to report new waves under the same name, including Check Point Research reporting through 2026, with targeting focused on the defense and aerospace sectors.
- **DRATzarus (S0694):** A remote access tool used by Lazarus against defense and aerospace organizations since at least summer 2020. ATT&CK's DRATzarus entry does not list Office template persistence.
- Within this Sherlock, the `.dotm` behavior is attributed to the scenario's loader, not to DRATzarus itself.

---

## Defensive Takeaways

### Detection

- Alert on file creation in `%APPDATA%\Microsoft\Word\STARTUP` and on new `.dotm` files appearing there (for example, Sysmon Event ID 11, `FileCreate`).
- Alert on Office processes (`WINWORD.EXE`) creating directories or writing executable content in user profile paths.

### Hardening

- Block macros in files from the internet (Mark of the Web), using the Microsoft 365 default policy or Group Policy.
- Enable the Attack Surface Reduction rule **“Block Office applications from creating executable content”**.
- Restrict trusted locations, and monitor the Word and Excel startup folders and the `GlobalDotName` registry value.

---

## Key Lessons

- **OOXML files are ZIP archives:** Inspect the parts, not the raw bytes.
- **VBA in `vbaProject.bin` is compressed a second time inside OLE:** Use `olevba`, not `strings`.
- **Report metadata as observed values:** A `lastModifiedBy` name is a lead, not an attribution.
- **Separate evidence from campaign context:** Keep campaign-level ATT&CK techniques separate from techniques observed in your own evidence.

---

## References

- MITRE ATT&CK — [Lazarus Group (G0032)](https://attack.mitre.org/groups/G0032/)
- MITRE ATT&CK — [Operation Dream Job (C0022)](https://attack.mitre.org/campaigns/C0022/)
- MITRE ATT&CK — [DRATzarus (S0694)](https://attack.mitre.org/software/S0694/)
- MITRE ATT&CK — [T1137.001 Office Template Macros](https://attack.mitre.org/techniques/T1137/001/)
- ClearSky — *Operation “Dream Job”* (2020)
- Check Point Research — *“Shattering the Dream”* (2026)
- `oletools` — `olevba`

---

## Methodology and Scope

Static analysis only; no samples were executed.
