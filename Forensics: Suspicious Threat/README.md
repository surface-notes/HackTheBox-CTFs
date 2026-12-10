# HTB — Suspicious Threat

| **Category** | **Difficulty** | **Platform** | **Date compiled** |
|---|---|---|---|
| Forensics | Very Easy | Hack The Box | March 2026 |

**Skills demonstrated:** `LD_PRELOAD` / `ld.so.preload` rootkit detection, dynamic-linking analysis, static binary triage, and forensically sound artifact recovery.

---

## Table of Contents

- [Summary](#summary)
- [Access](#access)
- [Detection](#detection)
- [Analysis](#analysis)
- [Recovery](#recovery)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)

---

## Summary

A Linux host runs a userland rootkit: a malicious shared object listed in `/etc/ld.so.preload` that hooks `readdir()` and `fopen()` in `libc` to hide any filesystem entry whose name begins with `pr3l04d_`.

Because the hook is injected into every dynamically linked program, normal tools such as `ls`, `find`, and `cat` cannot see the hidden data. Identifying the preload entry, analyzing the library, and then bypassing or disabling the hook reveals the hidden directory and the flag.

---

## Access

Log in with the provided HTB credentials (`htb` / `htb`). If SSH refuses, this may be environment noise rather than part of the challenge: clear a stale host key with `ssh-keygen -R <IP>`, and connect as `htb` (not `root`; the server has `PermitRootLogin no`) while forcing password authentication:

```bash
ssh htb@<IP> -o StrictHostKeyChecking=no -o PreferredAuthentications=password
```

---

## Detection

A system-wide preload is the first thing to check on a suspected rootkit host:

```bash
cat /etc/ld.so.preload
# /lib/x86_64-linux-gnu/libc.hook.so.6

ldd /bin/ls
# ... /lib/x86_64-linux-gnu/libc.hook.so.6 ...
```

`/etc/ld.so.preload` names a shared object loaded ahead of `libc` into every dynamically linked process. The entry `libc.hook.so.6` is disguised to resemble a real `libc` version — a red flag, since legitimate systems rarely use `ld.so.preload` at all.

---

## Analysis

Inspect the shared object for useful strings:

```bash
strings /lib/x86_64-linux-gnu/libc.hook.so.6
# orig_readdir, orig_fopen, pr3l04d_
```

The strings show that the library resolves the real `readdir()` and `fopen()` functions (`orig_*` via `dlsym`) and filters results: any directory entry or file beginning with `pr3l04d_` is hidden.

Therefore, the hidden artifacts are named `pr3l04d_*` and are invisible to any `libc`-linked tool while the hook is active.

---

## Recovery

Prefer a method that does not modify the evidence. The hook lives in `libc`, so a binary that does not go through the hooked `libc` sees the truth.

### Option A — Non-destructive recovery

Use a statically linked tool or raw syscalls, which bypass the `libc` hook entirely:

```bash
# Use a statically linked tool, if a static BusyBox is present.
busybox find / -name '*pr3l04d*' 2>/dev/null

# Or list via the kernel directly:
strace -f -e trace=getdents64 ls /var 2>&1 | grep pr3l04d
```

### Option B — Disable the hook (alters the host)

Do this only if altering the host is acceptable, and copy the library out first for analysis:

```bash
cp /lib/x86_64-linux-gnu/libc.hook.so.6 /tmp/evidence.so   # preserve artifact
sudo mv /etc/ld.so.preload /etc/ld.so.preload.bak          # disable the hook
find / -name '*pr3l04d*' 2>/dev/null
# -> /var/pr3l04d_/flag.txt
cat /var/pr3l04d_/flag.txt
```

The original write-up called its method "non-destructive" but then used `mv` on the rootkit files. Moving files on the target alters the evidence. For a forensics challenge, read the hidden data through a non-`libc` path (Option A) or, if you must disable the hook, preserve a copy of the library first (Option B).

---

## Root Cause

**Userland rootkit via dynamic-linker abuse** — MITRE ATT&CK **T1574.006, Hijack Execution Flow: Dynamic Linker Hijacking**.

A root-level attacker placed a shared object in `/etc/ld.so.preload`, so it loads before `libc` in every dynamically linked process and can intercept standard calls to hide files.

It does not touch the kernel, which makes it simpler but also easier to spot: the preload file and the `ldd` output give it away.

---

## Defensive Takeaways

- **File integrity:** Monitor `/etc/ld.so.preload` and `/lib` with AIDE or Tripwire. On most systems, `ld.so.preload` should not exist at all, so its mere presence is an alert.
- **Rootkit scanning:** Run `rkhunter` / `chkrootkit` on a schedule; both check `ld.so.preload` and preloaded libraries.
- **Detection by bypass:** Compare directory listings from a dynamically linked tool against a statically linked one — a discrepancy exposes `readdir()` hooking.
- **Hardening:** Keep `PermitRootLogin no` and use key-only SSH; audit `auth.log` for the access that planted the rootkit.

---

## Key Lessons

- `/etc/ld.so.preload` is a classic userland-rootkit foothold; check it first on a suspected host.
- A `libc` hook is invisible only to `libc`-linked programs — static binaries and raw syscalls see through it.
- "Non-destructive" means reading evidence without changing it; disabling a rootkit in place is remediation, not forensics, and should preserve artifacts first.

---

## References

- `man ld.so` — `/etc/ld.so.preload`
- MITRE ATT&CK — [T1574.006: Dynamic Linker Hijacking](https://attack.mitre.org/techniques/T1574/006/)

---

*Performed against an HTB challenge for educational purposes.*
