# HTB — Baby Time Capsule

| **Category** | **Difficulty** | **Platform** | **Date compiled** |
|---|---|---|---|
| Cryptography | Very Easy | Hack The Box | March 2026 |

**Skills demonstrated:** Textbook RSA weaknesses, Chinese Remainder Theorem (CRT), exact integer root extraction, and remote service scripting with pwntools.

---

## Table of Contents

- [Overview](#overview)
- [Tools](#tools)
- [Walkthrough](#walkthrough)
  - [1. Service Enumeration](#1-service-enumeration)
  - [2. Data Collection](#2-data-collection)
  - [3. Exploitation](#3-exploitation)
  - [4. Solver](#4-solver)
  - [5. Flag](#5-flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)
- [Disclaimer](#disclaimer)

---

## Overview

The service, themed as a "Qubit Enterprises" time capsule, encrypts the same flag on every request under a freshly generated 1024-bit RSA modulus. Every key uses the fixed public exponent `e = 5`, and no padding is applied.

Collecting several ciphertexts of the same message allows Håstad's broadcast attack: CRT combines them into `m^5` over the integers, and an exact integer fifth root recovers the flag. No factoring is required.

## Tools

- **Netcat (`nc`) / pwntools:** Interacting with the service and collecting ciphertexts.
- **Python with sympy:** `crt` and `integer_nthroot`.
- **PyCryptodome:** `long_to_bytes`.

## Walkthrough

### 1. Service Enumeration

Each `Y` response returns a JSON object containing a new public key and the encrypted flag:

```json
{
  "pubkey": { "n": "0x...", "e": 5 },
  "time_capsule": "0x..."
}
```

`time_capsule` is the ciphertext:

```text
c = m^5 mod n
```

**Observations:**

- The plaintext `m` (the flag) is identical across requests.
- `n` changes on every request, while `e` stays fixed at `5`.
- Identical plaintext and identical ciphertext structure show that no randomized padding is used (textbook RSA).

### 2. Data Collection

Collect at least three `(n, c)` pairs.

The attack needs:

```text
m^5 < N
```

where:

```text
N = n1 · n2 · n3
```

Then CRT recovers `m^5` exactly rather than `m^5 mod N`.

Each `n` is about 1024 bits, so `N` is about 3070 bits. Therefore, `m^5 < N` holds whenever `m` is under about 614 bits (about 76 bytes). A typical flag meets this easily.

Five ciphertexts guarantee recovery for any `m < n`, because each `m < n_i` gives:

```text
m^5 < n1 · … · n5
```

Three are enough here only because the flag is short.

### 3. Exploitation

Solve the following system with CRT:

```text
x ≡ c1 (mod n1)
x ≡ c2 (mod n2)
x ≡ c3 (mod n3)
```

Because `m^5 < N`, the unique solution `x < N` equals `m^5` exactly.

1. Combine the ciphertexts using CRT to recover `m^5`.
2. Take the exact integer fifth root of `x` to recover `m`.
3. Convert `m` to bytes to obtain the flag.

**CRT requirement:** The moduli must be pairwise coprime. If two moduli shared a prime, `gcd(n_i, n_j)` would factor both directly, which is a separate weakness worth checking.

### 4. Solver

```python
import json
from pwn import remote
from Crypto.Util.number import long_to_bytes
from sympy.ntheory.modular import crt
from sympy import integer_nthroot

HOST, PORT = "<target>", 1337  # replace with instance details
E = 5

r = remote(HOST, PORT)
ns, cs = [], []

while len(ns) < 3:
    r.sendline(b"Y")
    line = r.recvline_contains(b"{").decode()   # one JSON object per line
    data = json.loads(line[line.index("{"):])
    ns.append(int(data["pubkey"]["n"], 16))
    cs.append(int(data["time_capsule"], 16))

x, N = crt(ns, cs)
m, exact = integer_nthroot(int(x), E)
assert exact, "m^e >= N: collect more ciphertexts"

print(f"[+] Flag: {long_to_bytes(m).decode()}")
```

Adjust the parsing to match the service's exact output format.

**Important:** The integer root must be exact. A float root such as `int(x ** (1/5))` fails on a ~1800-bit integer (`OverflowError: int too large to convert to float`). Even below that limit, a float root loses precision.

### 5. Flag

```text
HTB{REDACTED}
```

**Status:** Submitted on the HTB platform; challenge marked solved.

## Root Cause

Textbook RSA with a small exponent and repeated plaintext (CWE-780, Use of RSA Algorithm without OAEP; CWE-327, Use of a Broken or Risky Cryptographic Algorithm).

Without randomized padding, encryption is deterministic and the same `m` yields related ciphertexts under every key. The small `e` lets just `e` such ciphertexts be combined into an exact integer power.

## Defensive Takeaways

Ranked by impact:

| **Issue** | **Why it failed** | **Fix** |
|---|---|---|
| No padding (textbook RSA) | Encryption is deterministic, so the same `m` is related across keys. | Use RSA-OAEP. This alone defeats the broadcast attack, even with small `e`. |
| Custom RSA implementation | The primitive was used without the surrounding scheme. | Use a vetted library's high-level API (for example, `cryptography`'s OAEP encryption). |
| Small public exponent (`e = 5`) | Only five ciphertexts are needed for recovery. | Use `e = 65537`, the standard choice, as defense in depth. |
| Same secret re-encrypted on demand | Gives the attacker unlimited ciphertexts. | Encrypt once, or use hybrid encryption with a fresh symmetric key per request. |

Detection is of limited value here, because the ciphertexts are collected through normal use. Rate-limiting encryption requests raises the cost slightly but does not fix the flaw.

## Key Lessons

- RSA security depends on the full scheme (padding, exponent, key handling), not on key size alone.
- A small `e` combined with deterministic encryption of a repeated message is a direct break.
- Exact integer arithmetic matters: floating-point roots fail silently or crash on cryptographic-size integers.

## References

- J. Håstad, "Solving Simultaneous Modular Equations of Low Degree," *SIAM Journal on Computing*, 1988.
- D. Boneh, "Twenty Years of Attacks on the RSA Cryptosystem," *Notices of the AMS*, 1999.
- [RFC 8017 — PKCS #1 v2.2 (RSA-OAEP)](https://www.rfc-editor.org/rfc/rfc8017).

## Disclaimer

Performed against an HTB challenge instance for educational purposes.
