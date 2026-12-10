# HTB — Rhome

| **Category** | **Difficulty** | **Platform** | **Date compiled** |
|---|---|---|---|
| Cryptography | Easy | Hack The Box | March 2026 |

**Skills demonstrated:** Diffie-Hellman parameter analysis, small-subgroup confinement, discrete-log solving with Baby-Step Giant-Step (BSGS), and AES-ECB decryption.

---

## Table of Contents

- [Overview](#overview)
- [Reconnaissance](#reconnaissance)
- [Attack — Small-Subgroup Confinement](#attack--small-subgroup-confinement)
  - [1. Collect Session Data](#1-collect-session-data)
  - [2. Recover the Subgroup Order](#2-recover-the-subgroup-order)
  - [3. Solve the Discrete Log with BSGS](#3-solve-the-discrete-log-with-bsgs)
  - [4. Rebuild the Shared Secret and AES Key](#4-rebuild-the-shared-secret-and-aes-key)
  - [5. Decrypt](#5-decrypt)
- [Flag](#flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Operational Note](#operational-note)
- [Key Lessons](#key-lessons)
- [References](#references)

---

## Overview

The service runs a deliberately weak Diffie-Hellman exchange. The prime is built as:

\[
p = 2 \cdot q \cdot r + 1
\]

where \(q\) is a roughly 42-bit prime, and the generator is forced into the order-\(q\) subgroup. Because \(g\) has small order, a public key \(A = g^a \bmod p\) leaks \(a \bmod q\), which BSGS recovers in about \(\sqrt{q} \approx 2^{21}\) operations.

From there, the shared secret and the AES key derived from it can be recovered, allowing the flag to be decrypted.

---

## Reconnaissance

The instance provides `server.py`. The weakness is in parameter generation:

```python
p = 2 * q * r + 1          # q is a ~42-bit prime
g = pow(h, 2*r, p)         # g confined to the subgroup of order q
```

### Encryption flow

- Shared secret: `ss = pow(A, b, p)` (equivalently, `pow(B, a, p)`).
- AES key: `key = sha256(long_to_bytes(ss)).digest()[:16]`.
- The flag is encrypted with AES-ECB and PKCS#7 padding.

### Confirmation of subgroup confinement

The following checks confirm the intended confinement:

```python
pow(g, q, p) == 1
(p - 1) // 2 == q * r
```

Thus, `g` has order `q`, and `(p - 1) // 2` factors into a tiny `q`.

---

## Attack — Small-Subgroup Confinement

### 1. Collect Session Data

Connect once with `nc` and, within the same session, collect the parameters (`p`, `g`, `A`, and `B`) and the ciphertext.

**Important:** Do not mix data across reconnects. Doing so produces a key that will not decrypt the ciphertext. See the [operational note](#operational-note) for details about the resulting padding error.

### 2. Recover the Subgroup Order

Calculate:

\[
n = \frac{p - 1}{2} = q \cdot r
\]

Factor `n`, then select the prime factor whose order matches `g`:

```python
from sympy import factorint

n = (p - 1) // 2            # = q * r
factors = factorint(n)
# Select the ~42-bit prime factor whose order matches g — not simply min(),
# which breaks if r has a smaller prime factor.
q = next(f for f in factors if pow(g, f, p) == 1)
```

The draft used `q = min(factors.keys())`. That happens to work only if `r` has no prime factor smaller than `q`. Selecting the factor `f` for which `pow(g, f, p) == 1` is correct regardless of how `r` factors.

### 3. Solve the Discrete Log with BSGS

Because `g` has order `q`, the public key `A = g^a` only determines `a` modulo `q`. BSGS solves the discrete logarithm in \(O(\sqrt{q})\) time:

```python
import math

def bsgs(g, h, p, order):
    m = math.isqrt(order) + 1
    baby = {}
    cur = 1
    for i in range(m):
        baby[cur] = i
        cur = (cur * g) % p
    factor = pow(pow(g, m, p), -1, p)   # g^(-m) mod p
    cur = h % p
    for j in range(m):
        if cur in baby:
            return (baby[cur] + j * m) % order
        cur = (cur * factor) % p
    return None
```

### 4. Rebuild the Shared Secret and AES Key

```python
from hashlib import sha256

a_mod_q = bsgs(g, A, p, q)
ss = pow(B, a_mod_q, p)        # B^(a mod q) == g^(ab) within the order-q subgroup
key = sha256(ss.to_bytes((ss.bit_length() + 7) // 8, 'big')).digest()[:16]
```

This works because every value lives in the subgroup of order `q`. Therefore:

\[
B^{(a \bmod q)} \equiv g^{ab} \equiv ss \pmod p
\]

even though only `a mod q` is known.

### 5. Decrypt

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

pt = unpad(AES.new(key, AES.MODE_ECB).decrypt(bytes.fromhex(ciphertext)), 16)
print(pt.decode())
```

---

## Flag

```text
HTB{REDACTED}
```

---

## Root Cause

**Small-subgroup confinement (CWE-327, weak crypto parameters).** Diffie-Hellman security depends on the order of the generator's subgroup, not the size of `p`. Forcing `g` into a subgroup with a 42-bit order makes the private exponent recoverable modulo `q` by a square-root-time discrete-log attack, which is trivial at this size.

---

## Defensive Takeaways

- **Use standardized DH groups:** Use standardized Diffie-Hellman groups (RFC 7919 / RFC 3526) or move to ECDH.
- **Validate parameters:** Reject a generator whose subgroup order is not a large prime (`order(g) > 2²⁵⁶`), and verify that received public keys lie in the correct subgroup.
- **Use a proper key derivation function:** Do not derive keys from raw DH output without a proper KDF, and do not use AES-ECB.

---

## Operational Note

A `ValueError: Padding is incorrect` error here almost always means a session mismatch: parameters from one `nc` connection were combined with ciphertext from another.

The server regenerates values per session, so collect `p`, `g`, `A`, `B`, and the ciphertext in one connection.

**Kali environment note:** To address the externally-managed-environment error, install packages into a virtual environment with `pip`, or use:

```bash
apt install python3-sympy python3-pycryptodome
```

---

## Key Lessons

- A large prime `p` does not imply a hard discrete logarithm; the generator's subgroup order is what matters.
- A short-order generator leaks the private exponent modulo that order; BSGS finishes in square-root time.
- Verify the flag against the decryption output, not the vulnerability's name.

---

## References

- [BSGS — Baby-step giant-step (Wikipedia)](https://en.wikipedia.org/wiki/Baby-step_giant-step)
- [Small subgroup confinement attack (Wikipedia)](https://en.wikipedia.org/wiki/Small_subgroup_confinement_attack)
- [RFC 7919 — Negotiated FFDHE Groups](https://www.rfc-editor.org/rfc/rfc7919)

---

*Performed against an HTB challenge for educational purposes.*
