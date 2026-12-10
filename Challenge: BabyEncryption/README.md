# HTB — BabyEncryption

| **Category** | **Difficulty** | **Platform** | **Date compiled** |
|---|---|---|---|
| Cryptography | Very Easy | Hack The Box | March 2026 |

**Skills demonstrated:** Source code review, affine cipher inversion, modular arithmetic, and Python byte/hex handling.

---

## Table of Contents

- [Summary](#summary)
- [Tools](#tools)
- [Walkthrough](#walkthrough)
  - [1. Source Code Review](#1-source-code-review)
  - [2. Invertibility](#2-invertibility)
  - [3. Decryption](#3-decryption)
  - [4. Alternative Approaches](#4-alternative-approaches)
  - [5. Flag](#5-flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)

---

## Summary

The challenge provides an encryption script (`chall.py`) and its hex-encoded output (`msg.enc`).

The script encrypts each byte with a fixed affine transformation:

\[
ct = (123 \cdot pt + 18) \bmod 256
\]

Because `gcd(123, 256) = 1`, the transformation is invertible. Computing the modular inverse of `123` and applying the inverse transformation to each byte recovers the plaintext and the flag.

---

## Tools

- **Python 3** — uses the built-in `pow(a, -1, m)` for the modular inverse, available since Python 3.8.

---

## Walkthrough

### 1. Source Code Review

The provided encryption script:

```python
import string
from secret import MSG

def encryption(msg):
    ct = []
    for char in msg:
        ct.append((123 * char + 18) % 256)
    return bytes(ct)

ct = encryption(MSG)
f = open('./msg.enc','w')
f.write(ct.hex())
f.close()
```

**Observations:**

- Each plaintext byte is encrypted independently with the same fixed parameters `a = 123` and `b = 18`.
- There is no key, IV, or position dependence.
- The result is an affine cipher over bytes, which is effectively a fixed 256-entry substitution table.
- The output is hex-encoded into `msg.enc`.

### 2. Invertibility

An affine map \(x \mapsto a \cdot x + b \pmod m\) is invertible if and only if `gcd(a, m) = 1`. Here, `123` is odd and `256` is a power of 2, so `gcd(123, 256) = 1`.

Calculate the modular inverse:

```python
>>> pow(123, -1, 256)
179
```

Check:

```text
123 · 179 = 22017 = 86 · 256 + 1
```

The decryption formula is:

\[
pt \equiv 179 \cdot (ct - 18) \pmod{256}
\]

### 3. Decryption

```python
ct = bytes.fromhex(open("msg.enc").read().strip())
A_INV, B = pow(123, -1, 256), 18
pt = bytes((A_INV * (c - B)) % 256 for c in ct)
print(pt.decode("ascii"))
```

**Output:**

```text
HTB{REDACTED}
```

### 4. Alternative Approaches

These approaches do not depend on deriving the inverse:

- **Lookup table:** Precompute `{(123 * p + 18) % 256: p for p in range(256)}` and map each ciphertext byte back. This is simpler and works for any bijective byte map.
- **Known plaintext:** With the source unavailable, the known flag prefix `HTB{` gives enough plaintext–ciphertext pairs to solve for `a` and `b`.

### 5. Flag

```text
HTB{REDACTED}
```

---

## Root Cause

Custom (“roll-your-own”) encryption with no secret key (**CWE-327, Use of a Broken or Risky Cryptographic Algorithm**). The parameters are public in the source, and the cipher is a deterministic per-byte substitution. Anyone with the source can decrypt directly. Even without the source, a single-byte substitution cipher falls to known-plaintext or frequency analysis.

---

## Defensive Takeaways

- Use a vetted authenticated encryption scheme (for example, **AES-GCM** or **ChaCha20-Poly1305**) from a maintained library instead of custom arithmetic.
- Security must rest on a secret key, never on the secrecy of the algorithm (**Kerckhoffs's principle**).
- Per-byte deterministic encryption leaks structure: identical plaintext bytes produce identical ciphertext bytes.

---

## Key Lessons

- Check invertibility first. For an affine cipher, `gcd(a, m) = 1` is all it takes to decrypt.
- Derive constants from the actual source, and validate them by checking that the decrypted output is readable.

---

## References

- Python documentation — `pow()` with a negative exponent (modular inverse).
- Wikipedia — Affine cipher.
- Wikipedia — Kerckhoffs's principle.

---

*Performed against an HTB challenge for educational purposes.*
