# HTB — Embryonic Plant

| **Category** | **Difficulty** | **Platform** | **Date compiled** |
|---|---|---|---|
| Cryptography | Easy | Hack The Box | March 2026 |

**Skills demonstrated:** Source code review, Linear Congruential Generator (LCG) parameter recovery, multi-prime RSA, modular arithmetic, and AES decryption with PyCryptodome.

---

## Table of Contents

- [Summary](#summary)
- [Tools](#tools)
- [Walkthrough](#walkthrough)
  - [1. Source Code Review](#1-source-code-review)
  - [2. Recover `r`](#2-recover-r)
  - [3. Recover `p` and `q`](#3-recover-p-and-q)
  - [4. Compute the RSA Private Exponent](#4-compute-the-rsa-private-exponent)
  - [5. Derive the AES Key and Decrypt](#5-derive-the-aes-key-and-decrypt)
  - [6. Flag](#6-flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [Related Practice](#related-practice)
- [References](#references)
- [Disclaimer](#disclaimer)

---

## Summary

The challenge uses three secret primes in two roles.

They are the factors of a three-prime RSA modulus \(n = p \cdot q \cdot r\), and they are also the parameters of an LCG:

\[
s_{i+1} = (p \cdot s_i + q) \bmod r
\]

Five consecutive LCG outputs are published alongside \(n\).

Differences between the outputs reveal a multiple of \(r\), and its GCD with \(n\) isolates \(r\). Linear algebra modulo \(r\) then gives \(p\) and \(q\). With the full factorization, the RSA private exponent \(d\) is computed, and the AES key derived from it decrypts the flag.

---

## Tools

- **Python 3:** Arbitrary-precision integers, `math.gcd`, and `pow(x, -1, m)`.
- **PyCryptodome:** AES and `unpad`.

---

## Walkthrough

### 1. Source Code Review

**Files:** `source.py` (key generation and encryption) and `output.txt` (`n`, a list `s` of five LCG outputs, and `enc_flag`).

`source.py` does the following:

1. Generates three primes `p`, `q`, and `r`, with `p < r` and `q < r`.
2. Runs an LCG: `s = (s * p + q) % r`.
3. Sets `n = p * q * r`, `e = 0x10001`, and `d = inverse(e, phi)`.
4. Derives an AES key as `SHA-256(long_to_bytes(d))`.
5. Encrypts the flag with AES-ECB and PKCS#7 padding.

**The weakness:** The LCG's multiplier, increment, and modulus are the RSA prime factors, and the LCG outputs are public. Recovering the LCG parameters factors `n`.

### 2. Recover `r`

Let:

\[
d_i = s_{i+1} - s_i
\]

Subtracting consecutive LCG steps removes `q`:

\[
d_{i+1} \equiv p \cdot d_i \pmod r
\]

So:

\[
d_0 \cdot d_2 \equiv p^2 \cdot d_0^2 \equiv d_1^2 \pmod r
\]

That means \(D = d_0 \cdot d_2 - d_1^2\) is a multiple of \(r\). Because `r` also divides `n`, `gcd(D, n)` yields `r`:

```python
from math import gcd

d0, d1, d2 = s[1] - s[0], s[2] - s[1], s[3] - s[2]
D = d0 * d2 - d1 * d1
r = gcd(abs(D), n)
assert n % r == 0 and 1 < r < n
```

In principle, the GCD could also pick up `p` or `q` if `D` happened to be divisible by them. The assertion and the checks in Step 3 catch that case.

### 3. Recover `p` and `q`

```python
p = (d1 * pow(d0, -1, r)) % r     # multiplier
q = (s[1] - p * s[0]) % r         # increment
```

`p` and `q` are recovered as residues modulo `r`. They equal the true primes because `p < r` and `q < r`.

**Verification:**

```python
assert p * q * r == n
assert (s[3] * p + q) % r == s[4]   # the unused fifth output confirms the parameters
```

### 4. Compute the RSA Private Exponent

```python
e = 0x10001
phi = (p - 1) * (q - 1) * (r - 1)
d = pow(e, -1, phi)
```

### 5. Derive the AES Key and Decrypt

```python
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

key = sha256(d.to_bytes((d.bit_length() + 7) // 8, "big")).digest()  # = long_to_bytes(d)
pt = unpad(AES.new(key, AES.MODE_ECB).decrypt(bytes.fromhex(enc_flag)), 16)
print(pt.decode())
```

### 6. Flag

```text
HTB{REDACTED}
```

---

## Root Cause

Secret key material is reused as the parameters of a predictable PRNG whose output is published (**CWE-338, Use of Cryptographically Weak PRNG; CWE-200, Exposure of Sensitive Information**).

An LCG is linear: a few consecutive outputs are enough to recover its parameters. Here, those parameters are the RSA factors, so the outputs leak the private key.

---

## Defensive Takeaways

- **Never derive public values from secret key material.** Each secret should have one purpose.
- **Use a cryptographically secure generator** (`secrets` or `os.urandom`) for anything security-relevant. LCG outputs are predictable from a few samples.
- **Use standard schemes from vetted libraries:** RSA-OAEP or hybrid encryption with an AEAD mode such as AES-GCM, not a custom KDF with AES-ECB.

---

## Key Lessons

- When an LCG's outputs are public, its parameters are public too: differences remove the increment, and a determinant-style product exposes the modulus.
- A value that is a multiple of a secret factor, combined with GCD against `n`, is a classic factoring shortcut.
- Use spare data, here the fifth output, to verify recovered parameters before decrypting.

---

## Related Practice

HTB **"xorxorxor"** (crypto), and other multi-prime RSA or PRNG-recovery challenges.

---

## References

- Wikipedia — [Linear congruential generator](https://en.wikipedia.org/wiki/Linear_congruential_generator)
- J. Boyar, "Inferring sequences produced by pseudo-random number generators," *Journal of the ACM*, 1989.
- Python documentation — [`secrets` module](https://docs.python.org/3/library/secrets.html)

---

## Disclaimer

Performed against an HTB challenge for educational purposes.
