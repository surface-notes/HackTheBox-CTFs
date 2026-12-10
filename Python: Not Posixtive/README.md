# HTB — Not Posixtive

| Field | Details |
|---|---|
| **Category** | Misc |
| **Difficulty** | Medium |
| **Platform** | Hack The Box |
| **Date compiled** | March 2026 |
| **Skills demonstrated** | Python source auditing, CPython integer-hash internals, POSIX exit-code behavior, payload crafting under length and character filters |

## Table of Contents

- [Overview](#overview)
- [The Target](#the-target)
- [Sanitization Layers](#sanitization-layers)
- [The Three Quirks That Line Up](#the-three-quirks-that-line-up)
  - [1. Mode = −1 Without a Blocked Character](#1-mode--1-without-a-blocked-character)
  - [2. CPython Hash Collision at −1](#2-cpython-hash-collision-at-1)
  - [3. grep Exit Codes Give 1 and 2](#3-grep-exit-codes-give-1-and-2)
- [Exploitation](#exploitation)
- [Flag](#flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)

---

## Overview

`server.py` is a remote "POSIX command executor" behind heavy input sanitization. The win condition in `check_win()` requires two values that are unequal and have different string forms, yet share a hash and a type.

CPython makes this reachable: `hash(-1)` returns `-2`, the same as `hash(-2)`, because `-1` is reserved as an error sentinel in CPython's C hash API.

Driving the two subprocess results to `-1` and `-2`—via `grep` exit codes `1` and `2` multiplied by a mode of `-1`—satisfies the check and prints the flag.

## The Target

`check_win()` compares two results (`debug[0]`, `debug[1]`):

```python
if (debug[0] != debug[1] and
    str(debug[0]) != str(debug[1]) and
    hash(debug[0]) == hash(debug[1]) and
    isinstance(debug[0], type(debug[1]))):
    print("What an awesome player! ...", open('flag.txt').read())
```

`execute()` runs `subprocess.run([bin, switch, compl])` and returns `(returncode * mode, partial_stdout)`. So each result is `returncode × mode`.

## Sanitization Layers

```python
# mode (option 1): first 2 chars; blocks these operator chars
operators = ['+', '-', '*', '/', '%', '=', 'x', 'o', 'b']

# binary (option 2): first 4 chars (tightened from 6)
# switches / args (options 3 & 4): first 13 chars; letters and '.' only
```

## The Three Quirks That Line Up

### 1. Mode = −1 Without a Blocked Character

The blacklist omits `~`. `~0` (bitwise NOT) is two characters, passes the filter, and `eval('~0')` is `-1`.

Verified:

```python
>>> eval('~0')
-1
```

### 2. CPython Hash Collision at −1

`hash(-1) == hash(-2)`, because CPython substitutes `-2` for a computed hash of `-1` (the value `-1` signals an error internally).

Verified:

```python
>>> hash(-1), hash(-2)
(-2, -2)
```

The full win condition with `(-1, -2)` holds: they are unequal, their strings differ (`"-1"` vs `"-2"`), their hashes match, and both are `int`.

### 3. grep Exit Codes Give 1 and 2

`grep` returns `1` when the pattern is not found in an existing file, and `2` when the file does not exist. Verified:

```bash
grep ZZZ <existing-file>   # exit 1
grep ZZZ <missing-file>    # exit 2
```

`grep` is four letters, so it survives the binary filter; the patterns (`ZZZ`) and the filenames (`flag.txt`, `fake`) are letters and `.` only.

## Exploitation

With mode = `-1`:

| Command | Return code | Result (`returncode × mode`) |
|---|---:|---:|
| `grep ZZZ flag.txt` | 1 | -1 |
| `grep ZZZ fake` | 2 | -2 |

`debug = [-1, -2]` satisfies `check_win()`.

### Menu Inputs

Connect to the service:

```bash
nc <target> <port>
```

Provide the following inputs:

| Option | Prompt | Input |
|---:|---|---|
| 1 | `(mode)>` | `~0` |
| 2 | `(bin)>` | `grep` |
| 4 | `(switch1,switch2)>` | `ZZZ,ZZZ` |
| 3 | `(arg1,arg2)>` | `flag.txt,fake` |
| 5 | — | Triggers the comparison |

`flag.txt` must be a file that exists in the service's directory (so the first `grep` returns `1`, not `2`); `fake` must not exist.

## Flag

```text
HTB{REDACTED}
```

## Root Cause

The win condition treats `hash()` equality as if it implied value equality. It does not: hashing is many-to-one by design, and CPython's reserved value at `-1` makes a two-element collision trivially reachable (**CWE-697, Incorrect Comparison**).

The sanitizers also blacklist specific operator characters instead of allowlisting, so `~` slips through.

## Defensive Takeaways

- **Never use `hash()` equality as an identity or integrity check.** It is not collision-free and is not stable across processes (`PYTHONHASHSEED`). Compare values directly, or use a cryptographic digest for integrity.
- **Allowlist permitted input rather than blacklisting operators.** A blacklist missed `~`.
- **Avoid `eval()` on any attacker-influenced string**, even truncated and filtered; parse the intended value explicitly instead.

## Key Lessons

- `hash(-1) == -2` is a CPython implementation detail worth remembering for comparison-logic challenges.
- A `returncode × mode` primitive turns a program's exit codes into attacker-chosen integers; `grep`'s `0/1/2` convention is a clean source.

## References

- CPython — `long_hash` reserves `-1` (`Objects/longobject.c`)
- Python documentation — `object.__hash__`
- GNU `grep` — exit status

---

*Performed against an HTB challenge for educational purposes.*
