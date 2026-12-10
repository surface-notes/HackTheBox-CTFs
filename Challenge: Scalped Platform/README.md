# HTB — Scalped Platform

| Category | Difficulty | Platform | Date compiled |
|---|---|---|---|
| Hardware / Embedded forensics | Very Easy | Hack The Box | 2026 |

**Skills demonstrated:** U-Boot console use, I²C bus enumeration, EEPROM forensics, internal address-width troubleshooting, AES-256-CBC decryption.

---

## Table of Contents

- [Summary](#summary)
- [Challenge Description](#challenge-description)
- [Tools](#tools)
- [Walkthrough](#walkthrough)
  - [1. Initial Reconnaissance](#1-initial-reconnaissance)
  - [2. I²C Enumeration](#2-i²c-enumeration)
  - [3. Backup Environment — Bus 1, Offset `0x800`](#3-backup-environment--bus-1-offset-0x800)
  - [4. Key Material — Bus 0, One-Byte Addressing](#4-key-material--bus-0-one-byte-addressing)
  - [5. Decryption](#5-decryption)
  - [6. Flag](#6-flag)
- [Root Cause](#root-cause)
- [Defensive Takeaways](#defensive-takeaways)
- [Key Lessons](#key-lessons)
- [References](#references)
- [Disclaimer](#disclaimer)

---

## Summary

The challenge exposes the U-Boot console of a satellite on-board computer (OBC) that can no longer boot.

Two EEPROMs survive on separate I²C buses. The bus 1 EEPROM holds a corrupted backup U-Boot environment containing an `encrypted_flag` variable.

The bus 0 EEPROM appears erased when read with two-byte internal addressing. Switching to one-byte addressing (`i2c olen 0x50 1`) exposes an AES-256-CBC key and IV stored in plaintext, which decrypt the flag.

## Challenge Description

A satellite On-Board Computer (OBC) was recovered from a damaged flatsat, but critical components are missing and the system can no longer complete its boot sequence. While the hardware appears unusable, traces of its previous configuration may still remain. Investigate the abandoned onboard computer and recover what was left behind.

## Tools

| Tool | Purpose |
|---|---|
| `nc` | Connecting to the U-Boot console |
| U-Boot I²C commands | Bus selection, probing, offset-length configuration, and memory dumps |
| OpenSSL | AES-256-CBC decryption |

---

## Walkthrough

### 1. Initial Reconnaissance

Connect to the exposed U-Boot console:

```bash
nc -nv <TARGET_IP> <PORT>
```

The boot log shows the environment failing to load from either EEPROM:

```text
Loading Environment from EEPROM...
*** Warning - EEPROM erased, fallback to other I2C bus

Loading Environment from EEPROM...
*** Warning - bad CRC, using default environment
```

U-Boot also reports no MMC card, SPI flash, or USB device, then drops to an interactive prompt (`=>`).

With no boot media present, the task is to inspect the surviving non-volatile storage, not to restore the operating system. The two warnings point to two EEPROMs: one reported as erased, and one with a corrupted environment.

### 2. I²C Enumeration

Enumerate the devices on bus 1:

```text
=> i2c bus
=> i2c dev 1
=> i2c probe
```

The probe returns the following addresses:

```text
Valid chip addresses: 18 50 68
```

| Address | Likely device | Basis |
|---|---|---|
| `0x18` | LIS3DH accelerometer | Default LIS3DH address, plus register inspection |
| `0x50` | EEPROM (24C-series) | Standard EEPROM base address, referenced by the boot errors |
| `0x68` | Real-time clock | Common RTC address (for example DS1307 or DS3231) |

The EEPROM at `0x50` is the primary target, because both boot warnings reference loading the environment from EEPROM.

### 3. Backup Environment — Bus 1, Offset `0x800`

Select bus 1 and dump the EEPROM region containing the backup environment:

```text
=> i2c dev 1
=> i2c md 0x50 0x0800.2 0x100
```

The dump contains readable U-Boot environment variables:

```text
board=flat-cubesat-obc1
boot_targets=mmc1
cpu=XC7Z010
encrypted_flag=ed38f62b6ad2f6375123848dca458e4bf2982e33829cef861ad0bb3a0b7860c9
```

The `encrypted_flag` value is 32 bytes, which is consistent with two AES blocks. Its length alone does not identify the algorithm. The rest of the environment contained no obvious key material.

The ciphertext can also be read on its own at offset `0x880`:

```text
=> i2c md 0x50 0x0880.2 0x80
```

### 4. Key Material — Bus 0, One-Byte Addressing

Reading the bus 0 EEPROM with two-byte internal addressing returned only `0xFF`, which appeared to confirm the "EEPROM erased" warning:

```text
=> i2c dev 0
=> i2c md 0x50 0x0000.2 0x80
```

The chip, however, expects one-byte internal addressing. Setting the offset length to `1` and reading at `0x100` exposed configuration strings that had survived the apparent wipe:

```text
=> i2c dev 0
=> i2c olen 0x50 1
=> i2c md 0x50 0x100 0x80
```

The recovered strings included:

```text
AES_KEY=a07e99c0…[REDACTED]…d0cbe89c
IV=813b320e…[REDACTED]
AES_MODE=CBC
```

The key is 32 bytes (AES-256) and the IV is 16 bytes. The values are truncated here so that the write-up does not publish the means to decrypt the flag.

`i2c olen` changes only how U-Boot addresses the chip during the session. It does not write to the EEPROM, so the investigation remained read-only.

### 5. Decryption

Decrypt the ciphertext with AES-256-CBC using the recovered key and IV:

```bash
echo -n '<ENCRYPTED_FLAG_HEX>' \
  | xxd -r -p \
  | openssl enc -aes-256-cbc -d \
      -K <AES_KEY_HEX> \
      -iv <IV_HEX>
```

If `xxd` is unavailable, the following Python command produces the same raw bytes:

```bash
python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))" <hex>
```

OpenSSL removes the PKCS#7 padding by default. The output is a 26-byte plaintext in `HTB{...}` format.

### 6. Flag

```text
HTB{REDACTED}
```

---

## Root Cause

Two compounding failures contributed to the exposure:

1. **Incomplete sanitization of persistent storage** — CWE-1330, *Remanent Data Readable after Memory Erase*. The bus 0 EEPROM was not actually erased. Data survived outside the region that the default read covered.
2. **Encryption key stored in plaintext beside the ciphertext** — CWE-312, *Cleartext Storage of Sensitive Information*; CWE-321, *Use of Hard-coded Cryptographic Key*. Anyone with console access to both EEPROMs holds everything needed to decrypt, so the encryption added no protection.
3. **Exposed, unauthenticated bootloader console** — CWE-1191, *On-Chip Debug and Test Interface with Improper Access Control*. This made both EEPROMs reachable.

## Defensive Takeaways

- **Protect key material in hardware:** Use a secure element, the SoC's eFuse/OTP key storage, or a TPM rather than plain EEPROM. Never store a key on the same accessible medium as the data it protects.
- **Verify erasure across the full address space:** Write and read back every byte at the device's correct address width. A read returning `0xFF` under the wrong addressing mode does not prove a wipe.
- **Lock down the bootloader:** Disable or password-protect the U-Boot console in production (for example, with `CONFIG_AUTOBOOT_KEYED` and a non-interactive `bootdelay`), and restrict debug interfaces.
- **Authenticate the environment:** Use a read-only or signed U-Boot environment so that a corrupted or tampered one is rejected rather than inspected.

## Key Lessons

- A device that cannot boot can still give up its data. Boot failure is not data destruction.
- Check EEPROM addressing assumptions. The wrong internal address width can make retained data look erased.
- A CRC failure means the environment is unusable as a whole, not that its contents are gone.
- **Read-only inspection first:** Everything needed came from U-Boot's I²C read commands without modifying storage.

## References

- U-Boot documentation — `i2c` command
- U-Boot documentation — Environment variables
- MITRE CWE-1330 — Remanent Data Readable after Memory Erase

---

## Disclaimer

Performed against an HTB challenge instance for educational purposes.
