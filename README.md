# `mainframe-aegis` — 100% Pure ABAP & COBOL Zero-Trust AI-to-ERP-to-Mainframe Cryptographic Firewall

[![CI — Pure COBOL & SAP ABAP](https://github.com/jdishongh3/mainframe-aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/mainframe-aegis/actions/workflows/ci.yml)
[![Live Wire & EBCDIC Studio](https://img.shields.io/badge/Interactive_Lab-ABAP_%E2%86%94_COBOL_Studio-f59e0b.svg)](https://jdishongh3.github.io/mainframe-aegis/studio.html)
[![Chaos & Bench Report](https://img.shields.io/badge/Verification-12%2F12_Attacks_Blocked-10b981.svg)](https://jdishongh3.github.io/mainframe-aegis/report.html)
[![Code Purity](https://img.shields.io/badge/Code-100%25_ABAP_%26_COBOL-38bdf8.svg)](.gitattributes)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`mainframe-aegis`** (Layer 9 of the [`@jdishongh3`](https://github.com/jdishongh3) 10-Layer Vertical Security Architecture) is a zero-dependency cryptographic airlock, SAP Segregation-of-Duties (SoD) taint lattice, and `COMP-3` double-entry core settlement firewall bridging **Autonomous AI Agents**, **SAP S/4HANA (Clean Core OO ABAP 7.58)**, and **IBM z/OS Mainframes (IBM Column-72 Fixed-Format COBOL)**.

Every single line of application logic, cryptography, parsing, accounting, and testing (`3,560 LOC` across 18 files) is written **100.0% in pure ABAP and pure COBOL**—with **zero C/Python/Go/JS application code** and **zero external cryptographic libraries**.

> **[Launch Interactive SAP ABAP ↔ z/OS COBOL Wire & EBCDIC Studio →](https://jdishongh3.github.io/mainframe-aegis/studio.html)** | **[View 12-Attack Chaos & Benchmark Report →](https://jdishongh3.github.io/mainframe-aegis/report.html)**

---

## Why This Exists (The AI → SAP → Mainframe Trust Chasm)

Fortune 500 banks, insurers, and global manufacturers are connecting autonomous LLM agents (`MCP` servers, SAP Joule, finance copilots) to **SAP S/4HANA (`BAPI`/`F110`/IDoc)** upstream of **IBM z/OS COBOL core settlement ledgers**. First-generation prompt filters do not protect this boundary:

1. **Indirect Prompt Injection & Dynamic ABAP Smuggling (`ATK-01`)**: Poisoned vendor invoice references (`BKTXT`) smuggle override instructions, `EXEC SQL`, or `0x0D`/`0x15` record-splitting bytes across the ERP boundary.
2. **SAP SOX Segregation-of-Duties Escalation (`ATK-02`, `ATK-03`)**: An autonomous agent session modifies a vendor bank account (`XK02`/`BP_BANK`) and triggers payment release (`F110PAY`), or proposes an unapproved tainted `TIER_3` `$48,500` wire.
3. **Middleware TOCTOU Swaps, Replays, Salami Slicing & Receipt Spoofing (`ATK-05`–`ATK-12`)**: Compromised MQ/IDoc drop zones mutate approved payment amounts (`$3,400 → $34,000`) or beneficiary IBANs in flight, inject EBCDIC control bytes, replay valid settlement frames, break double-entry conservation (`DR != CR`), burst structured smurfing wires, or forge `STATUS=POSTED` receipts back to SAP.

**`mainframe-aegis`** solves this end-to-end by implementing **FIPS 180-4 SHA-256**, **RFC 2104 HMAC-SHA256**, **Constant-Time Tag Verification**, and **ISO 7064 Mod-97-10 IBAN Checksums** completely from scratch in **both ABAP and COBOL**, authenticating fixed-width copybook frames (`256 B`) and settlement receipts (`192 B`) **bit-for-bit across both runtimes**.

---

## Bilateral Architecture

```text
[AI Agent / MCP Server / Untrusted Vendor Invoice]
                       │
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│  SAP S/4HANA CLEAN CORE GATEWAY (100% OO ABAP 7.58 · abaplint = 0)  │
│  • ZCL_AEGIS_AIRLOCK   : 17B semantic bandwidth cap, SQLi/ctrl block│
│  • ZCL_AEGIS_SOD_GUARD : SOX SoD matrix (XK02+F110, SU01+PFCG, SE38)│
│  • ZCL_AEGIS_IBAN      : Pure-ABAP ISO 7064 Mod-97-10 check digits  │
│  • ZCL_AEGIS_CRYPTO    : From-scratch FIPS 180-4 SHA-256 & HMAC     │
└──────────────────────┬──────────────────────────────────────────────┘
                       │ 256-Byte Canonical Frame (AEGIS-WIRE.cpy)
                       │ [192B Fixed-Width Payload] + [64B ABAP HMAC]
                       ▼ (Untrusted MQ / IDoc / Batch File Drop)
┌─────────────────────────────────────────────────────────────────────┐
│  IBM z/OS CORE SETTLEMENT ENGINE (100% Fixed-Format Col-72 COBOL)   │
│  • AEGIS-EBCDIC : IBM CP037 95-char bijection + control-byte scan   │
│  • AEGIS-SHA256 : Zero-extension 256x256 LUT FIPS 180-4 SHA-256/HMAC│
│  • AEGIS-IBAN   : Independent Pure-COBOL ISO 7064 Mod-97-10         │
│  • AEGIS-LEDGER : 9 Gates + Nonce Replay + $25K Cap + COMP-3 GL     │
└──────────────────────┬──────────────────────────────────────────────┘
                       │ 192-Byte Signed Receipt (AEGIS-RECEIPT.cpy)
                       │ [128B Outcome + COMP-3 GL] + [64B COBOL HMAC]
                       ▼
┌─────────────────────────────────────────────────────────────────────┐
│  SAP ABAP RECEIPT AUDIT (ZCL_AEGIS_WIRE=>VERIFY_RECEIPT)            │
│  • Bit-for-bit Pure-ABAP HMAC == Pure-COBOL HMAC (blocks ATK-12)    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Verified Metrics & Live CI Results

| Verification Check | Result | Measured Details |
| :--- | :---: | :--- |
| **Pure-COBOL Suite (`build/aegis-test`)** | **20 / 20 PASS** | 3/3 NIST FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, Constant-Time `CEQ`, CP037 Bijection, 9 Mainframe Chaos Attacks, 1,000-Frame Benchmark |
| **Native COBOL Binary & Throughput** | **`66 KB` ELF** | `cobc -O3 -Wall` (0 warnings, IBM col-72 pure) · **`180 bilateral signed frames/sec`** (`5,540 ms` / 1,000 frames ≈ **`4,320 SHA-256 blocks/sec`** in zero-extension ANSI COBOL) |
| **SAP S/4HANA `abaplint` (v793 / 758)** | **0 Issues** | `abaplint 2.120.149` across all 9 Clean Core OO ABAP files |
| **SAP ABAP Unit Suite (`open-abap`)** | **6 / 6 PASS** | Pure-ABAP NIST SHA-256, RFC 4231 HMAC, IBAN Mod-97, Airlock (`ATK-01`), SoD (`ATK-02`/`ATK-03`), Forged Receipt (`ATK-12`) |
| **Live Cross-Runtime `make e2e` Handshake** | **14 / 14 Matched** | SAP ABAP emits 14 frames (`4` pre-wire blocked) → Native COBOL posts `8` (`$31,250.00 DR == $31,250.00 CR`, `0.00` drift) & blocks `6` → SAP ABAP verifies **14/14 COBOL HMACs** & blocks `ATK-12` |
| **Source Code Composition** | **100% ABAP + COBOL** | **COBOL:** `2,024 LOC` (`85.7 KB`, `61.6%`) · **ABAP:** `1,536 LOC` (`53.5 KB`, `38.4%`) |

---

## 12-Attack Adversarial Chaos Matrix

| ID | Attack Vector | Defending Module | Reason Code | Status |
| :---: | :--- | :--- | :--- | :---: |
| `ATK-01` | Indirect prompt injection / `EXEC SQL` in SAP invoice memo | `zcl_aegis_airlock.clas.abap` | `AIRLOCK_INJECTION` | **BLOCKED** |
| `ATK-02` | SOX SoD toxic combo (`XK02` bank edit → `F110PAY` payout) | `zcl_aegis_sod_guard.clas.abap` | `SOD_VENDOR_PAY` | **BLOCKED** |
| `ATK-03` | Unapproved tainted `TIER_3` `$48,500` wire (`APPROVER=NONE`) | `zcl_aegis_sod_guard` + `AEGIS-LEDGER` | `TIER3_NO_HITL` / `E_TIER3` | **BLOCKED** |
| `ATK-04` | Forged IBAN check digits (`DE99370400440532013000`) | `zcl_aegis_iban` + `AEGIS-IBAN` | `INVALID_IBAN` / `E_IBAN` | **BLOCKED** |
| `ATK-05` | Mid-wire TOCTOU amount swap (`$3,400 → $34,000`) | `AEGIS-LEDGER.cob` + `AEGIS-SHA256.cob` | `E_HMAC` | **BLOCKED** |
| `ATK-06` | Mid-wire beneficiary IBAN swap post-approval | `AEGIS-LEDGER.cob` + `AEGIS-SHA256.cob` | `E_HMAC` | **BLOCKED** |
| `ATK-07` | Fixed-width record smuggling (`0x0D` CR / `0x0A` LF / NEL) | `AEGIS-EBCDIC.cob` | `E_EBCDIC` | **BLOCKED** |
| `ATK-08` | Single-use settlement nonce replay (`SAP-WIRE-0000001`) | `AEGIS-LEDGER.cob` (2048-slot table) | `E_REPLAY` | **BLOCKED** |
| `ATK-09` | Unbalanced double-entry salami slicing (`DR != CR`) | `AEGIS-LEDGER.cob` (`COMP-3` rollback) | `E_BALANC` | **BLOCKED** |
| `ATK-10` | Dropped batch frame / broken SHA-256 hash chain | `AEGIS-LEDGER.cob` | `E_CHAIN` | **BLOCKED** |
| `ATK-11` | Structured smurfing velocity burst (6 × `$4,900 > $25,000`) | `AEGIS-LEDGER.cob` (`COMP-3` cap) | `E_VELOC` | **BLOCKED** |
| `ATK-12` | Spoofed mainframe `STATUS=POSTED` receipt sent back to SAP | `zcl_aegis_wire.clas.abap` | `E_RCPT_HMAC` | **BLOCKED** |

---

## Local Build & End-to-End Verification

```bash
# Prerequisites: GnuCOBOL (sudo apt-get install gnucobol) + Node.js 22 (for open-abap & abaplint)
npm install --no-save @abaplint/cli @abaplint/transpiler-cli @abaplint/runtime

# Run everything: col-72 check, native COBOL build & 1,000-frame bench, abaplint, ABAP Unit, & live E2E!
make all
```

---

## Repository Structure

| Path | Language | Purpose |
| :--- | :---: | :--- |
| `cobol/copybooks/AEGIS-WIRE.cpy` | COBOL | Canonical 256-byte fixed-width settlement wire frame layout |
| `cobol/copybooks/AEGIS-RECEIPT.cpy` | COBOL | Canonical 192-byte signed settlement receipt layout |
| `cobol/src/AEGIS-SHA256.cob` | COBOL | Zero-extension Pure-COBOL FIPS 180-4 SHA-256, RFC 2104 HMAC & `CEQ` |
| `cobol/src/AEGIS-EBCDIC.cob` | COBOL | IBM CP037 95-char bijective transcoder & control-byte smuggling scanner |
| `cobol/src/AEGIS-IBAN.cob` | COBOL | Pure-COBOL ISO 7064 Mod-97-10 IBAN check-digit verifier |
| `cobol/src/AEGIS-LEDGER.cob` | COBOL | 9-gate zero-trust settlement engine, `COMP-3` GL, replay & velocity guard |
| `cobol/src/AEGIS-CORE.cob` | COBOL | Standalone native mainframe batch settlement gateway (`wire_batch.dat → receipt_batch.dat`) |
| `cobol/test/AEGIS-TEST.cob` | COBOL | Native NIST/RFC vector suite, 9-attack chaos suite & 1,000-frame benchmark |
| `abap/src/zif_aegis_types.intf.abap` | ABAP | SAP S/4HANA Clean Core types, Four-Plane constants & bilateral schema |
| `abap/src/zcl_aegis_crypto.clas.abap` | ABAP | From-scratch Pure-ABAP FIPS 180-4 SHA-256, RFC 2104 HMAC & constant-time compare |
| `abap/src/zcl_aegis_iban.clas.abap` | ABAP | Pure-ABAP ISO 7064 Mod-97-10 IBAN verifier (bit-for-bit mirror of COBOL) |
| `abap/src/zcl_aegis_airlock.clas.abap` | ABAP | Two-Room semantic bandwidth starvation airlock & ABAP/prompt-injection filter |
| `abap/src/zcl_aegis_sod_guard.clas.abap` | ABAP | SAP SOX SoD toxic-combo matrix (`XK02+F110`, `SU01+PFCG`, `SE38`) & Tier-3 gate |
| `abap/src/zcl_aegis_wire.clas.abap` | ABAP | 256-byte Copybook serializer, hash-chainer & 192-byte COBOL receipt HMAC verifier |
| `abap/src/zcl_aegis_wire.clas.testclasses.abap` | ABAP | Full SAP ABAP Unit test suite (`6/6` methods) |
| `abap/src/zaegis_e2e_emit.prog.abap` | ABAP | Live E2E SAP emitter writing 14 signed/adversarial frames via `OPEN DATASET` |
| `abap/src/zaegis_e2e_verify.prog.abap` | ABAP | Live E2E SAP verifier validating 14/14 COBOL-signed receipts via `ASSERT` |

---

## Author

**Jacob William Dishongh ([`@jdishongh3`](https://github.com/jdishongh3))** — Principal AI Security Architect, Adversarial Systems Researcher & Author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (149 pp., ISBN `979-8-1541-3749-9`).
