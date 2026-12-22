# Proof-of-Silence™ v1.1.3-r4a FINAL — STATUS

| Field | Value |
|---|---|
| Product | Proof-of-Silence™ (PoS) v1.1.3-r4a FINAL |
| Status | **FROZEN** |
| Status date | 2026-12-22 |
| Link | https://neonai.shop |
| Audit status | adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet |

This file is the single source of truth for v1.1.3-r4a FINAL. The release packages are frozen; further hardening waits for an external audit.

## 1. Artifacts (SHA-256 computed from disk on 2026-12-22)

| Artifact | Size (bytes) | SHA-256 | Visibility |
|---|---:|---|---|
| pos-v1.1.3-r4a-standard-FINAL-8ed97973.zip | 261911 | 8ed979737e8a006103291a7b6dc4a0af5bfce8421281e5ba4e4c33b0f380b5bd | Licensed (Standard) |
| pos-v1.1.3-r4a-commercial-FINAL-d9d9eaeb.zip | 262629 | d9d9eaeb020dba35ea9c376437f9cfed37fb6215b5e35dba069fa6330e0e612c | Licensed (Commercial) |
| pos_connect-0.1.9-py3-none-any.whl (PyPI `pos-connect` 0.1.9, Apache-2.0) | 58664 | c8863bfec792a37fa1623f21f16c3948195b16111cf4e260b01d39d89179c8c1 | Public |
| POS_ASUS_FINAL_EVIDENCE.zip (original) | 24182 | 97d95bde194e5913e66b660c0dc7eddb2607424b1cab39c8000966188c4841f6 | Private (OTS-anchored) |
| POS_ASUS_FINAL_EVIDENCE_PUBLIC_ANONYMIZED.zip (anonymized copy) | 24203 | 7e402bf9a7d6e38f3c4ef8df8e361f902eb6f15f8c75ce39043d8fdf3e60c013 | Public |
| MANIFEST_ASUS_QA_630_20261222.json | 2076 | aac35158f4db097df297f0de899bb562def251641f28da286ae23530ebd0e777 | Public |
| HGI_POS_ASUS_FINAL_QA_VERIFICATION_20261222.md | 3146 | 2346cacf669cd58f5398b2acd2543adad6e2515a2cea2677e7e51c264f6be5bc | Public |
| HGI_WEDDING_LAB_COMPLETE_EVIDENCE_PACK_20261222_FULL.zip | 50090 | fc950d1d5bbea6608066fa3e76dc874a1f54b6c07a8da4441776449c87142a35 | Evidence pack |

The anonymized copy differs from the original only in 3 string replacements in the JUnit XML files (Windows user path and `hostname` attribute). The two `.log` files are byte-identical to the original. Because its bytes differ, the anonymized ZIP is not covered by the OTS proof of the original; the original stays the anchored reference.

## 2. Test results (ASUS, Windows 11, fresh isolated directory)

Windows 11: 630 passed with POS_CONNECT_REPO set to pos-connect 0.1.9; without it, 629 passed and 1 skipped (RT05). The pass criterion is 0 failed.

| Run | JUnit file | tests | passed | skipped | failed | errors | time (s) |
|---|---|---:|---:|---:|---:|---:|---:|
| without POS_CONNECT_REPO | pytest.xml | 630 | 629 | 1 (`test_rt05_pos_connect_0_1_9_real_integration`) | 0 | 0 | 137.652 |
| with POS_CONNECT_REPO = pos-connect 0.1.9 | pytest_FULL.xml | 630 | 630 | 0 | 0 | 0 | 174.371 |

## 3. Bitcoin anchoring (OpenTimestamps)

Each 80-byte block header was fetched from mempool.space and blockstream.info; headers matched across both sources, double-SHA256 of the header equals the block hash, and the merkle root in the header equals the merkle root in the `.ots` attestation.

| Height | Time (UTC) | Block hash | Merkle root | Anchors |
|---|---|---|---|---|
| 981148 | 2026-12-22 08:45:20 | 0000000000000000000149272081ebdf1cfa87d74fc87c239035beae04617b00 | ffd5907d5e5c515164cf0e5c88353018bcd83f5bb56fe56ddd03ea524c596ec2 | Wedding Lab evidence |
| 981150 | 2026-12-22 09:09:33 | 000000000000000000013cbc2b3b1b2658bbbfb6ca1c74c9ca417d0a7bf7c763 | 34fb3b5155c390d6e57dddf94624c956dfd56a1c71eb0575f121968d21a4f064 | Wedding Lab evidence |
| 981173 | 2026-12-22 12:41:26 | 0000000000000000000186eaf493ff498f0823ccb5359692a1a8ab6a0cf12d16 | 991554241d50e65a950aa1aa70cab39401921e70c0a9f4812274ba3a5e7d0e86 | ASUS QA 630/630 (3 files) |
| 981174 | 2026-12-22 12:42:29 | 00000000000000000000145f7752a1b2aa1cf2dedebf86e35ba8c6c1e30c341d | 24a49621cf4fd6a603a708be17197745682e098e65ca91e42e65ce0a4620bf62 | ASUS QA 630/630 (3 files) |

ASUS QA anchored files (each attested in both 981173 and 981174, per `BTC_BLOCK_HEADERS_CHECK_ASUS_QA_20261222.json`, checked 2026-12-22T13:45:47Z, `overall_ok: true`): `POS_ASUS_FINAL_EVIDENCE.zip`, `MANIFEST_ASUS_QA_630_20261222.json`, `HGI_POS_ASUS_FINAL_QA_VERIFICATION_20261222.md`.

## 4. Known Open Items / Limitations

| # | Item | State |
|---|---|---|
| a | Audit status | adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet |
| b | OS-level non-bypassability | Not enforced by a Python library alone. Requires an OS / container / egress boundary in a reference deployment. Not yet demonstrated. |
| c | Wedding Lab manifest keys | Historical Wedding Lab manifest key addendum is pending as a separate OTS-anchored addendum file. The anchored manifest is not mutated. |
