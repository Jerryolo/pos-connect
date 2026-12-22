# Proof-of-Silence™ v1.1.3-r4a FINAL — VERIFY (about 5 minutes)

Reference values: STATUS.md and SHA256SUMS.txt. Audit status: adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet

## 1. SHA-256 of packages / public copy

PowerShell:
```powershell
Get-FileHash .\POS_ASUS_FINAL_EVIDENCE_PUBLIC_ANONYMIZED.zip, .\pos-v1.1.3-r4a-standard-FINAL-8ed97973.zip -Algorithm SHA256
```
Bash:
```bash
sha256sum -c SHA256SUMS.txt
```
Expected public copy: `7e402bf9a7d6e38f3c4ef8df8e361f902eb6f15f8c75ce39043d8fdf3e60c013`.

## 2. Test run (licensed package, inside the unpacked engine directory)

PowerShell:
```powershell
python -m pytest -q --junitxml=pytest.xml                      # expect: 629 passed, 1 skipped (RT05)
$env:POS_CONNECT_REPO="C:\path\to\pos-connect-0.1.9"; python -m pytest -q --junitxml=pytest_FULL.xml   # expect: 630 passed
```
Bash:
```bash
python3 -m pytest -q --junitxml=pytest.xml
POS_CONNECT_REPO=/path/to/pos-connect-0.1.9 python3 -m pytest -q --junitxml=pytest_FULL.xml
```
Pass criterion: 0 failed.

## 3. Public QA archive: integrity and structure

```bash
python3 - <<'PY'
import zipfile, xml.etree.ElementTree as ET
z = zipfile.ZipFile("POS_ASUS_FINAL_EVIDENCE_PUBLIC_ANONYMIZED.zip"); assert z.testzip() is None
print(z.namelist())  # pytest.xml, ASUS_TEST.log, pytest_FULL.xml, ASUS_TEST_FULL.log
for n in ("pytest.xml", "pytest_FULL.xml"):
    r = ET.fromstring(z.read(n)); s = r if r.tag == "testsuite" else r.find("testsuite")
    t, sk, f, e = (int(s.get(k, 0)) for k in ("tests", "skipped", "failures", "errors"))
    print(n, "passed", t - sk - f - e, "skipped", sk, "failed", f, "errors", e)
PY
```
Expected: pytest.xml 629/1/0/0, pytest_FULL.xml 630/0/0/0.

## 4. OpenTimestamps and Bitcoin block header

```bash
ots info POS_ASUS_FINAL_EVIDENCE.zip.ots      # shows BitcoinBlockHeaderAttestation(981173 / 981174)
python3 - <<'PY'
import hashlib, urllib.request
H = 981173
for api in ("https://mempool.space/api", "https://blockstream.info/api"):
    bh = urllib.request.urlopen(f"{api}/block-height/{H}").read().decode()
    hdr = bytes.fromhex(urllib.request.urlopen(f"{api}/block/{bh}/header").read().decode())
    assert len(hdr) == 80
    calc = hashlib.sha256(hashlib.sha256(hdr).digest()).digest()[::-1].hex()
    print(api, calc == bh, "merkle_root", hdr[36:68][::-1].hex())
PY
```
Expected for 981173: block hash `0000000000000000000186eaf493ff498f0823ccb5359692a1a8ab6a0cf12d16`, merkle root `991554241d50e65a950aa1aa70cab39401921e70c0a9f4812274ba3a5e7d0e86` (must equal the root shown by `ots info`). Repeat with 981174, 981148, 981150.
Note: the .ots proofs cover the original private evidence ZIP, not the anonymized copy.

## 5. Wording and personal-data scan of the public package

```bash
python3 - <<'PY'
import re, zipfile, glob
W = ["compl" + "iant", "certi" + "fied", "tamper" + "-proof", "guaran" + "tee", "10" + "0%", "ut" + "m_"]
bad = "(?i)(" + "|".join(re.escape(w) for w in W) + ")"
pii = r"(?i)([a-z]:\\+users\\+|hostname=\"(?!&lt;HOST&gt;)|[\w.+-]+@[\w-]+\.[\w.]+|PRIVATE KEY)"
for n, d in [(n, zipfile.ZipFile("POS_ASUS_FINAL_EVIDENCE_PUBLIC_ANONYMIZED.zip").read(n)) for n in zipfile.ZipFile("POS_ASUS_FINAL_EVIDENCE_PUBLIC_ANONYMIZED.zip").namelist()] + [(f, open(f, "rb").read()) for f in glob.glob("*.md")]:
    s = d.decode("utf-16") if d[:2] == b"\xff\xfe" else d.decode("utf-8", "replace")
    s = re.sub(r"\[\s*\d+%\]", "", s)  # drop pytest progress markers such as [ 11%]
    print(n, "wording hits", len(re.findall(bad, s)), "pii hits", len(re.findall(pii, s)))
PY
```
Expected: 0 hits everywhere.
