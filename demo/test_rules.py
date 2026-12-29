"""Offline check of the subset of PCRE2 patterns compatible with Python re."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET
base = Path(__file__).resolve().parents[1]
ET.parse(base / "windows/sysmon.xml")
rules = ET.parse(base / "manager/dlp_rules.xml").getroot()
assert len(set(r.get("id") for r in rules)) == len(rules) == 4

def match(parent, **data):
    return [int(r.get("id")) for r in rules
            if r.findtext("if_sid") == str(parent)
            and all(re.search(f.text, data.get(f.get("name").split(".")[-1], ""))
                    for f in r.findall("field"))]

curl = r"C:\Windows\System32\curl.exe"
cases = [
    (61613, dict(targetFilename=r"E:\DLP-Export\payroll.XLSX"), [110101]),
    (61613, dict(targetFilename=r"C:\DLP-Export\dummy-1.csv"), [110101]),
    (61613, dict(targetFilename=r"E:\DLP-Export\manual.txt"), []),
    (61613, dict(targetFilename=r"E:\Normal\secret.zip"), []),
    (61603, dict(image=curl), [110102]),
    (61603, dict(image=r"C:\othercurl.exe"), []),
    (61605, dict(image=curl, initiated="true"), [110103]),
    (61605, dict(image=curl, initiated="false"), []),
    (61613, dict(targetFilename=r"C:\Users\Demo\AppData\Roaming\DLP-Lab\empty.exe"), [110104]),
    (61613, dict(targetFilename=r"C:\Users\Demo\AppData\Roaming\DLP-Lab\empty.exe.txt"), []),
]
for parent, data, expected in cases:
    result = match(parent, **data)
    assert result == expected, (data, result, expected)
    print("PASS", result or "no match", data)
print(len(cases), "checks passed. Wazuh decoding and live delivery require lab testing.")
