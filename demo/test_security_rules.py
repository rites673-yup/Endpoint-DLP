"""Offline checks using supplied parent IDs, not a Wazuh event decoder."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
rules = {}
for filename in ("dlp_security_rules.xml", "dlp_clipboard_rules.xml"):
    for rule in ET.parse(root / "manager" / filename).getroot().findall("rule"):
        rid = rule.get("id")
        if rid in rules:
            raise ValueError("Duplicate rule " + rid)
        rules[rid] = rule


def matches(rid, parent, **fields):
    rule = rules[rid]
    return rule.findtext("if_sid") == str(parent) and all(
        re.search(field.text, fields.get(field.get("name").split(".")[-1], ""))
        for field in rule.findall("field")
    )


class SecurityChecks(unittest.TestCase):
    def test_task(self):
        self.assertTrue(matches("110105", 67014, eventID="106"))
        self.assertFalse(matches("110105", 67014, eventID="141"))

    def test_defender(self):
        for path in (r"Defender\Exclusions\Paths\Demo", r"Defender\\Exclusions\\Paths\\Demo"):
            self.assertTrue(matches("110106", 62154, message=path))
            self.assertFalse(matches("110106", 63607, message=path))
        self.assertFalse(matches("110106", 62154, message="Routine update"))

    def test_clipboard(self):
        self.assertTrue(matches("110107", 60600, eventID="7001", providerName="DLP-Clipboard"))
        self.assertFalse(matches("110107", 60600, eventID="7001", providerName="Other"))
        self.assertFalse(matches("110107", 60600, eventID="7002", providerName="DLP-Clipboard"))


if __name__ == "__main__":
    unittest.main()
