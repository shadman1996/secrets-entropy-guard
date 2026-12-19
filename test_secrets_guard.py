import json
import tempfile
import unittest
from pathlib import Path

import secrets_guard as sg


class TestSecretsEntropyGuard(unittest.TestCase):
    def test_detects_aws_and_redacts_raw_value(self):
        # Synthetic documentation-style AWS key format
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        # Use a non-placeholder synthetic key to verify signature matching
        synth = "AKIA" + "Q9X2M7K4R8T5V3W1"
        findings = sg.scan_text(f"aws_key = '{synth}'\n", file_label="app.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "AWS_ACCESS_KEY")
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertNotIn(synth, findings[0].match_preview)
        self.assertEqual(sg.scan_text(f"aws_key = '{fake_aws}'\n"), [])

    def test_detects_github_and_high_entropy_assignment(self):
        gh_tok = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
        rand_val = "Zx9$kL2#mP7@qR4!wT8&vN6"
        txt = f'TOKEN = "{gh_tok}"\napi_secret = "{rand_val}"\n'
        findings = sg.scan_text(txt, file_label="cfg.py")
        ids = {f.rule_id for f in findings}
        self.assertIn("GITHUB_TOKEN", ids)
        self.assertIn("HIGH_ENTROPY_ASSIGNMENT", ids)

    def test_allow_marker_and_placeholder_skip(self):
        synth = "AKIA" + "Q9X2M7K4R8T5V3W1"
        txt = (
            f"key = '{synth}'  # seg:allow\n"
            "api_key = 'your_api_key_placeholder_value'\n"
        )
        self.assertEqual(sg.scan_text(txt), [])

    def test_cli_sarif_and_fail_gate(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "leak.py"
            synth = "AKIA" + "Q9X2M7K4R8T5V3W1"
            p.write_text(f"KEY = '{synth}'\n", encoding="utf-8")
            rc = sg.main([str(p), "--format", "sarif", "--fail-on", "high"])
            self.assertEqual(rc, 1)

    def test_markdown_and_sarif_helpers(self):
        findings = sg.scan_text("-----BEGIN RSA PRIVATE KEY-----\n", file_label="id_rsa")
        self.assertIn("PRIVATE_KEY_HEADER", sg.to_markdown(findings))
        sarif = sg.to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
