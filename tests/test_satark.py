"""End-to-end tests for Satark backend, ML classifier, and live HTTP server."""

import json
import subprocess
import sys
import time
import unittest
import urllib.request

from backend.app import AnalyzeRequest, analyze_endpoint, history_endpoint, model_info_endpoint, presets_endpoint, tips_endpoint
from backend.database import clear_reports
from backend.train_model import train_and_save_models


class SatarkUnitAndApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        train_and_save_models()
        clear_reports()

    @classmethod
    def tearDownClass(cls) -> None:
        clear_reports()

    def test_dangerous_kyc_scam(self) -> None:
        data = analyze_endpoint(
            AnalyzeRequest(
                text="URGENT: Your SBI YONO account will be blocked in 24 hours. Update KYC at http://sbi-kyc-update.xyz/verify",
                source="test",
            )
        )
        self.assertEqual(data["risk_level"], "Dangerous")
        self.assertGreaterEqual(data["risk_score"], 65)
        self.assertTrue(any(r.get("hi") for r in data["reasons"]))

    def test_suspicious_shortener_and_ip_link(self) -> None:
        res_ip = analyze_endpoint(AnalyzeRequest(text="http://192.168.1.45/login", source="test"))
        self.assertIn(res_ip["risk_level"], {"Suspicious", "Dangerous"})

        res_short = analyze_endpoint(AnalyzeRequest(text="https://bit.ly/claim-reward-now", source="test"))
        self.assertIn(res_short["risk_level"], {"Suspicious", "Dangerous"})

    def test_safe_official_link(self) -> None:
        data = analyze_endpoint(AnalyzeRequest(text="https://www.amazon.in/gp/css/order-history", source="test"))
        self.assertEqual(data["risk_level"], "Safe")
        self.assertLess(data["risk_score"], 30)

    def test_brand_link_mismatch_and_unicode_homoglyph(self) -> None:
        mismatch = analyze_endpoint(
            AnalyzeRequest(
                text="Dear SBI customer, please verify your profile at https://verify-portal-now.com",
                source="test",
            )
        )
        self.assertIn(mismatch["risk_level"], {"Suspicious", "Dangerous"})
        self.assertTrue(any(r["code"] == "brand_link_mismatch" for r in mismatch["reasons"]))

        homoglyph = analyze_endpoint(
            AnalyzeRequest(text="https://аmazon.in/login", source="test")  # Cyrillic 'а'
        )
        self.assertIn(homoglyph["risk_level"], {"Suspicious", "Dangerous"})
        self.assertTrue(any(r["code"] == "unicode_homoglyph" for r in homoglyph["reasons"]))

    def test_history_presets_tips_and_model_info(self) -> None:
        hist = history_endpoint(limit=25, risk_level=None)
        self.assertGreaterEqual(hist["stats"]["total"], 1)

        info = model_info_endpoint()
        self.assertIn("text_classifier", info)
        self.assertIn("url_classifier", info)
        self.assertGreaterEqual(len(presets_endpoint()), 5)
        self.assertGreaterEqual(len(tips_endpoint()), 4)

    def test_live_http_server_roundtrip(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.app:app", "--host", "127.0.0.1", "--port", "8765"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = False
            for _ in range(25):
                try:
                    with urllib.request.urlopen("http://127.0.0.1:8765/api/health", timeout=1) as resp:
                        if resp.status == 200:
                            ready = True
                            break
                except Exception:
                    time.sleep(0.25)
            self.assertTrue(ready, "Uvicorn test server failed to start")

            with urllib.request.urlopen("http://127.0.0.1:8765/", timeout=2) as home_resp:
                html = home_resp.read().decode("utf-8")
                self.assertEqual(home_resp.status, 200)
                self.assertIn("Satark", html)

            req = urllib.request.Request(
                "http://127.0.0.1:8765/api/analyze",
                data=json.dumps({"text": "India Post: pay Rs 25 redelivery fee at http://indiapost-track.click"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2) as api_resp:
                body = json.loads(api_resp.read().decode("utf-8"))
                self.assertEqual(body["risk_level"], "Dangerous")
                self.assertGreaterEqual(body["risk_score"], 65)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
