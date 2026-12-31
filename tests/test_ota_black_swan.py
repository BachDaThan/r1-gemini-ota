#!/usr/bin/env python3
"""Hidden Edge-Case Suite — Root-Cause HLS Immunity + 4 Black Swans.

Pure Python 3 stdlib, zero external dependencies, deterministic (<1s per run).
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import ota_immortal_engine as eng  # noqa: E402


class SandboxMixin:
    """Isolated copy of the OTA artifacts for destructive edge-case tests."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="r1-ota-test-")
        self.root = Path(self.tmp.name)
        for name in (eng.CONFIG_NAME, eng.BACKUP_NAME, eng.SHA3_NAME, eng.REPORT_NAME):
            src = ROOT / name
            if src.is_file():
                shutil.copy2(src, self.root / name)
        self.cfg = json.loads((ROOT / eng.CONFIG_NAME).read_text(encoding="utf-8"))
        self.backup_bytes = (ROOT / eng.BACKUP_NAME).read_bytes()
        self.report = json.loads((ROOT / eng.REPORT_NAME).read_text(encoding="utf-8"))
        self.snapshot = eng.load_snapshot_clients(
            (ROOT / "scripts" / "data" / "ytdlp_clients_snapshot.json").read_text(encoding="utf-8")
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_engine(self, *args: str) -> tuple[int, str, str]:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ota_immortal_engine.py"),
             "--root", str(self.root), *args],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def write_cfg(self, cfg: dict) -> None:
        eng.write_atomic(self.root / eng.CONFIG_NAME, eng.canonical_json(cfg))


class TestSchemaAndHLSInvariants(SandboxMixin, unittest.TestCase):
    def test_schema_strict_and_sha3(self) -> None:
        self.assertEqual(eng.validate_schema(self.cfg), [])
        self.assertEqual(eng.check_hls_invariants(self.cfg), [])
        canonical = eng.canonical_json(self.cfg).encode("utf-8")
        recorded = (self.root / eng.SHA3_NAME).read_text().strip()
        self.assertEqual(recorded, eng.sha3_hex(canonical))
        self.assertEqual(eng.security_shield(canonical.decode("utf-8"))[1], [])

    def test_five_worldline_priority_and_hls_flags(self) -> None:
        self.assertEqual(
            [c["client_name"] for c in self.cfg["clients"]], list(eng.CLIENT_ORDER)
        )
        by_name = {c["client_name"]: c for c in self.cfg["clients"]}
        self.assertEqual(by_name["VISIONOS"]["client_num"], "101")
        self.assertEqual(by_name["VISIONOS"]["device_model"], "RealityDevice14,1")
        self.assertIs(by_name["VISIONOS"]["needs_visitor_data"], True)
        self.assertEqual(by_name["WEB_SAFARI"]["client_num"], "1")
        self.assertIn("Safari/", by_name["WEB_SAFARI"]["user_agent"])
        self.assertIn("AppleWebKit/", by_name["WEB_SAFARI"]["user_agent"])
        self.assertEqual(by_name["IOS"]["client_num"], "5")
        self.assertEqual(by_name["IOS"]["device_model"], "iPhone16,2")
        self.assertEqual(by_name["ANDROID_VR"]["client_num"], "28")
        self.assertEqual(by_name["ANDROID_VR"]["device_model"], "Quest 3")
        self.assertIs(by_name["ANDROID_VR"]["needs_visitor_data"], True)
        self.assertTrue(all(c["prefer_hls"] is True for c in self.cfg["clients"]))
        self.assertEqual(
            by_name["MUTATION_EXPLORER"]["client_version"],
            eng.bump_minor(by_name["IOS"]["client_version"], 1),
        )
        self.assertEqual(self.cfg["fallback_piped"], [])

    def test_enforce_hls_invariants_repairs_regression(self) -> None:
        regressed = copy.deepcopy(self.cfg)
        regressed["clients"].reverse()
        regressed["clients"][0]["prefer_hls"] = False
        del regressed["clients"][2]["prefer_hls"]
        vision = next(c for c in regressed["clients"] if c["client_name"] == "VISIONOS")
        vision["needs_visitor_data"] = False
        self.assertTrue(eng.check_hls_invariants(regressed))
        fixed = eng.enforce_hls_invariants(regressed)
        self.assertEqual([c["client_name"] for c in fixed["clients"]], list(eng.CLIENT_ORDER))
        self.assertTrue(all(c["prefer_hls"] is True for c in fixed["clients"]))
        self.assertIs(fixed["clients"][0]["needs_visitor_data"], True)
        self.assertEqual(eng.check_hls_invariants(fixed), [])
        self.assertEqual(eng.validate_schema(fixed), [])

    def test_validate_schema_fail_closed_on_hls_regression(self) -> None:
        flipped = copy.deepcopy(self.cfg)
        flipped["clients"][3]["prefer_hls"] = False
        self.assertTrue(eng.check_hls_invariants(flipped))
        self.assertTrue(eng.validate_schema(flipped))
        swapped = copy.deepcopy(self.cfg)
        swapped["clients"][0], swapped["clients"][1] = (
            swapped["clients"][1], swapped["clients"][0]
        )
        self.assertTrue(eng.check_hls_invariants(swapped))
        self.assertTrue(eng.validate_schema(swapped))
        no_safari = copy.deepcopy(self.cfg)
        no_safari["clients"] = [c for c in no_safari["clients"] if c["client_name"] != "WEB_SAFARI"]
        self.assertTrue(eng.validate_schema(no_safari))

    def test_version_format(self) -> None:
        self.assertRegex(self.cfg["version"], r"^\d{4}\.\d{2}\.\d{2}-[1-9]\d*$")
        self.assertRegex(self.cfg["updated_at"], r"^\d{4}-\d{2}-\d{2}$")

    def test_verify_only_passes_and_is_read_only(self) -> None:
        before = (self.root / eng.CONFIG_NAME).read_bytes()
        code, out, _ = self.run_engine("--verify-only", "--strict")
        self.assertEqual(code, 0, out)
        self.assertEqual((self.root / eng.CONFIG_NAME).read_bytes(), before)
        self.assertIn("PASS", out)


class TestBlackSwan1HlsFlagRegression(SandboxMixin, unittest.TestCase):
    def test_yt_dlp_prefer_hls_false_cannot_disable_hls(self) -> None:
        poisoned = copy.deepcopy(self.snapshot)
        for entry in poisoned.values():
            entry["prefer_hls"] = False
        legacy = copy.deepcopy(self.cfg)
        legacy["clients"].reverse()
        for client in legacy["clients"]:
            client["prefer_hls"] = False
        candidate = eng.build_config(poisoned, legacy, "2026-12-31")
        self.assertEqual(
            [c["client_name"] for c in candidate["clients"]], list(eng.CLIENT_ORDER)
        )
        self.assertTrue(all(c["prefer_hls"] is True for c in candidate["clients"]))
        self.assertEqual(eng.check_hls_invariants(candidate), [])
        self.assertEqual(eng.validate_schema(candidate), [])

    def test_missing_upstream_prefer_hls_field_still_locks_hls(self) -> None:
        stripped = copy.deepcopy(self.snapshot)
        for entry in stripped.values():
            entry.pop("prefer_hls", None)
        candidate = eng.build_config(stripped, None, "2026-12-31")
        self.assertTrue(all(c["prefer_hls"] is True for c in candidate["clients"]))
        self.assertEqual(eng.validate_schema(candidate), [])

    def test_invariant_gate_blocks_corrupt_sync_and_preserves_config(self) -> None:
        regressed = copy.deepcopy(self.cfg)
        regressed["clients"][1]["prefer_hls"] = False
        self.write_cfg(regressed)
        # Strict verification must reject before any PR/merge can happen.
        code, _, err = self.run_engine("--verify-only", "--strict")
        self.assertEqual(code, 1)
        self.assertIn("prefer_hls", err)


class TestBlackSwan2DatacenterBlock(SandboxMixin, unittest.TestCase):
    def test_datacenter_block_is_zero_loss_and_preserves_clients(self) -> None:
        for status, body in (
            (403, "Sign in to confirm you're not a bot"),
            (429, "Too many requests, LOGIN_REQUIRED"),
            (200, '{"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"not a bot"}}'),
        ):
            result = eng.classify_player_response(status, body)
            self.assertEqual(result["classification"], "DATACENTER_IP_BLOCKED")
            self.assertEqual(result["loss"], 0.0)
            self.assertEqual(result["action"], "PRESERVE_CLIENTS")

    def test_client_rejected_is_unit_loss(self) -> None:
        for status, body in (
            (400, '{"playabilityStatus":{"status":"UNPLAYABLE","reason":"Invalid client version"}}'),
            (400, "INVALID_CLIENT"),
        ):
            result = eng.classify_player_response(status, body)
            self.assertEqual(result["classification"], "CLIENT_REJECTED")
            self.assertEqual(result["loss"], 1.0)
            self.assertEqual(result["action"], "MUTATE_MINOR")

    def test_datacenter_block_keeps_hls_invariants_and_crc_clean(self) -> None:
        before = copy.deepcopy(self.cfg["clients"])
        probe = eng.classify_player_response(403, "not a bot")
        self.assertEqual(probe["loss"], 0.0)
        code, _, err = self.run_engine("--offline", "--no-probe")
        self.assertEqual(code, 0, err)
        after = json.loads((self.root / eng.CONFIG_NAME).read_text())["clients"]
        self.assertEqual(after, before)
        self.assertEqual(eng.check_hls_invariants({"clients": after}), [])
        crc = eng.conformal_risk([probe] * 6)
        self.assertLessEqual(crc["R_hat_CRC"], 0.30)
        self.assertTrue(crc["gate_pass"])


class TestBlackSwan3YtdlpSyntaxAndCorruptConfig(SandboxMixin, unittest.TestCase):
    def test_ast_parser_on_real_source(self) -> None:
        src = (ROOT / "scripts" / "data" / "ytdlp_clients_snapshot.json").read_text()
        self.assertEqual(eng.load_snapshot_clients(src)["web_safari"]["num"], "1")

    def test_regex_fallback_when_python_syntax_changed(self) -> None:
        # Deliberately invalid Python: yt-dlp switched to a non-Python DSL,
        # but the familiar key/value client blocks are still readable.
        broken = """
INNERTUBE_CLIENTS :: @decorator {
    'visionos': {
        'INNERTUBE_CONTEXT': {
            'client': {
                'clientName': 'VISIONOS',
                'clientVersion': '1.03',
                'deviceMake': 'Apple',
                'deviceModel': 'RealityDevice17,1',
                'userAgent': 'Mozilla/5.0 (Macintosh; visionOS)',
                'osName': 'visionOS',
                'osVersion': '26.5.23O471',
            },
        },
        'INNERTUBE_CONTEXT_CLIENT_NAME': 101,
    },
    'web_safari': {
        'INNERTUBE_CONTEXT': {
            'client': {
                'clientName': 'WEB',
                'clientVersion': '2.20260709.00.00',
                'userAgent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_7_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15,gzip(gfe)',
            },
        },
        'INNERTUBE_CONTEXT_CLIENT_NAME': 1,
    },
    'ios': {
        'INNERTUBE_CONTEXT': {
            'client': {
                'clientName': 'IOS',
                'clientVersion': '21.27.4',
                'deviceMake': 'Apple',
                'deviceModel': 'iPhone16,2',
                'userAgent': 'com.google.ios.youtube/21.27.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)',
                'osName': 'iPhone',
                'osVersion': '18.3.2.22D82',
            },
        },
        'INNERTUBE_CONTEXT_CLIENT_NAME': 5,
    },
    'android_vr': {
        'INNERTUBE_CONTEXT': {
            'client': {
                'clientName': 'ANDROID_VR',
                'clientVersion': '1.65.11',
                'deviceMake': 'Oculus',
                'deviceModel': 'Quest 3',
                'userAgent': 'com.google.android.apps.youtube.vr.oculus/1.65.11 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip',
                'osName': 'Android',
                'osVersion': '12L',
            },
        },
        'INNERTUBE_CONTEXT_CLIENT_NAME': 28,
    },
}
"""
        extracted, mode = eng.extract_ytdlp_clients(broken)
        self.assertEqual(mode, "REGEX_FALLBACK")
        self.assertEqual(extracted["web_safari"]["client_version"], "2.20260709.00.00")
        self.assertEqual(extracted["ios"]["client_version"], "21.27.4")
        self.assertEqual(extracted["android_vr"]["client_version"], "1.65.11")

    def test_unparseable_source_exits_2_and_keeps_config(self) -> None:
        bad = self.root / "corrupt_ytdlp_base.txt"
        bad.write_text("<<< NOT PYTHON, NOT CLIENT BLOCKS >>>\n", encoding="utf-8")
        before = (self.root / eng.CONFIG_NAME).read_bytes()
        code, _, err = self.run_engine("--source", str(bad))
        self.assertEqual(code, 2, err)
        self.assertEqual((self.root / eng.CONFIG_NAME).read_bytes(), before)

    def test_corrupt_json_auto_restores_last_good(self) -> None:
        (self.root / eng.CONFIG_NAME).write_text("{ broken json", encoding="utf-8")
        (self.root / eng.SHA3_NAME).write_text("deadbeef\n", encoding="utf-8")
        code, _, err = self.run_engine("--offline", "--no-probe")
        self.assertEqual(code, 0, err)
        self.assertEqual((self.root / eng.CONFIG_NAME).read_bytes(), self.backup_bytes)
        self.assertEqual(
            (self.root / eng.SHA3_NAME).read_text().strip(),
            eng.sha3_hex(self.backup_bytes),
        )
        report = json.loads((self.root / eng.REPORT_NAME).read_text())
        self.assertTrue(report["restored_from_backup"])
        self.assertEqual(report["hard_failures"], 0)
        self.assertEqual(report["hls_invariants"], "LOCKED")

    def test_hash_tamper_heals_from_backup(self) -> None:
        (self.root / eng.SHA3_NAME).write_text("0" * 64 + "\n", encoding="utf-8")
        code, _, err = self.run_engine("--offline", "--no-probe")
        self.assertEqual(code, 0, err)
        report = json.loads((self.root / eng.REPORT_NAME).read_text())
        self.assertTrue(report["healed_hash_mismatch"])

    def test_corrupt_config_and_missing_backup_fail_closed(self) -> None:
        (self.root / eng.CONFIG_NAME).write_text("{ broken", encoding="utf-8")
        (self.root / eng.BACKUP_NAME).unlink()
        code, _, err = self.run_engine("--offline", "--no-probe")
        self.assertEqual(code, 1)
        self.assertIn("FAIL-CLOSED", err)
        self.assertEqual((self.root / eng.CONFIG_NAME).read_text(), "{ broken")


class TestBlackSwan4Sha3AndSecurityShield(SandboxMixin, unittest.TestCase):
    def test_blocks_api_key_token_xss_and_internal_ip(self) -> None:
        payloads = [
            ("API_KEY", "AIza" + "Q" * 35),
            ("TOKEN", "ghp_" + "a" * 36),
            ("XSS", "<script>alert(1)</script>"),
            ("INTERNAL_IP", "10.0.0.17"),
            ("INTERNAL_IP", "127.0.0.1"),
            ("INTERNAL_IP", "192.168.1.9"),
        ]
        for expected_kind, payload in payloads:
            sanitized, findings = eng.security_shield(payload)
            self.assertTrue(findings, payload)
            self.assertEqual(findings[0]["kind"], expected_kind)
            if expected_kind in ("API_KEY", "TOKEN"):
                self.assertEqual(sanitized, "[REDACTED]")

    def test_sha3_mismatch_is_rejected_by_verify_gate(self) -> None:
        (self.root / eng.SHA3_NAME).write_text("f" * 64 + "\n", encoding="utf-8")
        with self.assertRaises(eng.HardFailure):
            eng.verify_artifacts(self.root)

    def test_shield_blocks_injected_candidate_config(self) -> None:
        poisoned = copy.deepcopy(self.cfg)
        poisoned["clients"][1]["user_agent"] += " <script>alert(1)</script>"
        eng.write_atomic(self.root / eng.CONFIG_NAME, eng.canonical_json(poisoned))
        code, _, err = self.run_engine("--offline", "--no-probe")
        self.assertEqual(code, 1, err)
        self.assertIn("FAIL-CLOSED", err)

    def test_audit_report_and_config_have_no_forbidden_patterns(self) -> None:
        for name in (
            eng.CONFIG_NAME,
            eng.BACKUP_NAME,
            eng.REPORT_NAME,
            eng.SHA3_NAME,
        ):
            text = (ROOT / name).read_text(encoding="utf-8")
            _, findings = eng.security_shield(text)
            self.assertEqual(findings, [], f"{name} contains {findings}")


class TestConformalRiskAndMutation(SandboxMixin, unittest.TestCase):
    def test_crc_gate_accepts_clean_and_rejects_client_rejection(self) -> None:
        clean = [{"classification": "DATACENTER_IP_BLOCKED", "loss": 0.0} for _ in range(6)]
        crc = eng.conformal_risk(clean)
        self.assertEqual(crc["hard_failures"], 0)
        self.assertLessEqual(crc["R_hat_CRC"], 0.30)
        self.assertTrue(crc["gate_pass"])
        bad = clean[:3] + [{"classification": "CLIENT_REJECTED", "loss": 1.0}]
        crc_bad = eng.conformal_risk(bad)
        self.assertGreater(crc_bad["R_hat_CRC"], 0.30)
        self.assertFalse(crc_bad["gate_pass"])

    def test_mutation_explorer_increments_minor_on_rejection(self) -> None:
        base = eng.build_config(self.snapshot, None, "2026-12-31")
        mutated = eng.build_config(self.snapshot, base, "2026-12-31", mutation_boost=1)
        by_name = lambda cfg: {c["client_name"]: c for c in cfg["clients"]}
        self.assertEqual(
            by_name(mutated)["MUTATION_EXPLORER"]["client_version"],
            eng.bump_minor(by_name(base)["MUTATION_EXPLORER"]["client_version"], 1),
        )
        self.assertEqual(eng.validate_schema(mutated), [])
        self.assertIn(
            by_name(mutated)["MUTATION_EXPLORER"]["client_version"],
            by_name(mutated)["MUTATION_EXPLORER"]["user_agent"],
        )
        self.assertTrue(all(c["prefer_hls"] is True for c in mutated["clients"]))

    def test_upstream_minor_bump_propagates_to_explorer(self) -> None:
        prev = eng.build_config(self.snapshot, None, "2026-12-31")
        self.snapshot["ios"]["clientVersion"] = "21.27.4"
        self.snapshot["ios"]["userAgent"] = self.snapshot["ios"]["userAgent"].replace(
            "21.26.4", "21.27.4"
        )
        updated = eng.build_config(self.snapshot, prev, "2026-12-31")
        by_name = {c["client_name"]: c for c in updated["clients"]}
        self.assertEqual(by_name["IOS"]["client_version"], "21.27.4")
        self.assertEqual(by_name["MUTATION_EXPLORER"]["client_version"], "21.28.4")
        self.assertEqual(eng.validate_schema(updated), [])

    def test_engine_runtime_under_1s(self) -> None:
        started = time.monotonic()
        code, _, err = self.run_engine("--offline", "--no-probe")
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0, err)
        self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
