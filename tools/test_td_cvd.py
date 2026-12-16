"""Public-seam unit and integration tests for TinkeringDao Labs CVD CLI (`td_cvd`)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import td_cvd


def make_valid_advisory(**overrides: object) -> dict:
    advisory: dict = {
        "schema_version": "1.0",
        "id": "TD-ADV-2026-001",
        "title": "Stack Buffer Overflow in I2C Command Parser",
        "target": "VendorX / EmbeddedWidget (github.com/vendorx/widget)",
        "affected_version": "v1.4.2",
        "artifact": {
            "name": "widget_fw_v1.4.2.uf2",
            "sha256": "a" * 64,
            "commit_sha": "deadbeef",
        },
        "component": "src/i2c_cmd.c:142 (parse_cmd_frame)",
        "tier": "Tier 1 — Security Vulnerability",
        "cwe": "CWE-121",
        "severity": "High",
        "confidence": "Verified-Hardware",
        "discovery_method": "Agentic-assisted analysis, verified by TinkeringDao Labs",
        "reporter": "Vaisakhan Arackal Sanu — TinkeringDao Labs (@TinkeringDao)",
        "disclosure_status": "Private Coordinated Disclosure (unconditional, no embargo pressure)",
        "summary": (
            "The I2C command parser copies a host-supplied length field into a fixed "
            "32-byte stack buffer without bounds checking, allowing deterministic crash "
            "or stack corruption over the I2C peripheral bus."
        ),
        "root_cause": (
            "In src/i2c_cmd.c:142, memcpy(buf, frame->payload, frame->len) executes "
            "without checking frame->len <= sizeof(buf) (32 bytes)."
        ),
        "reproduction": (
            "Send I2C write to address 0x1F with opcode 0x09, length byte 0x40, and "
            "64 bytes of 0x41. Device immediately triggers HardFault and reboots."
        ),
        "impact": (
            "Any peripheral or host process with I2C bus access can deterministically "
            "crash the MCU or overwrite return addresses on the main stack."
        ),
        "remediation_direction": [
            "Enforce frame->len <= sizeof(buf) before memcpy and return EINVAL on overflow.",
            "Add a unit test with boundary lengths (31, 32, 33, 255 bytes).",
        ],
        "timeline": [
            {
                "date": "2026-12-08",
                "event": "Discovered and deterministically verified on hardware by TinkeringDao Labs",
            }
        ],
    }
    advisory.update(overrides)
    return advisory


class ValidateAdvisoryTests(unittest.TestCase):
    def test_valid_tier1_advisory_passes(self) -> None:
        result = td_cvd.validate_advisory(make_valid_advisory())
        self.assertTrue(result.ok, msg=f"Unexpected errors: {result.errors}")
        self.assertEqual(result.errors, [])

    def test_rejects_speculative_or_unverified_confidence(self) -> None:
        for bad in ("Speculative", "Unverified", "AI-Generated", "Likely"):
            with self.subTest(confidence=bad):
                res = td_cvd.validate_advisory(make_valid_advisory(confidence=bad))
                self.assertFalse(res.ok)
                self.assertTrue(any("confidence" in e.lower() for e in res.errors))

    def test_rejects_tier3_severity_inflation(self) -> None:
        for inflated in ("Critical", "High", "Medium"):
            with self.subTest(severity=inflated):
                res = td_cvd.validate_advisory(
                    make_valid_advisory(
                        tier="Tier 3 — Architectural / Hardening Observation",
                        severity=inflated,
                        cwe=None,
                    )
                )
                self.assertFalse(res.ok)
                self.assertTrue(any("tier 3" in e.lower() for e in res.errors))

        ok_res = td_cvd.validate_advisory(
            make_valid_advisory(
                tier="Tier 3 — Architectural / Hardening Observation",
                severity="Info",
                cwe=None,
            )
        )
        self.assertTrue(ok_res.ok, msg=f"Unexpected errors: {ok_res.errors}")

    def test_rejects_missing_or_invalid_artifact_hash_and_placeholders(self) -> None:
        bad_artifact = make_valid_advisory(artifact={"name": "fw.bin", "sha256": "not-a-hash"})
        res = td_cvd.validate_advisory(bad_artifact)
        self.assertFalse(res.ok)
        self.assertTrue(any("sha256" in e.lower() for e in res.errors))

        placeholder = make_valid_advisory(reproduction="TODO: add repro steps later")
        res2 = td_cvd.validate_advisory(placeholder)
        self.assertFalse(res2.ok)
        self.assertTrue(any("placeholder" in e.lower() for e in res2.errors))

    def test_rejects_opsec_leaks(self) -> None:
        leaks = [
            {"reproduction": "Run curl http://192.168.1.50:8080/internal to inspect logs."},
            {"reporter": "researcher@gmail.com"},
            {"summary": "Found while reading AGENTS.md and running internal scripts."},
        ]
        for patch in leaks:
            with self.subTest(patch=patch):
                adv = make_valid_advisory(**patch)
                res = td_cvd.validate_advisory(adv)
                self.assertFalse(res.ok)
                self.assertTrue(any("opsec" in e.lower() for e in res.errors))

    def test_rejects_invalid_id_and_component_without_locator(self) -> None:
        bad = make_valid_advisory(id="ADV-2026-1", component="firmware")
        res = td_cvd.validate_advisory(bad)
        self.assertFalse(res.ok)
        self.assertTrue(any("id" in e.lower() for e in res.errors))
        self.assertTrue(any("component" in e.lower() for e in res.errors))


class CommitmentLedgerTests(unittest.TestCase):
    def test_canonical_hash_is_key_order_independent_sha3_512(self) -> None:
        adv_a = make_valid_advisory()
        adv_b = dict(reversed(list(adv_a.items())))
        hash_a = td_cvd.compute_commitment_hash(adv_a)
        hash_b = td_cvd.compute_commitment_hash(adv_b)

        self.assertEqual(len(hash_a), 128)
        self.assertEqual(hash_a, hash_b)
        expected = hashlib.sha3_512(
            json.dumps(adv_a, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.assertEqual(hash_a, expected)

    def test_record_commitment_is_anonymized_and_verifies_cleanly(self) -> None:
        adv = make_valid_advisory()
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp)
            entry = td_cvd.record_commitment(adv, ledger_dir, date="2026-12-08")

            self.assertEqual(entry.id, "TD-ADV-2026-001")
            self.assertEqual(entry.date, "2026-12-08")
            self.assertEqual(entry.status, "Disclosed Privately")
            self.assertEqual(len(entry.sha3_512), 128)

            ledger_json_text = (ledger_dir / "ledger.json").read_text(encoding="utf-8")
            ledger_md_text = (ledger_dir / "LEDGER.md").read_text(encoding="utf-8")
            for forbidden in ("VendorX", "EmbeddedWidget", "I2C Command Parser", "parse_cmd_frame"):
                self.assertNotIn(forbidden, ledger_json_text)
                self.assertNotIn(forbidden, ledger_md_text)

            preimage_path = ledger_dir / "TD-ADV-2026-001.preimage.json"
            preimage_path.write_text(json.dumps(adv, indent=2), encoding="utf-8")

            ver = td_cvd.verify_commitment(preimage_path, ledger_dir)
            self.assertTrue(ver.verified, msg=f"Unexpected verify errors: {ver.errors}")
            self.assertEqual(ver.actual_hash, entry.sha3_512)

    def test_verify_detects_tampering_and_duplicate_hash_mutation_is_blocked(self) -> None:
        adv = make_valid_advisory()
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp)
            td_cvd.record_commitment(adv, ledger_dir, date="2026-12-08")

            with self.assertRaises(ValueError):
                td_cvd.record_commitment(adv, ledger_dir, date="2026-12-08")

            tampered = copy.deepcopy(adv)
            tampered["severity"] = "Critical"
            with self.assertRaises(ValueError):
                td_cvd.record_commitment(
                    tampered, ledger_dir, date="2026-12-09", status="Published", allow_update=True
                )

            updated = td_cvd.record_commitment(
                adv,
                ledger_dir,
                date="2026-12-08",
                status="Published",
                published_path="advisories/TD-ADV-2026-001.md",
                allow_update=True,
            )
            self.assertEqual(updated.status, "Published")
            self.assertEqual(updated.published_path, "advisories/TD-ADV-2026-001.md")

            tampered_path = ledger_dir / "tampered.preimage.json"
            tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
            ver = td_cvd.verify_commitment(tampered_path, ledger_dir)
            self.assertFalse(ver.verified)
            self.assertTrue(any("mismatch" in e.lower() for e in ver.errors))


class RenderAndCliTests(unittest.TestCase):
    def test_render_bundle_outputs_markdown_preimage_html_and_email_draft(self) -> None:
        adv = make_valid_advisory()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "bundle"
            bundle = td_cvd.render_bundle(
                adv,
                out_dir,
                vendor_contact="security@vendorx.example",
                vendor_name="VendorX Engineering",
            )

            self.assertTrue(bundle.markdown_path.exists())
            self.assertTrue(bundle.preimage_path.exists())
            self.assertTrue(bundle.html_path.exists())
            self.assertTrue(bundle.email_draft_path.exists())

            md = bundle.markdown_path.read_text(encoding="utf-8")
            self.assertIn("# TD-ADV-2026-001: Stack Buffer Overflow in I2C Command Parser", md)
            self.assertIn("`Tier 1 — Security Vulnerability` | `CWE-121`", md)
            self.assertIn("`High` | `Verified-Hardware`", md)
            self.assertIn(bundle.sha3_512, md)

            reloaded = json.loads(bundle.preimage_path.read_text(encoding="utf-8"))
            self.assertEqual(td_cvd.compute_commitment_hash(reloaded), bundle.sha3_512)

            draft = bundle.email_draft_path.read_text(encoding="utf-8")
            self.assertIn("DRAFT ONLY", draft)
            self.assertIn("hello@tinkeringdao.dev", draft)
            self.assertIn("To: security@vendorx.example", draft)
            self.assertIn("Hello VendorX Engineering,", draft)
            self.assertIn("Warm regards,", draft)
            self.assertNotIn("out of courtesy", draft.lower())
            self.assertNotIn("unsolicited patches", draft.lower())
            self.assertIn(bundle.sha3_512, draft)

    def test_render_multi_finding_batch_emits_consolidated_draft(self) -> None:
        adv1 = make_valid_advisory(id="TD-ADV-2026-001", title="First Confirmed Hardware Bug")
        adv2 = make_valid_advisory(id="TD-ADV-2026-002", title="Second Confirmed Hardware Bug")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "TD-ADV-2026-001.preimage.json"
            p2 = root / "TD-ADV-2026-002.preimage.json"
            p1.write_text(json.dumps(adv1, indent=2), encoding="utf-8")
            p2.write_text(json.dumps(adv2, indent=2), encoding="utf-8")
            out_dir = root / "dist"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = td_cvd.main(
                    [
                        "render",
                        str(p1),
                        str(p2),
                        "--out-dir",
                        str(out_dir),
                        "--vendor-contact",
                        "security@vendorx.example",
                        "--vendor-name",
                        "Alex",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload["bundles"]), 2)
            consolidated = Path(payload["consolidated_email_draft_path"])
            self.assertTrue(consolidated.exists())
            text = consolidated.read_text(encoding="utf-8")
            self.assertIn("Hello Alex,", text)
            self.assertIn("TD-ADV-2026-001", text)
            self.assertIn("TD-ADV-2026-002", text)
            self.assertIn(td_cvd.compute_commitment_hash(adv1), text)
            self.assertIn(td_cvd.compute_commitment_hash(adv2), text)

    def test_publish_freezes_day0_preimage_and_appends_post_timeline_to_markdown(self) -> None:
        adv = make_valid_advisory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger_dir = root / "repo"
            src = root / "private" / "TD-ADV-2026-001.preimage.json"
            src.parent.mkdir(parents=True)
            src.write_text(json.dumps(adv, indent=2), encoding="utf-8")

            entry = td_cvd.record_commitment(adv, ledger_dir, date="2026-12-08")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = td_cvd.main(
                    [
                        "publish",
                        str(src),
                        "--ledger-dir",
                        str(ledger_dir),
                        "--event",
                        "2026-12-15: Vendor acknowledged report",
                        "--event",
                        "2027-01-10: Fix merged and coordinated disclosure published",
                        "--status-note",
                        "Published (Fixed in v1.4.3)",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            pub_payload = json.loads(buf.getvalue())
            pub_md = Path(pub_payload["markdown_path"])
            pub_preimage = Path(pub_payload["preimage_path"])
            self.assertTrue(pub_md.exists())
            self.assertTrue(pub_preimage.exists())

            md_text = pub_md.read_text(encoding="utf-8")
            self.assertIn("- **Disclosure Status:** Published (Fixed in v1.4.3)", md_text)
            self.assertIn("## Post-Commitment Timeline", md_text)
            self.assertIn("2026-12-15", md_text)
            self.assertIn("2027-01-10", md_text)

            ver = td_cvd.verify_commitment(pub_preimage, ledger_dir)
            self.assertTrue(ver.verified, msg=f"Verify failed after publish: {ver.errors}")
            self.assertEqual(ver.status, "Published")
            self.assertEqual(ver.actual_hash, entry.sha3_512)

    def test_cli_end_to_end_validate_commit_verify_and_render(self) -> None:
        adv = make_valid_advisory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "TD-ADV-2026-001.preimage.json"
            src.write_text(json.dumps(adv, indent=2), encoding="utf-8")
            ledger_dir = root / "repo"
            out_dir = root / "dist"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = td_cvd.main(["validate", str(src), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = td_cvd.main(
                    ["commit-hash", str(src), "--ledger-dir", str(ledger_dir), "--date", "2026-12-08", "--json"]
                )
            self.assertEqual(rc, 0)
            commit_payload = json.loads(buf.getvalue())
            self.assertEqual(commit_payload["id"], "TD-ADV-2026-001")
            self.assertEqual(len(commit_payload["sha3_512"]), 128)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = td_cvd.main(["verify", str(src), "--ledger-dir", str(ledger_dir), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["verified"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = td_cvd.main(
                    [
                        "render",
                        str(src),
                        "--out-dir",
                        str(out_dir),
                        "--vendor-contact",
                        "security@vendorx.example",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            render_payload = json.loads(buf.getvalue())
            self.assertTrue(Path(render_payload["markdown_path"]).exists())
            self.assertTrue(Path(render_payload["email_draft_path"]).exists())


if __name__ == "__main__":
    unittest.main()
