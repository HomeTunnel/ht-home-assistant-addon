"""Home health never expands the selected monitor manifest or legacy consent."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from test_homeview import FakePortal, IDENTITY, MONITORS, pairing, state
from test_homeview_v2 import fixture
from homeview import HomeviewRuntime, Reporter, encode_report
from homeview_catalog import CatalogError, CORE_STATES, DEVICE_REGISTRY, ENTITY_REGISTRY
from homeview_checks import Collector, RequestFailure, observation
from homeview_config import HealthSharing, POLICY, Selection, Settings
from homeview_health import (
    backup_summary, collect_health, device_snapshot, index_states, os_summary,
)

DEVICES = [{"id": f"local-{n}", "name": f"Sensor {n}"} for n in range(12)]
DEVICES[8]["disabled_by"] = "user"
DEVICES[9]["entry_type"] = "service"
DEVICES[10]["name_by_user"] = "192.168.1.1"
DEVICES[11]["name"] = IDENTITY.token
REGISTRY = [{"id": f"registry-{n}", "device_id": d["id"], "entity_id": f"binary_sensor.example_{n}"}
            for n, d in enumerate(DEVICES)]
REGISTRY[7]["disabled_by"] = "user"
STATES = [state(row["entity_id"], "unavailable") for row in REGISTRY]
STATES[0] = state(REGISTRY[0]["entity_id"], "off", "connectivity")
STATES[1] = state(REGISTRY[1]["entity_id"], "on", "problem")
STATES[2] = state(REGISTRY[2]["entity_id"], "off", "door")
STATES[3]["state"] = "unknown"
SUCCESS = "2025-10-01T01:00:00.000Z"
ATTEMPT = "2025-10-02T01:00:00.000Z"
EVENT = "2025-10-02T01:01:00.000Z"
BACKUPS = [
    {"platform": "backup", "unique_id": "last_successful_automatic_backup", "entity_id": "sensor.renamed"},
    {"platform": "backup", "unique_id": "last_attempted_automatic_backup", "entity_id": "sensor.attempt"},
    {"platform": "backup", "unique_id": "automatic_backup_event", "entity_id": "event.renamed"},
]
BACKUP_STATES = [state("sensor.renamed", SUCCESS), state("sensor.attempt", ATTEMPT),
                 state("event.renamed", EVENT, attributes={"event_type": "failed", "failed_reason": "private error"})]


def selection(system=True, failures=True):
    _, approvals = device_snapshot(IDENTITY, (), HealthSharing(system, failures), DEVICES, REGISTRY,
                                   index_states(STATES), review=True)
    return Selection(IDENTITY.scope, "revision", True, False, MONITORS[:1],
                     health=HealthSharing(system, failures, approvals if failures else ()))


def failure_summary(identity, saved, devices, registry, states):
    snapshot, _ = device_snapshot(identity, saved.monitors, saved.health, devices, registry, states)
    return snapshot["failedDevices"]


class HealthTests(unittest.TestCase):
    def test_backup_explicit_failure_older_success_and_ambiguous_attempt(self):
        signals = {row["unique_id"]: value for row, value in zip(BACKUPS, BACKUP_STATES)}
        self.assertEqual(backup_summary(signals), {"lastSuccessfulAt": SUCCESS, "lastJobAt": EVENT, "status": "failed"})
        self.assertEqual(backup_summary(dict(signals, backup_manager_state={"state": "create_backup"}))["status"],
                         "in_progress")
        completed = dict(signals, automatic_backup_event={"state": EVENT, "attributes": {"event_type": "completed"}})
        self.assertEqual(backup_summary(completed)["lastSuccessfulAt"], EVENT)
        for value in ("unavailable", SUCCESS, "2099-01-01T00:00:00Z", "invalid"):
            older = dict(signals, automatic_backup_event={"state": value, "attributes": {"event_type": "failed"}})
            self.assertEqual(backup_summary(older), {"lastSuccessfulAt": SUCCESS, "lastJobAt": ATTEMPT, "status": "unknown"})

    def test_os_versions_include_staged_reboot_and_unknown(self):
        base = {"version": "16.3", "version_latest": "16.4", "update_available": True, "data_disk": "private"}
        self.assertEqual(os_summary(base), {"version": "16.3", "latestVersion": "16.4",
                                            "pendingVersion": None, "status": "pending_update"})
        staged = os_summary(dict(base, update_available=False, version_pending="16.4"))
        self.assertEqual((staged["status"], staged["pendingVersion"]), ("pending_update", "16.4"))
        self.assertEqual(os_summary({"version": "16.4", "update_available": False})["status"], "up_to_date")
        for value in (None, False, "16.4/private", "secret", "16.4"):
            summary = os_summary({"version": value})
            self.assertEqual(summary["status"], "unknown")
            if value != "16.4":
                self.assertIsNone(summary["version"])

    def test_all_devices_deduplicated_no_private_or_unapproved_names(self):
        devices = [*DEVICES, {"id": "new", "name": "Never reviewed"}]
        devices[4] = dict(DEVICES[4], name="Changed privately")
        extra = [{"id": "other", "device_id": "local-0", "entity_id": "sensor.other"},
                 {"id": "mixed", "device_id": "local-6", "entity_id": "switch.mixed"},
                 {"id": "added", "device_id": "new", "entity_id": "switch.added"}]
        states = index_states([*STATES, state("sensor.other", "unavailable"), state("switch.mixed", "on"),
                               state("switch.added", "unavailable")])
        actual = failure_summary(IDENTITY, selection(), devices, REGISTRY + extra, states)
        self.assertEqual(actual["total"], 7)
        self.assertEqual({row["label"]: row["reason"] for row in actual["items"] if "label" in row},
                         {"Sensor 0": "disconnected", "Sensor 1": "problem", "Sensor 5": "unavailable"})
        self.assertEqual(len({row["id"] for row in actual["items"]}), 7)
        for secret in ("private", "Never reviewed", "local-", "registry-", "binary_sensor.", "192.168.", IDENTITY.token):
            self.assertNotIn(secret, str(actual))
        other = failure_summary(replace(IDENTITY, binding="another"), selection(), devices, REGISTRY + extra, states)
        self.assertTrue(all("label" not in item for item in other["items"]))
        self.assertTrue({i["id"] for i in actual["items"]}.isdisjoint(i["id"] for i in other["items"]))

    def test_unknown_only_is_not_recovery_but_explicit_connectivity_is(self):
        for value, expected, count in (("unknown", "unknown", None), ("off", "complete", 1), ("on", "complete", 0)):
            states = index_states([state(REGISTRY[0]["entity_id"], value, "connectivity")])
            data = failure_summary(IDENTITY, selection(), DEVICES[:1], REGISTRY[:1], states)
            self.assertEqual((data["status"], data["total"]), (expected, count))

    def test_report_truncation_respects_encoded_bytes_and_preserves_total(self):
        items = [{"id": f"{i:032x}", "label": "🔋" * 64, "reason": "unavailable"} for i in range(500)]
        failures = {"status": "complete", "total": len(items), "items": items}
        body = encode_report({"observations": [{"result": "responding"}], "homeHealth": {"failedDevices": failures}})
        self.assertLessEqual(len(body), POLICY["maxBodyBytes"])
        actual = json.loads(body)["homeHealth"]["failedDevices"]
        self.assertEqual((actual["status"], actual["total"]), ("truncated", 500))
        self.assertTrue(0 < len(actual["items"]) < 500)


class HealthRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_review_default_on_confirm_and_persist_opt_out(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "settings"
            runtime = HomeviewRuntime(path, pairing)
            runtime.catalog.fetch = AsyncMock(return_value=(DEVICES, REGISTRY, STATES))
            view = runtime.view()
            self.assertTrue(view["reportFailedDevices"])
            self.assertIsNone(runtime.settings.get(IDENTITY).health)
            body = {"revision": view["revision"], "monitors": [{"kind": "ha_api", "label": "Core"}],
                    "shareSystemHealth": True, "reportFailedDevices": True}
            for bad in (None, 1, "false"):
                with self.assertRaises(ValueError):
                    await runtime.preview("admin", dict(body, reportFailedDevices=bad))
            review = await runtime.preview("admin", body)
            self.assertIn("Sensor 0", str(review["deviceSnapshot"]))
            self.assertNotIn(IDENTITY.token, str(review))
            self.assertNotIn("192.168.", str(review))
            self.assertIsNone(runtime.settings.get(IDENTITY).health)
            runtime.confirm("admin", review["preview"])
            saved = Settings(path).get(IDENTITY)
            self.assertTrue(saved.health.failures)
            self.assertNotIn("Sensor 0", path.read_text())
            review = await runtime.preview("admin", dict(body, revision=saved.revision, reportFailedDevices=False))
            runtime.confirm("admin", review["preview"])
            runtime.catalog.fetch.assert_awaited_once_with((DEVICE_REGISTRY, ENTITY_REGISTRY, CORE_STATES))
            self.assertNotEqual(runtime.view()["revision"], saved.revision)
            runtime.apply({"enabled": False})
            self.assertFalse(HomeviewRuntime(path, pairing).view()["reportFailedDevices"])

    async def test_off_skips_device_scan_and_uses_only_backup_entities(self):
        collector = Collector(None, lambda: "local-token")
        async def reply(client, method, url, headers):
            self.assertEqual(headers, {"Authorization": "Bearer local-token"})
            if url == "http://supervisor/os/info":
                return {"result": "ok", "data": {"version": "16.3", "update_available": False}}
            return next(row for row in BACKUP_STATES if url == "http://supervisor/core/api/states/" + row["entity_id"])
        with patch("homeview_health.core_lists", AsyncMock(return_value=([*REGISTRY, *BACKUPS],))) as core, \
                patch("homeview_health.request_json", AsyncMock(side_effect=reply)) as read:
            result = await collect_health(collector, IDENTITY, selection(failures=False), lambda: True)
            self.assertEqual(result["backup"]["status"], "failed")
            self.assertEqual(result["haos"]["status"], "up_to_date")
            self.assertIsNone(result["failedDevices"])
            await collect_health(collector, IDENTITY, selection(False, False), lambda: True)
            core.assert_awaited_once_with((ENTITY_REGISTRY,), "local-token")
            self.assertEqual(read.await_count, 4)

    async def test_large_state_inventory_still_allows_backup_check(self):
        async def reply(client, method, url, headers):
            if url.endswith("/os/info"):
                raise RequestFailure(503)
            return next(row for row in BACKUP_STATES if url.endswith(row["entity_id"]))

        fetch = AsyncMock(side_effect=[CatalogError("inventory_too_large"), (BACKUPS,)])
        with patch("homeview_health.core_lists", fetch), patch("homeview_health.request_json", reply):
            result = await collect_health(Collector(None, lambda: "token"), IDENTITY, selection(), lambda: True)
            self.assertEqual(result["backup"]["status"], "failed")
            self.assertEqual(result["failedDevices"]["status"], "unknown")
            self.assertEqual(result["haos"]["status"], "unknown")

    async def test_source_outage_never_reports_recovery(self):
        with patch("homeview_health.core_lists", AsyncMock(side_effect=CatalogError("core_unavailable"))), \
                patch("homeview_health.request_json", AsyncMock(side_effect=RequestFailure(403))):
            result = await collect_health(Collector(None, lambda: "token"), IDENTITY, selection(), lambda: True)
            self.assertTrue(all(v["status"] == "unknown" for v in result.values()))
            self.assertIsNone(result["failedDevices"]["total"])

    async def test_capability_consent_payload_retry_and_downgrade(self):
        for capability, sharing, expected in ((None, True, False), (True, True, False), (1, False, False), (1, True, True)):
            with self.subTest(capability=capability, sharing=sharing):
                saved = selection()
                if not sharing:
                    saved = replace(saved, health=None)
                portal = FakePortal()
                portal.value = fixture("config") | {"homeHealthVersion": capability, "session": None, "manifestRevision": 0}
                now = [0]
                reporter = Reporter(lambda: now[0], jitter=lambda: 0)
                collector = Collector(None, lambda: "token")
                collector.collect_v2 = AsyncMock(return_value=([observation(MONITORS[0], "responding")], None))
                async def step():
                    await reporter.step(saved, IDENTITY, portal, collector, lambda: True, lambda: None)
                with patch("homeview_health.core_lists", AsyncMock(return_value=(
                        DEVICES, REGISTRY + BACKUPS, STATES + BACKUP_STATES))) as core, \
                        patch("homeview_health.request_json", AsyncMock(side_effect=RequestFailure())):
                    portal.lose_report_ack = True
                    await step()
                    body = json.loads(portal.reports[-1])
                    self.assertEqual("homeHealth" in body, expected)
                    self.assertEqual(core.await_count, int(expected))
                    self.assertEqual(len(json.loads(portal.manifests[0])["monitors"]), 1)
                    if expected:
                        self.assertEqual(body["homeHealth"]["backup"]["status"], "failed")
                        self.assertGreater(body["homeHealth"]["failedDevices"]["total"], 5)
                        for secret in ("PRIVATE_ATTR", "private error", "registry-", "local-", "sensor.", IDENTITY.token):
                            self.assertNotIn(secret, str(body))
                    now[0] = 3
                    await step()
                    self.assertEqual(portal.reports[0], portal.reports[1])
                    self.assertEqual(core.await_count, int(expected))
                    portal.lose_report_ack = False
                    portal.value.pop("homeHealthVersion")
                    now[0] = 61
                    await step()
                    self.assertNotIn("homeHealth", json.loads(portal.reports[-1]))
                    self.assertEqual(core.await_count, int(expected))


class ReportRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.seconds = 0
        self.saved = selection()
        self.portal = FakePortal()
        self.portal.value = fixture("config") | {"homeHealthVersion": 1, "session": None, "manifestRevision": 0}
        self.reporter = Reporter(lambda: self.seconds, jitter=lambda: 0)
        self.collector = Collector(None, lambda: None)
        self.collector.collect_v2 = AsyncMock(return_value=([observation(MONITORS[0], "responding")], None))
        self.accept = self.portal.report
        self.attempts = []

    async def step(self, seconds):
        self.seconds = seconds
        await self.reporter.step(self.saved, IDENTITY, self.portal, self.collector, lambda: True, lambda: None)

    async def reject_extended(self, body):
        self.attempts.append(json.loads(body))
        if "homeHealth" in self.attempts[-1]:
            raise RequestFailure(400)
        await self.accept(body)
        return EVENT

    async def test_explicit_rejection_keeps_selected_checks_fresh_and_retries_extension(self):
        self.portal.report = self.reject_extended
        await self.step(0)
        self.assertEqual(self.reporter.request_error, {"phase": "report", "status": 400, "invalidResponse": False})
        self.assertIsNone(self.reporter.last_receipt)
        await self.step(2)
        self.assertEqual(self.reporter.last_receipt, EVENT)
        self.assertEqual(self.reporter.status, "reporting")
        self.assertEqual(self.reporter.health_issue, "rejected")
        await self.step(62)
        self.assertEqual([row["sequence"] for row in self.attempts], [1, 2, 3])
        self.assertEqual(["homeHealth" in row for row in self.attempts], [True, False, False])
        self.assertEqual(self.collector.collect_v2.await_count, 3)
        self.portal.report = self.accept
        await self.step(302)
        self.assertIn("homeHealth", json.loads(self.portal.reports[-1]))
        self.assertIsNone(self.reporter.health_issue)

    async def test_ingress_diagnostics_are_scoped_to_the_active_revision(self):
        with tempfile.TemporaryDirectory() as root:
            runtime = HomeviewRuntime(Path(root) / "settings", pairing)
            runtime.settings._write(self.saved)
            runtime.reporter = self.reporter
            self.portal.report = self.reject_extended
            await self.step(0)
            self.assertEqual(runtime.view()["requestError"]["phase"], "report")
            await self.step(2)
            view = runtime.view()
            self.assertEqual(view["lastReportReceivedAt"], EVENT)
            self.assertEqual(view["homeHealthIssue"], "rejected")
            self.assertIsNone(view["requestError"])
            runtime.settings._write(replace(self.saved, revision="another"))
            self.assertIsNone(runtime.view()["lastReportReceivedAt"])
            self.assertIsNone(runtime.view()["homeHealthIssue"])

    async def test_pause_before_reduced_retry_prevents_collection_and_writes(self):
        self.portal.report = self.reject_extended
        await self.step(0)
        self.portal.value.update(enabled=False, decision="paused", session=None, consentGeneration=None)
        await self.step(2)
        self.assertEqual(self.reporter.status, "paused")
        self.assertEqual(len(self.attempts), 1)
        self.collector.collect_v2.assert_awaited_once()

    async def test_optional_collector_errors_never_disclose_text_or_suppress_checks(self):
        for i, error in enumerate((TimeoutError(), RuntimeError("private-error"))):
            with patch("homeview.collect_health", AsyncMock(side_effect=error)):
                await self.step(i * 61)
                self.assertEqual(self.reporter.status, "reporting")
                self.assertEqual(self.reporter.health_issue, "collection")
                self.assertNotIn(b"private-error", self.portal.reports[-1])
                self.assertNotIn("homeHealth", json.loads(self.portal.reports[-1]))
        self.assertEqual(len(self.portal.reports), 2)

    async def test_transient_failure_preserves_exact_bytes(self):
        self.portal.report = AsyncMock(side_effect=RequestFailure(503))
        await self.step(0)
        body = self.portal.report.call_args.args[0]
        self.assertIn("homeHealth", json.loads(body))
        self.portal.report = self.accept
        await self.step(2)
        self.assertEqual(self.portal.reports, [body])
        self.assertIsNone(self.reporter.health_issue)
        self.collector.collect_v2.assert_awaited_once()


class AlertTests(unittest.IsolatedAsyncioTestCase):
    async def test_324_devices_review_and_wire_only_expose_affected_devices(self):
        devices = [{"id": f"dev-{n}", "name": f"Room {n}"} for n in range(324)]
        registry = [{"id": f"reg-{n}", "device_id": d["id"], "entity_id": f"sensor.level_{n}"}
                    for n, d in enumerate(devices)]
        rows = [state(entry["entity_id"], "87") for entry in registry]
        for index, value in enumerate(("unavailable", "19.5", "20", "0", "NaN", "-1", "101")):
            rows[index]["state"] = value
        rows[8]["attributes"]["restored"] = True
        rows[8]["state"] = "1"
        rows[9] = state("sensor.level_9", "3", unit="V")
        for n, entity, value in ((1, "sensor.spare", "8"), (7, "binary_sensor.alarm", "on")):
            registry.append({"id": f"other-{n}", "device_id": f"dev-{n}", "entity_id": entity})
            rows.append(state(entity, value))
        with tempfile.TemporaryDirectory() as root:
            rt = HomeviewRuntime(Path(root) / "prefs", pairing)
            rt.catalog.fetch = AsyncMock(return_value=(devices, registry, rows))
            view = rt.view()
            self.assertFalse(view["reportLowBatteries"])
            self.assertEqual(view["batteryThreshold"], 20)
            body = dict(revision=view["revision"], monitors=[{"kind": "ha_api", "label": "Core"}],
                        shareSystemHealth=False, reportFailedDevices=True, reportLowBatteries=True, batteryThreshold=20)
            for bad in (0, 101, True, "20", 1.5, None):
                with self.assertRaises(ValueError):
                    await rt.preview("admin", dict(body, batteryThreshold=bad))
            with self.assertRaises(ValueError):
                await rt.preview("admin", dict(body, reportLowBatteries=1))
            review = await rt.preview("admin", body)
            snapshot = review["deviceSnapshot"]
            self.assertEqual(snapshot["scanned"], 324)
            self.assertEqual(snapshot["failedDevices"]["total"], 1)
            self.assertEqual(snapshot["failedDevices"]["items"][0]["label"], "Room 0")
            self.assertEqual({i["label"]: i.get("batteryPercent") for i in snapshot["lowBatteries"]["items"]},
                             {"Room 1": 8, "Room 3": 0, "Room 7": None})
            self.assertNotIn("Room 2", str(review))
            rt.confirm("admin", review["preview"])
            saved = Settings(rt.settings.path).get(IDENTITY)
            self.assertEqual(len(saved.health.approvals), 4)
            self.assertTrue(saved.health.batteries)
            rows[2]["state"] = "1"
            devices[3]["name"] = "Changed name"
            rows[0]["state"] = "90"
            portal = FakePortal()
            portal.value = fixture("config") | {"homeHealthVersion": 1, "lowBatteryVersion": 1,
                                                "session": None, "manifestRevision": 0}
            reporter = Reporter(lambda: 0, jitter=lambda: 0)
            collector = Collector(None, lambda: "token")
            with patch("homeview_health.core_lists", AsyncMock(return_value=(devices, registry, rows))), \
                    patch("homeview_checks.request_json", AsyncMock(return_value={"message": "API running."})):
                await reporter.step(saved, IDENTITY, portal, collector, lambda: True, lambda: None)
            self.assertEqual(len(json.loads(portal.manifests[-1])["monitors"]), 1)
            wire = json.loads(portal.reports[-1])["homeHealth"]
            self.assertEqual(wire["failedDevices"]["total"], 0)
            self.assertEqual(wire["lowBatteries"]["total"], 4)
            self.assertEqual({i.get("label") for i in wire["lowBatteries"]["items"]}, {"Room 1", "Room 7", None})
            for private in ("Room 0", "Room 2", "Changed name", "scanned", "threshold", "dev-", "reg-", "sensor."):
                self.assertNotIn(private, str(wire))

    async def test_battery_only_requires_capability_and_drops_pending_bytes_on_downgrade(self):
        saved = replace(selection(), health=HealthSharing(False, False, batteries=True, threshold=30))
        portal = FakePortal()
        portal.value = fixture("config") | {"homeHealthVersion": 1, "session": None, "manifestRevision": 0}
        now = [0]
        reporter = Reporter(lambda: now[0], jitter=lambda: 0)
        collector = Collector(None, lambda: "token")
        collector.collect_v2 = AsyncMock(return_value=([observation(MONITORS[0], "responding")], None))
        async def step(capability):
            portal.value["lowBatteryVersion"] = capability
            await reporter.step(saved, IDENTITY, portal, collector, lambda: True, lambda: None)
            now[0] += 61
            return json.loads(portal.reports[-1])["homeHealth"]
        entry = {**REGISTRY[0], "entity_id": "sensor.test"}
        with patch("homeview_health.core_lists", AsyncMock(return_value=(
                DEVICES, [entry], [state("sensor.test", "25")]))) as read:
            self.assertNotIn("lowBatteries", await step(True))
            read.assert_not_awaited()
            portal.lose_report_ack = True
            alerts = await step(1)
            self.assertIsNone(alerts["failedDevices"])
            self.assertEqual(alerts["lowBatteries"]["items"][0]["batteryPercent"], 25)
            self.assertNotIn("lowBatteries", await step(None))
            self.assertEqual(read.await_count, 1)

    def test_unknown_and_truncated_battery_reports_do_not_imply_recovery(self):
        sharing = HealthSharing.read({"system": False, "failures": False, "approvals": []})
        self.assertFalse(sharing.batteries)
        report, _ = device_snapshot(IDENTITY, (), replace(sharing, batteries=True), DEVICES, REGISTRY, {})
        self.assertEqual(report["lowBatteries"], {"status": "unknown", "total": None, "items": []})
        health = {key: {"status": "complete", "total": 1000,
                        "items": [{"id": f"{n:032x}", "label": "Room", **extra} for n in range(1000)]}
                  for key, extra in (("failedDevices", {"reason": "problem"}), ("lowBatteries", {"batteryPercent": 1}))}
        body = encode_report({"homeHealth": health})
        self.assertLessEqual(len(body), POLICY["maxBodyBytes"])
        for section in json.loads(body)["homeHealth"].values():
            self.assertEqual((section["status"], section["total"]), ("truncated", 1000))
            self.assertTrue(0 < len(section["items"]) < 1000)
