"""Optional Homeview V2 health summary. Only normalized fields leave the add-on."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hmac
import json
import re

from homeview_catalog import (
    CORE_STATES, DEVICE_REGISTRY, ENTITY_REGISTRY, CatalogError, core_lists, registry_entries,
)
from homeview_checks import SUPERVISOR, RequestFailure, parse_time, request_json, stamp
from homeview_config import ENTITY, POLICY, Settings, is_id

VERSION = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,2}(?:\.?(?:[ab]|rc|dev)[0-9]{1,8})?")
BACKUP_KEYS = {
    "last_successful_automatic_backup": "sensor",
    "last_attempted_automatic_backup": "sensor",
    "automatic_backup_event": "event",
    "backup_manager_state": "sensor",
}


def supports_health(config):
    return bool(config and config["schemaVersion"] == 2
                and type(config.get("homeHealthVersion")) is int and config["homeHealthVersion"] == 1)


def os_summary(data):
    def version(key):
        value = data.get(key)
        return value if isinstance(value, str) and VERSION.fullmatch(value) else None

    installed, latest, pending = map(version, ("version", "version_latest", "version_pending"))
    available = data.get("update_available")
    status = "unknown"
    if pending or available is True:
        status = "pending_update"
    elif installed and data.get("version_pending") is None and (
            available is False or (available is None and latest == installed)):
        status = "up_to_date"
    return {"version": installed, "latestVersion": latest, "pendingVersion": pending, "status": status}


def backup_entities(registry):
    # Entity IDs are editable and localized. Only trust the built-in integration.
    result = {}
    for row in registry:
        if not isinstance(row, dict) or row.get("platform") != "backup" or row.get("disabled_by") is not None:
            continue
        key, entity = row.get("unique_id"), row.get("entity_id")
        if (isinstance(key, str) and key in BACKUP_KEYS and isinstance(entity, str)
                and ENTITY.fullmatch(entity) and entity.startswith(BACKUP_KEYS[key] + ".")):
            result[key] = entity if key not in result else None
    return {key: entity for key, entity in result.items() if entity}


def backup_summary(signals):
    cutoff = datetime.now(timezone.utc) + timedelta(seconds=POLICY["maxFutureSkewSeconds"])

    def timestamp(key):
        value = parse_time(signals.get(key, {}).get("state"))
        return value if value and value <= cutoff else None

    success = timestamp("last_successful_automatic_backup")
    attempt = timestamp("last_attempted_automatic_backup")
    event = timestamp("automatic_backup_event")
    attrs = signals.get("automatic_backup_event", {}).get("attributes")
    outcome = attrs.get("event_type") if isinstance(attrs, dict) else None
    manager = signals.get("backup_manager_state", {}).get("state")
    # The event can describe a manual job. Never attach an old event to a newer attempt.
    job = max((t for t in (attempt, success, event) if t), default=None)
    status = "unknown"
    if manager == "create_backup":
        status = "in_progress"
        if job == success:
            job = None  # A new job is running but its start time is not available.
    elif event and event == job and outcome in ("completed", "failed", "in_progress"):
        if outcome != "in_progress" or manager != "idle":
            status = outcome
        if outcome == "completed":
            success = event
    elif success and success == job:
        status = "completed"
    return {"lastSuccessfulAt": stamp(success) if success else None,
            "lastJobAt": stamp(job) if job else None, "status": status}


def device_labels(identity, devices, monitors, *, only=None):
    """Bind approval to this pairing, device and exact name, even across restarts."""
    selected = {m.device_id: m.label for m in monitors if m.device_id}
    result = {}
    for row in devices:
        if not isinstance(row, dict) or row.get("disabled_by") is not None or row.get("entry_type") == "service":
            continue
        device = row.get("id")
        if not is_id(device) or (only is not None and device not in only):
            continue
        label = selected.get(device) or row.get("name_by_user") or row.get("name")
        if (Settings.label_errors(identity, [{"deviceId": device, "label": label}])
                or re.search(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{32}\b", label)):
            label = None
        key = json.dumps(["homeview-failure", identity.scope, device]).encode()
        code = hmac.digest(identity.token.encode(), key, "sha256").hex()[:32]
        approval = hmac.digest(identity.token.encode(), key + json.dumps(label).encode(), "sha256").hex()[:32]
        result[device] = (code, label, approval)
    return result


def preview_labels(identity, devices, monitors):
    labels = device_labels(identity, devices, monitors)
    approvals = tuple(sorted(approval for _, label, approval in labels.values() if label))
    names = sorted(({"code": code[:8], "label": label} for code, label, _ in labels.values()),
                   key=lambda row: (row["label"] or "", row["code"]))
    return approvals, names


def failure_summary(identity, selection, devices, registry, states):
    """Use explicit failure signals or loss of all usable device entities."""
    signals = {}
    entries = registry_entries(registry)
    for device, entity in entries.values():
        row = states.get(entity)
        if not row:
            continue
        value = row.get("state")
        if not isinstance(value, str) or value in ("", "unknown"):
            continue
        attrs = row.get("attributes")
        cls = attrs.get("device_class") if isinstance(attrs, dict) else None
        if isinstance(attrs, dict) and attrs.get("restored") is True:
            continue
        seen = signals.setdefault(device, set())
        if entity.startswith("binary_sensor."):
            if cls == "connectivity" and value == "off":
                seen.add("disconnected")
            if cls == "problem" and value == "on":
                seen.add("problem")
        if entity.split(".", 1)[0] not in ("button", "event", "update"):
            seen.add("unavailable" if value == "unavailable" else "available")

    if entries and not any(signals.values()):
        return {"status": "unknown", "total": None, "items": []}
    reasons = {}
    for device, seen in signals.items():
        if "disconnected" in seen:
            reasons[device] = "disconnected"
        elif "problem" in seen:
            reasons[device] = "problem"
        elif seen == {"unavailable"}:
            reasons[device] = "unavailable"

    approved = set(selection.health.approvals)
    items = []
    labels = device_labels(identity, devices, selection.monitors, only=reasons)
    for device, (code, label, approval) in labels.items():
        item = {"id": code, "reason": reasons[device]}
        if label and approval in approved:
            item["label"] = label
        items.append(item)
    items.sort(key=lambda item: item["id"])
    return {"status": "complete", "total": len(items), "items": items}


def index_states(rows):
    result = {}
    for row in rows:
        if isinstance(row, dict) and isinstance(entity := row.get("entity_id"), str):
            result[entity] = row if entity not in result else None
    return result


async def collect_health(collector, identity, selection, allowed):
    sharing = selection.health
    result = {
        "backup": backup_summary({}) if sharing.system else None,
        "haos": os_summary({}) if sharing.system else None,
        "failedDevices": {"status": "unknown", "total": None, "items": []} if sharing.failures else None,
    }
    token = collector.read_token()
    if not token or not allowed():
        return result
    headers = {"Authorization": f"Bearer {token}"}

    async def read_os():
        if not sharing.system:
            return
        try:
            response = await request_json(collector.client, "GET", f"{SUPERVISOR}/os/info", headers)
            if response.get("result") == "ok" and isinstance(response.get("data"), dict):
                result["haos"] = os_summary(response["data"])
        except RequestFailure:
            pass

    async def read_signal(entity):
        if allowed():
            try:
                return await request_json(collector.client, "GET", f"{SUPERVISOR}/core/api/states/{entity}", headers)
            except RequestFailure:
                pass

    async def read_core():
        states = None
        if sharing.failures:
            try:
                devices, registry, rows = await core_lists((DEVICE_REGISTRY, ENTITY_REGISTRY, CORE_STATES), token)
                if not allowed():
                    return
                states = index_states(rows)
                if not devices or (registry and states):
                    result["failedDevices"] = failure_summary(identity, selection, devices, registry, states)
            except CatalogError as exc:
                # A large state list need not prevent reading the four backup signals.
                if str(exc) != "inventory_too_large":
                    return
        if not sharing.system or not allowed():
            return
        if states is None:
            try:
                registry, = await core_lists((ENTITY_REGISTRY,), token)
            except CatalogError:
                return
        entities = backup_entities(registry)
        if states is None:
            states = index_states(await asyncio.gather(*(read_signal(e) for e in entities.values())))
        result["backup"] = backup_summary({key: states[entity] for key, entity in entities.items()
                                            if states.get(entity)})

    await asyncio.gather(read_os(), read_core())
    return result
