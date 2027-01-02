"""Local Homeview selections, scoped to the paired device and home."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unicodedata
from urllib.parse import urlsplit
from uuid import uuid4

ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
ENTITY = re.compile(r"[a-z0-9_]{1,64}\.[a-z0-9_]{1,190}")
ECMASCRIPT_WHITESPACE_CLASS = r"\t-\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
LABEL_EDGE_WHITESPACE = re.compile(rf"^[{ECMASCRIPT_WHITESPACE_CLASS}]|[{ECMASCRIPT_WHITESPACE_CLASS}]\Z")
PRIVATE_LABEL_SYNTAX = re.compile(r"://|(?i:\bbearer\s)|[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.")
KINDS = {"ha_api", "entity_availability", "entity_connectivity", "battery_percent", "battery_binary", "tcp_service"}
V2_KINDS = {"entity_contact", "entity_light", "entity_switch"}
CONTACT_CLASSES = {"door", "window", "opening", "garage_door"}
PRIVATE = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
POLICY = {
    "leaseSeconds": 180, "reportIntervalSeconds": 60, "staleAfterSeconds": 180,
    "maxMonitors": 50, "maxBodyBytes": 65536, "maxObservationAgeSeconds": 120, "maxFutureSkewSeconds": 30,
}
MAX_DEVICES = 5
MAX_TCP_SERVICES = 3


def new_id() -> str:
    return str(uuid4())


def is_id(value) -> bool:
    return isinstance(value, str) and ID.fullmatch(value) is not None


def contains_network_address(label):
    label = unicodedata.normalize("NFKC", label)
    # Match the portal's ASCII word boundaries and ECMAScript whitespace.
    if re.search(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", label, re.ASCII):
        return True
    if re.search(r"\b(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*\b", label, re.ASCII | re.IGNORECASE):
        return True
    if re.search(r"(?<![\w:/])(?:[a-z][a-z0-9+.-]*:)?//"
                 rf"[^{ECMASCRIPT_WHITESPACE_CLASS}/?#]",
                 label, re.ASCII | re.IGNORECASE):
        return True
    # The IPv6 matcher uses Unicode letters and numbers (plus underscore)
    # at its boundaries and ASCII hex digits in the candidate itself.
    for candidate in re.finditer(r"(?<![\w:])(?ai:[a-f0-9.]*:[a-f0-9:.]*:[a-f0-9:.]*)(?![\w:])", label):
        try:
            ipaddress.IPv6Address(candidate[0].strip("."))
        except ValueError:
            continue
        return True
    return False


def lan_ip(value):
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.IPv4Address(value)
        return addr if any(addr in net for net in PRIVATE) else None
    except ValueError:
        return None


def portal_origin(raw):
    """A paired origin only, with no redirects, credentials, paths or IP literals."""
    if not isinstance(raw, str) or re.search(r"[\s\\\x00-\x1f\x7f]", raw):
        return None
    try:
        url = urlsplit(raw)
        host = url.hostname
        if (url.scheme != "https" or not host or not re.fullmatch(r"[a-z0-9.-]+", host)
                or "." not in host or host.endswith(".") or ".." in host
                or url.username is not None or url.password is not None
                or url.query or url.fragment or url.path not in ("", "/")
                or url.port not in (None, 443)):
            return None
        if not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
            return None
        return f"https://{host}"
    except ValueError:
        return None


@dataclass(frozen=True)
class Identity:
    origin: str
    home: str
    device: str
    binding: str
    token: str = field(repr=False)

    @property
    def scope(self):
        return (self.origin, self.home, self.device, self.binding)

    @classmethod
    def read(cls, state):
        origin = portal_origin(state.get("portal_base_url"))
        home, device, token = (state.get(key) for key in ("home_id", "device_id", "device_token"))
        binding = state.get("binding")
        if not isinstance(binding, dict):
            return None
        binding_id = binding.get("binding_id") or binding.get("device_binding_id")
        if (not origin or not all(is_id(value) for value in (home, device, binding_id))
                or not isinstance(token, str) or not re.fullmatch(r"[\x21-\x7e]{1,512}", token)):
            return None
        if any(binding.get(key) not in (None, value) for key, value in (("home_id", home), ("device_id", device))):
            return None
        return cls(origin, home, device, binding_id, token)


@dataclass(frozen=True)
class Monitor:
    id: str
    kind: str
    label: str
    entity: str | None = field(default=None, repr=False)
    ip: str | None = field(default=None, repr=False)
    port: int | None = field(default=None, repr=False)
    low_threshold: int | None = None
    registry_id: str | None = field(default=None, repr=False)
    device_id: str | None = field(default=None, repr=False)
    entity_group: str | None = None
    device_group: str | None = None

    @property
    def target(self):
        return (self.kind, self.registry_id or self.entity, self.ip, self.port)

    @property
    def device_slot(self):
        if self.entity is not None:
            return ("device", self.device_id) if self.registry_id and self.device_id else ("legacy", self.entity)

    def manifest(self, version=1):
        fields = {"id": self.id, "kind": self.kind, "label": self.label}
        if self.low_threshold is not None:
            fields["lowThreshold"] = self.low_threshold
        if version == 2 and self.entity is not None:
            fields["entityGroupId"] = self.entity_group
            if self.device_group is not None:
                fields["deviceGroupId"] = self.device_group
        return fields

    def browser(self):
        fields = self.manifest()
        if self.entity_group:
            fields["entityGroupId"] = self.entity_group
        if self.entity is not None:
            fields["hint"] = self.entity
        if self.ip is not None:
            fields.update(ip=self.ip, port=self.port)
        return fields

    def local(self, version=1):
        fields = self.manifest(version)
        if self.entity is not None:
            fields["entity"] = self.entity
            if self.registry_id is not None:
                fields.update(registryId=self.registry_id, deviceId=self.device_id)
        if self.ip is not None:
            fields.update(ip=self.ip, port=self.port)
        return fields


def monitor_usage(monitors):
    slots = {monitor.device_slot for monitor in monitors if monitor.device_slot}
    return {
        "devices": len(slots),
        "tcpServices": sum(monitor.kind == "tcp_service" for monitor in monitors),
    }


def exceeded_limit(usage):
    if usage["devices"] > MAX_DEVICES:
        return "device_limit"
    if usage["tcpServices"] > MAX_TCP_SERVICES:
        return "tcp_limit"


def valid_label_syntax(label, *, stored=False):
    if (not isinstance(label, str) or not 1 <= len(label) <= 64
            or any(unicodedata.category(c) in ("Cc", "Cs") or "\u202a" <= c <= "\u202e"
                   or "\u2066" <= c <= "\u2069" for c in label)):
        return False
    if stored:
        # Keep the earlier file format readable so owners can correct rejected labels.
        return label.strip() == label
    return not (LABEL_EDGE_WHITESPACE.search(label) or PRIVATE_LABEL_SYNTAX.search(label))


def parse_monitors(value, previous=(), *, stored=False, v2=False):
    if not isinstance(value, list) or not 1 <= len(value) <= POLICY["maxMonitors"]:
        raise ValueError("invalid_monitors")
    known = {item.target: item for item in previous}
    entity_groups = {m.registry_id: m.entity_group for m in previous if m.registry_id}
    device_groups = {m.device_id: m.device_group for m in previous if m.device_id}
    monitors = []
    for row in value:
        if not isinstance(row, dict):
            raise ValueError("invalid_monitor")
        fields = dict(row)
        monitor_id = fields.pop("id", None) if stored else None
        kind, label = fields.pop("kind", None), fields.pop("label", None)
        if not isinstance(kind, str) or kind not in (KINDS | V2_KINDS if v2 else KINDS):
            raise ValueError("invalid_kind")
        if not valid_label_syntax(label, stored=stored):
            raise ValueError("invalid_label")
        entity = ip = port = low = registry = device = group = device_group = None
        if kind == "tcp_service":
            ip, port = fields.pop("ip", None), fields.pop("port", None)
            if lan_ip(ip) is None or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("invalid_lan_target")
        elif kind != "ha_api":
            entity = fields.pop("entity", None)
            if not isinstance(entity, str) or not ENTITY.fullmatch(entity):
                raise ValueError("invalid_entity")
            domain = entity.split(".", 1)[0]
            if ((kind == "battery_percent" and domain != "sensor")
                    or (kind in ("battery_binary", "entity_connectivity") and domain != "binary_sensor")):
                raise ValueError("invalid_entity")
            if v2:
                registry, device = fields.pop("registryId", None), fields.pop("deviceId", None)
                if (registry is not None or device is not None) and not (is_id(registry) and is_id(device)):
                    raise ValueError("invalid_entity")
                if kind in V2_KINDS and (not registry or domain != {
                    "entity_contact": "binary_sensor", "entity_light": "light", "entity_switch": "switch",
                }[kind]):
                    raise ValueError("invalid_entity")
            if stored:
                group = fields.pop("entityGroupId", None)
                device_group = fields.pop("deviceGroupId", None)
                if (group is not None and not is_id(group)) or (device_group is not None and not is_id(device_group)):
                    raise ValueError("invalid_monitor")
            if kind == "battery_percent" and "lowThreshold" in fields:
                low = fields.pop("lowThreshold")
                if type(low) is not int or not 0 <= low <= 95:
                    raise ValueError("invalid_threshold")
        if fields or (stored and not is_id(monitor_id)):
            raise ValueError("invalid_monitor")
        old = known.get((kind, registry or entity, ip, port))
        identifier = monitor_id or (old.id if old and old.device_id == device else new_id())
        if registry:
            group = entity_groups.setdefault(registry, group or new_id())
            device_group = device_groups.setdefault(device, device_group or new_id())
        elif entity:
            # Legacy monitors have no proven registry identity. Reuse the previously
            # generated opaque monitor ID as their group on a V2 wire session.
            group = group or identifier
        monitors.append(Monitor(identifier, kind, label, entity, ip, port, low, registry, device, group, device_group))
    ha_count = sum(m.kind == "ha_api" for m in monitors)
    if (ha_count > 1 or (not v2 and ha_count != 1) or len({m.target for m in monitors}) != len(monitors)
            or len({m.id for m in monitors}) != len(monitors)
            or len({(m.kind, m.entity, m.ip, m.port) for m in monitors}) != len(monitors)):
        raise ValueError("duplicate_or_missing_monitor")
    for group in {m.entity_group for m in monitors if m.entity_group}:
        kinds = [m.kind for m in monitors if m.entity_group == group]
        if kinds.count("entity_availability") > 1 or sum(k != "entity_availability" for k in kinds) > 1:
            raise ValueError("duplicate_or_missing_monitor")
    return tuple(monitors)


# Space for the original selection plus one 128-bit approval per registry device.
MAX_ENTRIES = 12000
MAX_SETTINGS_BYTES = 65536 + 36 * MAX_ENTRIES


@dataclass(frozen=True)
class HealthSharing:
    system: bool
    failures: bool
    approvals: tuple[str, ...] = field(default=(), repr=False)
    batteries: bool = False
    threshold: int = 20

    @classmethod
    def read(cls, value):
        if value is None:
            return None
        if (not isinstance(value, dict) or type(value.get("system")) is not bool
                or type(value.get("failures")) is not bool):
            raise ValueError("invalid_settings")
        approvals = value.get("approvals")
        if (not isinstance(approvals, list) or len(approvals) > MAX_ENTRIES
                or any(not isinstance(a, str) or not re.fullmatch(r"[a-f0-9]{32}", a) for a in approvals)):
            raise ValueError("invalid_settings")
        batteries, threshold = value.get("batteries", False), value.get("threshold", 20)
        if type(batteries) is not bool or type(threshold) is not int or not 1 <= threshold <= 100:
            raise ValueError("invalid_settings")
        return cls(value["system"], value["failures"], tuple(approvals), batteries, threshold)


@dataclass(frozen=True)
class Selection:
    scope: tuple[str, ...]
    revision: str
    enabled: bool
    disable_pending: bool
    monitors: tuple[Monitor, ...]
    activation_generation: str | None = None
    health: HealthSharing | None = None



class Settings:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()

    def _read(self, identity):
        try:
            with self.path.open("rb") as handle:
                raw = handle.read(MAX_SETTINGS_BYTES + 1)
            saved = json.loads(raw) if len(raw) <= MAX_SETTINGS_BYTES else {}
            if identity is not None and saved["scope"] == list(identity.scope):
                if not is_id(saved["revision"]) or type(saved["enabled"]) is not bool or type(saved["disable_pending"]) is not bool:
                    raise ValueError()
                activation = saved.get("activation_generation")
                if activation is not None and not is_id(activation):
                    raise ValueError()
                return Selection(identity.scope, saved["revision"], saved["enabled"], saved["disable_pending"],
                                 parse_monitors(saved["monitors"], stored=True, v2=True), activation,
                                 HealthSharing.read(saved.get("health")))
        except FileNotFoundError:
            return None
        except (ValueError, KeyError, TypeError, RecursionError):
            pass
        self.path.unlink(missing_ok=True)
        return None

    def get(self, identity, *, for_preview=False):
        with self.lock:
            current = self._read(identity)
            if for_preview and identity is not None and current is None:
                # Even the first, still-disabled form belongs to a specific pairing.
                monitors = (Monitor(new_id(), "ha_api", "Home Assistant"),)
                current = Selection(identity.scope, new_id(), False, False, monitors)
                self._write(current)
            return current

    def _write(self, selection):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        v2 = (not any(m.kind == "ha_api" for m in selection.monitors) or
              any(m.registry_id or m.kind in V2_KINDS for m in selection.monitors))
        fd, temp = tempfile.mkstemp(prefix=".homeview-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({
                    "scope": list(selection.scope), "revision": selection.revision,
                    "enabled": selection.enabled, "disable_pending": selection.disable_pending,
                    "monitors": [item.local(2 if v2 else 1) for item in selection.monitors],
                    "activation_generation": selection.activation_generation,
                    "health": vars(selection.health) if selection.health else None,
                }, handle, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.path)
        finally:
            Path(temp).unlink(missing_ok=True)

    def apply(self, identity, body):
        with self.lock:
            current = self._read(identity)
            if not isinstance(body, dict):
                raise ValueError("invalid_settings")
            enabled = body.get("enabled")
            if enabled is False and set(body) == {"enabled"}:
                if current and current.enabled:
                    current = replace(current, revision=new_id(), enabled=False, disable_pending=True,
                                      activation_generation=None)
                    self._write(current)
                return current
            if enabled is not True or set(body) != {"enabled", "monitors", "revision"}:
                raise ValueError("invalid_settings")
            if current is None or body["revision"] != current.revision:
                raise ValueError("selection_changed")
            monitors = parse_monitors(body["monitors"], current.monitors)
            self.validate_labels(identity, monitors)
            return self._commit(current, monitors, None)

    @staticmethod
    def label_errors(identity, rows):
        private = {identity.token}
        for row in rows:
            for key in ("entity", "ip", "registryId", "deviceId"):
                value = row.get(key)
                if isinstance(value, str) and value:
                    private.add(value)
        supervisor_token = os.environ.get("SUPERVISOR_TOKEN")
        if supervisor_token:
            private.add(supervisor_token)
        errors = {}
        for index, row in enumerate(rows):
            label = row.get("label")
            if not valid_label_syntax(label) or any(secret in label for secret in private):
                errors[index] = "invalid_label"
            elif contains_network_address(label):
                errors[index] = "address_in_label"
        return errors

    @classmethod
    def validate_labels(cls, identity, monitors):
        errors = cls.label_errors(identity, [monitor.local(2) for monitor in monitors])
        if errors:
            raise ValueError(next(iter(errors.values())))

    def _commit(self, current, monitors, activation, health=None):
        limit = exceeded_limit(monitor_usage(monitors))
        if limit:
            raise ValueError(limit)
        if (current.enabled and current.monitors == monitors and current.activation_generation == activation
                and current.health == health):
            return current
        selected = Selection(current.scope, new_id(), True, False, monitors, activation, health)
        self._write(selected)
        return selected

    def commit(self, identity, revision, monitors, activation, health=None):
        with self.lock:
            current = self._read(identity)
            if current is None or current.revision != revision:
                raise ValueError("selection_changed")
            self.validate_labels(identity, monitors)
            return self._commit(current, monitors, activation, health)

    def acknowledge_disable(self, identity, revision):
        with self.lock:
            current = self._read(identity)
            if current and not current.enabled and current.revision == revision and current.disable_pending:
                self._write(replace(current, disable_pending=False))

    def clear(self):
        with self.lock:
            self.path.unlink(missing_ok=True)
