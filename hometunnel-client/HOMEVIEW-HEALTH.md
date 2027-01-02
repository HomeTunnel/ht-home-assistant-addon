# Homeview home health contract

## Low battery extension for add-on 2.2.2

Deploy portal validation, storage and owner display before advertising
`lowBatteryVersion: 1` alongside `homeHealthVersion: 1` on V2 config, activation
and manifest responses. Without both integer capabilities, the add-on omits
the battery section and continues compatible checks. No new endpoints or
monitor slots are required.

With local consent, the optional `homeHealth.lowBatteries` snapshot uses
the same complete, truncated or unknown status, totals, ID and optional
label rules as failed devices. Each item has an opaque ID and an optional
reviewed label. When present, `batteryPercent` is a finite number from zero
up to but excluding 100. Its absence indicates an active binary low warning.
Never include a failure reason, raw identifier, threshold or inventory count
in this snapshot. Example for one numeric reading and one binary warning

```json
{
  "lowBatteries": {
    "status": "complete",
    "total": 2,
    "items": [
      {"id": "af120f3499887766554433221100abcd", "label": "Hall sensor", "batteryPercent": 12.5},
      {"id": "11223344556677889900aabbccddeeff"}
    ]
  }
}
```

Omission clears this snapshot. Suppress the snapshot during Core outages
and startup. Unknown or partial reports cannot establish recovery. Do not add
the count to individual monitor alerts because devices can overlap. Keep
the existing 65,536-byte report cap across both lists and all observations.

## Negotiate support

Advertise the integer field `homeHealthVersion: 1` on **every V2 config
response**, including GET config, POST activate and PUT monitors, once this
deployment can ingest and display the extension. Leave the policy, headers,
manifest and monitor limits unchanged. Older add-ons can ignore the field.

Accept an optional top-level `homeHealth` object on
`POST /api/devices/:deviceId/homeview/reports` for V2. Apply the existing
authentication, authorized HAOS binding, active consent, session, manifest
revision, sequence, deduplication, freshness, rate and 65,536-byte limits.
Derive home and device scope from the authenticated binding. Persist health
atomically with the accepted report. Never advance freshness on replay.

The following JSON is the new field inside an otherwise standard V2 report.

```json
{
  "homeHealth": {
    "backup": {
      "lastSuccessfulAt": "2026-11-19T01:01:00.000Z",
      "lastJobAt": "2026-11-20T01:02:00.000Z",
      "status": "failed"
    },
    "haos": {
      "version": "16.3",
      "latestVersion": "16.4",
      "pendingVersion": null,
      "status": "pending_update"
    },
    "failedDevices": {
      "status": "complete",
      "total": 1,
      "items": [
        {"id": "af120f3499887766554433221100abcd", "label": "Hall light", "reason": "disconnected"}
      ]
    }
  }
}
```

## Validate and store

Reject unknown properties. The original three keys are required when `homeHealth` is
present. The system checkbox controls `backup` and `haos` together. Both are
null when off. The independent device checkbox sends `failedDevices: null`
when off. Clear disabled sections immediately. Omitted `homeHealth` means
no current health snapshot. Keep previous data out of current results on a
new session or binding, local disable, pause, deletion or a legacy report.
Honor existing retention and deletion rules.

- Backup timestamps are nullable UTC ISO 8601 strings with milliseconds.
  Allow old backup dates, even when the enclosing report must be fresh.
  Reject future dates beyond the existing clock tolerance. Accept only
  `completed`, `failed`, `in_progress` or `unknown`. The job time is the
  latest known creation signal. Keep the newest confirmed successful timestamp
  within the active binding when a later job fails. A failed job must remain
  visible alongside the last success. Preserve distinct failure transitions
  using existing history conventions, without repeating them on each poll.
- Each OS version is null or matches
  `^[0-9]{1,4}(?:\.[0-9]{1,4}){1,2}(?:\.?(?:[ab]|rc|dev)[0-9]{1,8})?$`.
  Require a full match. Allow only `pending_update`, `up_to_date` or `unknown`.
  A non-null pending version means a reboot is pending.
- A device snapshot has `status`, `total` and `items`. For `complete`, the
  integer total equals the item count. For `truncated`, total exceeds the
  count. Both are bounded by 12,000. For `unknown`, total is null and items
  is empty. Require unique opaque IDs of 32 lowercase hexadecimal characters.
  Accept only `unavailable`, `disconnected` or `problem` as reasons. Optional
  labels must pass the existing V2 shared-label privacy and length checks.
  Never accept raw entity IDs, network addresses, exception text or arbitrary
  attributes. Keep sensitive fields and request bodies out of logs.

## Display and verify

Extend the owner-authorized home overview and its read API. Show last successful
backup, last job time and outcome, installed Home Assistant OS version, pending
update or up-to-date status, and a separate failed device count and list.
Format times in the viewer's locale. Use the reviewed label and short code
(first eight ID characters), or “Device” plus that code if no label was approved.
These devices do not create monitors or count against selection limits.

Show a clear empty state only for a fresh complete result with zero failures.
Show “Showing N of M” for truncated lists. Unknown, stale and truncated
snapshots must never imply recovery for missing devices. Respect Core outage
suppression for dependent data. Clear previous failures on a fresh complete
snapshot. Escape labels as text. Preserve existing mobile and desktop layouts.

Add contract fixtures and tests for the example, old clients, both opt-outs,
failure and recovery, duplicates, stale and invalid reports, oversized lists,
unknown states, unsafe labels, cross-home access, re-pairing, pause and
deletion. Run the repository's checks and report the changes and rollout steps.
