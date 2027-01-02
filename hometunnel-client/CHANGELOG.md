# Changelog

## 2.2.2 — Homeview device alerts

- Show only affected devices in the local review. The inventory count stays local. Only reviewed names can accompany reports.
- Add opt-in low battery reporting across devices, with a configurable threshold that defaults to 20%. A compatible portal is required.
- Group Homeview settings by purpose and wrap long device and entity names on narrow screens.

## 2.2.1 — Homeview report recovery

- Allow local review and confirmation when the portal configuration has expired or is unavailable. Keep V2-only checks blocked on confirmed V1 portals.
- Continue selected checks if optional home health collection fails or the portal rejects an extended report with HTTP 400 or 413. Check consent again before a reduced report and retry the extension after five minutes.
- Show the last Homeview receipt and request failures separately from the tunnel heartbeat in the administrator panel.
- Clear the NetBird startup timeout when the agent observes a connected daemon.

## 2.2.0 — Homeview home health

- Share backup times and job status, Home Assistant OS version and update status with a compatible portal.
- Report failed or unresponsive devices outside the five selected device slots. The checkbox starts checked. Review the device names before confirming.
- Existing installations keep their previous sharing scope until an administrator reviews and saves the new settings.

## 2.1.6 — Home Assistant 2026.12 compatibility

- Default to userspace WireGuard so remote access works when Home Assistant Supervisor 2026.12 drops `NET_RAW` from apps.

## 2.1.5 — Homeview monitoring selections

- Show and enforce up to five Home Assistant devices and three local TCP services. Checks from the same device use one device slot.
- Suggest the Home Assistant device name as the shared label, with a custom label option and privacy validation during review.
- Keep draft selections through discovery refreshes, temporary Core outages, and expired confirmations.
- Preserve over-limit selections on upgrade and pause monitoring until a compliant selection is reviewed and confirmed.

## 2.1.4 — Homeview label compatibility

- Check shared labels for network addresses during preview, confirmation and reuse of saved settings.
- Stop repeating a rejected Homeview registration and let the owner correct and confirm the settings.

## 2.1.3 — Homeview privacy and arm64 build

- Cross-compile NetBird for arm64 without emulating the compiler that crashed during the 2.1.2 build.
- Keep discovered names local. Enter a shared label without IP addresses or hostnames before enabling a new entity check.

## 2.1.2 — Homeview V2

- Choose available Home Assistant entities from a searchable device picker. Review the shared labels and choose whether to include supported values such as door, light, switch or battery status.
- Enable the Home Assistant API check separately from entity monitoring and local TCP service checks.
- Activate Homeview from the add-on when the portal owner grants permission during pairing. Existing V1 selections keep their sharing scope.

## 2.1.1 — TLS trust store update

- Update the Python certificate trust bundle used for Homeview's HTTPS connection to the portal. The updated bundle removes the affected emSign root certificates.

## 2.1.0 — Homeview

- Opt in from the add-on to share selected Home Assistant, entity, battery and LAN TCP checks with your home's Homeview in the portal. Reporting works while NetBird is disconnected.
- Review the labels and checks before sharing. Changing the pairing invalidates an open sharing preview.
- LAN checks skip the connection when the permitted network or route cannot be determined and show an unknown result.

## 2.0.13 — Initial public release

- Discover Core upstream IP, port and TLS from authenticated Supervisor information, preserving legacy port 8123 support.
- Keep the proxy running during initial Core unavailability and recover through periodic resolution.

- Publish a fresh GPL-3.0-only source snapshot.
- Replace free-form application, Portal-response and browser-console logs with fixed structured events.
- Exclude credentials, network addresses, routes, response bodies, headers and exception text from add-on logs; suppress raw NetBird output.
- Remove public proxy diagnostics and automatic shared-LAN mDNS upstream fallback.
- Preserve per-peer P2P/relayed heartbeat reporting from 2.0.11.
- Update and hash-lock Python dependencies; add security regression tests and release checks.
- Update the base image and rebuild NetBird with patched gRPC; remove the unused inherited tempio utility.
