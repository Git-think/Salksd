# VLESS Reality / Xray compatibility correction

2026-12-07: the existing VLESS node connected with sing-box but failed with Xray.
Both live subscription formats contained the same address, port, UUID, SNI,
Reality public key, empty short ID and `xtls-rprx-vision` flow. The failure was
reproduced by independent local client processes using the existing server.

## Cause and minimal correction

The original `fp=chrome` default does not produce the same handshake in every
core. Xray 26.11.9 maps it to a recent Chrome profile advertising hybrid
X25519/ML-KEM. The legacy Reality dependency in the retained FreeBSD binary
accepts a classical X25519 server key share. sing-box 1.12.19 explicitly removes
X25519MLKEM768 from its Reality ClientHello. This explains why a working sing-box
connection did not establish compatibility with Xray.

Changing only the client fingerprint to `ios` made both cores connect. The name
selects a TLS ClientHello profile; it does not require an iOS device. Reality
public-key authentication stays enabled. An intentionally incorrect public key
was rejected with `REALITY: processed invalid connection`.

The generated VLESS default is now `ios`. Other outputs inherit the same value
from the native outbound instead of hardcoding another value. This correction
does not upgrade the server binary or change its name, download location,
cleanup behavior, protocol, SNI, ports, credentials or keys. HTTPS certificate
issuance, TUIC/HY2 trust settings, subscription URLs and routing rules are outside
this change. It does not claim additional resistance to network detection.

## Code changes

| File / function | Change |
|---|---|
| `unbound.sh` / `get_links()` | Initial VLESS URI uses `fp=ios`. |
| `lib/unbound-secure.sh` / `secure_render_payload()` | Set `ios` on VLESS; derive Base64 URI, native DTO and Mihomo client fingerprint from it. TUIC full-certificate fingerprints keep their original meaning. |
| `lib/unbound-secure.sh` / `secure_refresh_legacy()` | Refresh an existing VLESS URI with the former `fp=chrome` default to `fp=ios`; other explicit fingerprint values are preserved. |
| `tests/security.sh` | Check matching output formats, enabled verification, and migration of an old VLESS URI without changing its remaining parameters. |
| `tests/v2rayn_roundtrip.cs` | Run the real v2rayN VLESS importer, export/reimport and Xray outbound generator; check the fingerprint, SNI, public key and Vision flow. |

The shared library is embedded into both distributed files by the existing
builder. The `unbound` branch still contains only `unbound.sh` and
`unbound_start.sh`.

## Connection results

Tests used the existing HTTPS subscription, local loopback-only client listeners
and a real HTTPS request through the deployed VLESS node. No SSH command,
server restart, port change or identity update was needed for these tests.

| Client core | Fingerprint | Result |
|---|---|---|
| Xray 26.11.9 | `chrome` | Failed with EOF. |
| sing-box 1.12.19-neko-1 | `chrome` | HTTP 204. |
| Xray 26.11.9 | `hellochrome_120` | HTTP 204; diagnostic only, not a universal subscription value. |
| Xray 26.11.9 | `firefox` | Timed out; not used as the fix. |
| Xray 26.11.9 | `ios` | HTTP 204. |
| sing-box 1.12.19-neko-1 | `ios` | HTTP 204. |
| Mihomo v1.19.34 | `ios` | HTTP 204 and Reality authentication confirmed in the core log. |
| Xray 26.11.9, incorrect Reality public key | `ios` | Rejected; no HTTP success. |

These are real core connection tests, not a test of the user's installed GUI or
its exact bundled Xray version. Client configurations containing credentials
were supplied through stdin; Mihomo's temporary local configuration was removed
after its process exited. Stored diagnostics are redacted.

The v2rayN 7.25.6 source harness also passed import, export/reimport and actual
`CoreConfigV2rayService.BuildProxyOutbound` generation. The resulting Reality
settings retained `fingerprint: ios`, SNI, public key and Vision flow. Existing
TUIC/HY2 certificate and explicitly labelled compatibility profile checks passed
in the same run. This verifies the generator without claiming a GUI test.

## Client operation and rollback

After a deployment republishes the subscription, update the subscription and
activate the VLESS node again. For immediate manual use, edit the existing node's
TLS fingerprint from `chrome` to `ios`; keep its other fields unchanged. A future
subscription refresh replaces manual changes until the correction is deployed.

The local regression is `bash tests/security.sh`; baseline preservation is
`python3 tests/baseline.py`. To reproduce the network check, generate equivalent
Xray and sing-box clients from the same VLESS subscription, select `ios`, and
request `https://www.gstatic.com/generate_204` through each local SOCKS listener.
Repeat Xray with a different valid X25519 public key: the connection must fail.
Do not print or publish the actual subscription or client credentials.

Rollback restores the pre-deployment scripts and subscription publication from
the same backup. Neither correction nor rollback needs certificate, Reality key
or UUID rotation. Returning to `chrome` restores the reproduced Xray limitation.

## Primary source evidence

- Xray fingerprint mapping: `XTLS/Xray-core`, tag `v26.11.9`,
  `transport/internet/tls/tls.go`.
- Its uTLS dependency: `refraction-networking/utls`, commit
  `a13c59ffe98b`, `u_common.go` and `u_parrots.go`.
- The retained binary's legacy Reality dependency: `SagerNet/reality`, commit
  `ee17307e7691`, `tls.go`, including the X25519-only ServerHello check.
- sing-box's hybrid-group filtering: `SagerNet/sing-box`, tag `v1.12.19`,
  `common/tls/reality_client.go`.

Separately, the Telegram `tproxy-server` README states that the public `t.me`
frontend has not registered the `webproxy` route. The earlier example must not be
presented as a universally working import link. A supporting client may handle
`tg://webproxy` directly; ordinary MTProxy support does not establish support for
that separate WEB transport. No Telegram proxy was deployed by this correction.
