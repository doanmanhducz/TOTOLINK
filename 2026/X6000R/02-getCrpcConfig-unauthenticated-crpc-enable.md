# Report 02 — Unauthenticated CRPC Remote-Management Enablement via getCrpcConfig (X6000R)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | X6000R |
| Firmware | V9.4.0cu.1360_B20241207 |
| SHA-256 | `32f11a6f07b1d8e8598ae1a028d9dca58096a7d3b8e0677f5285db3672e051b6` |
| Binary | `/usr/sbin/shttpd` (endpoint `POST /cgi-bin/cstecgi.cgi`) |
| Function | `getCrpcConfig` (callback `0x004172e8`) |
| CWE | CWE-306 / CWE-862 |
| Auth required | No |
| CVSS 3.1 | 6.5 — AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (MEDIUM) |
| Firmware download | https://www.totolink.net/ (X6000R download page) |

## Summary

The `getCrpcConfig` topic of the X6000R web server is registered without authentication. Although named as a read ("get") handler, it has persistent side effects: when the CRPC remote-management client is disabled, it sets `system.crpc.enable=1`, commits the configuration and launches `/sbin/crpc`, then returns the CRPC status and portal URL. Any unauthenticated client that can reach the web interface can therefore switch on the vendor's remote-management tunnel client and obtain its metadata. `/sbin/crpc` implements a raw-TCP control protocol that can open and relay connections to local TCP services.

## Root Cause

### Vulnerability — state-changing handler without authentication

```
POST /cgi-bin/cstecgi.cgi  {"topicurl":"getCrpcConfig"}      (no cookie / token)
  -> dispatcher record 0x00449818, auth flag = 0
  -> callback 0x004172e8
     -> doSystem("crpc -c %s -m %s -v %s &")        start the CRPC client
     -> if system.crpc.enable == 0: set to 1 and commit  (persistent)
     -> read /tmp/crpc_url, return {"status","url","newPhoneUi"}
```

- The dispatcher entry for `getCrpcConfig` has auth flag `0`, so the central session/token check is skipped; the callback has no own check.
- `/sbin/crpc` connects over raw TCP (no TLS) to `svr.<url_postfix>` (`svr.crpc.totolink.cn` in the shipped config). Its frame parser `server_receive` (`fcn.004047d4`) handles "new local connection" frames that create local TCP sockets (`fcn.00403350`) and relay data (`fcn.00403bac`).

## PoC

### Environment

- Vendor `/usr/sbin/shttpd` (AArch64) executed under QEMU user-mode/PRoot in rootless user, network and PID namespaces.
- Requests are real HTTP requests to the emulated web server, sent **without any cookie, token or prior login**.
- Loopback / synthetic LAN addresses only; no physical router or external network was contacted. Synthetic data only.

### Step 1 — Initial state

The disposable configuration has `system.crpc.enable = 0`.

### Step 2 — Unauthenticated request

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Host: <router-ip>
Content-Type: application/json

{"topicurl":"getCrpcConfig"}
```

Response (HTTP 200):

```json
{"status":"1","url":"http://www.carystudio.com/router/wechatmanage/routerurl?url=","newPhoneUi":1}
```

### Verify

- `/etc/config/system` now contains `option enable '1'` for `crpc` (persistent change).
- `/tmp/run/crpc.pid` exists — the CRPC client was started.
- `/tmp/crpc_url` contains the generated device URL (`http://<id>.crpc.totolink.cn?mac=...`).

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/requests/getCrpcConfig.json` | Request body (`{"topicurl":"getCrpcConfig"}`) used against the emulated web server |
| `poc/run-qemu.sh` | Starts the vendor web server in the isolated QEMU/PRoot environment |

## Impact

- Unauthenticated, persistent configuration change: the vendor remote-management client is enabled and started without the owner's consent.
- Disclosure of the CRPC status and device portal URL.
- Expanded attack surface: the started client maintains a raw-TCP control channel able to open and relay connections to local TCP services on the router's network.

**Preconditions:** network access to the web management interface; no credentials.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode / PRoot, isolated namespaces (exact vendor web server) |
| Reproduction level | HTTP request to the vendor web server (end-to-end within the emulator) |
| Authentication used | None (no cookie / token) |
| Network isolation | Loopback-only / private namespace |
| Controls | Initial state recorded before the request |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/requests/getCrpcConfig.json`, `poc/run-qemu.sh` |

## Limitations

- No connection to the real CRPC service was made; whether an external party can then control the tunnel (server-side authentication and allowed destinations) was not tested.
- No OS command execution path was found in the CRPC frame parser.
- Behaviour on a physical device was not verified.

## Remediation

1. Require an authenticated session for `getCrpcConfig` / `getCrpcCfg`.
2. Make "get" handlers side-effect free; enabling remote management must be an explicit, authenticated, user-confirmed action.
3. Protect the CRPC transport with TLS and mutual authentication.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
