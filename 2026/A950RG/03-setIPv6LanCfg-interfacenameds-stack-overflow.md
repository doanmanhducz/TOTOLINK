# Report 03 — setIPv6LanCfg Stack-based Buffer Overflow (A950RG)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | A950RG |
| Firmware | V4.1.2cu.5268_B20221104 |
| SHA-256 | `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f` |
| Binary | `/lib/cste_modules/ipv6.so` |
| Function | `ipv6.so:setIPv6LanCfg -> set_DhcpSParam` |
| CWE | CWE-121 |
| Auth required | Yes — authenticated (valid web session) |
| CVSS 3.1 | 7.2 — AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (HIGH) |
| Firmware download | https://www.totolink.tw/support_view/A950RG |

## Summary

In A950RG V4 `V4.1.2cu.5268_B20221104`, `ipv6.so:setIPv6LanCfg` reaches `set_DhcpSParam` when `save` equals `Apply Changes` and `enable_dhcpv6s` is nonzero. The helper copies the request's `interfacenameds` field with unbounded `strcpy` into the handler's stack frame. A 335-byte value (331 `A` bytes followed by `BBBB`) overwrites saved `$ra`; GDB observed both `$r31` and `$pc` equal `0x42424242` in the exact module under QEMU.

## Root Cause

### Vulnerability — Stack-based Buffer Overflow in `ipv6.so:setIPv6LanCfg -> set_DhcpSParam`

```
input: interfacenameds
  -> interfacenameds (attacker-controlled)
  -> ipv6.so:setIPv6LanCfg -> set_DhcpSParam  [/lib/cste_modules/ipv6.so]
  -> stack-based buffer overflow
```

#### Root cause

- `ipv6.so:setIPv6LanCfg`, Ghidra entry `0x14d90`, allocates a `0x218`-byte frame and saves `$ra` at `sp+0x214`.
- It passes `&uStack_1e0` at `sp+0x38` to `set_DhcpSParam` (Ghidra entry `0x139ac`).
- `set_DhcpSParam` reads `interfacenameds` and performs `strcpy(param_4 + 0x91, value)`. The destination is therefore `sp+0xc9`; the saved-return-address distance is `0x214 - 0xc9 = 0x14b` (331 bytes).
- The adjacent `dnsaddr`, `addrPoolStart`, and `addrPoolEnd` fields also use unbounded copies in this helper. They are the same underlying stack-copy defect and are not counted as separate findings here.
- No stack-canary check was observed in the function, and the exact `ipv6.so` declares `GNU_STACK RWE`. The latter makes code execution a relevant escalation question, but this evidence does not prove a usable exploit or target-side RCE.

#### Authentication and reachability

The normal UI submits `setting/setIPv6LanCfg`; this topic is not in the main CGI no-token allowlist, so the ordinary route requires the session token. The exact-handler harness bypasses CGI and authentication. A handler-specific attempt through the `action=upload` alias did not publish to MQTT: Lighttpd/CGI faulted in QEMU at guest address `0x6`, including on the no-token control. Consequently, this report does not claim unauthenticated network reachability through the alias. The separate F21 alias-to-`setUpgradeFW` chain is independently confirmed and does not by itself prove this handler's route.

## PoC

### Environment

- Vendor firmware rootfs executed under QEMU user-mode in a disposable, rootless sandbox.
- Loopback-only / private network namespace; no physical or internet-facing router was contacted.
- Synthetic configuration values and harmless marker commands only.

### PoC and validation

The exact-build, direct-handler QEMU harness uses an inert request/MIB fixture and two modes:

```sh
python3 poc/repro_ipv6lan_overflow_qemu.py 0
python3 poc/repro_ipv6lan_overflow_qemu.py 1
```

Mode 0 uses `interfacenameds=br0` and returns normally. Mode 1 supplies 331 `A` bytes plus `BBBB`; captured QEMU registers show `r31=0x42424242` and `pc=0x42424242`. The runtime modifies neither `ipv6.so` nor the vulnerable copy. It stubs request, AP-MIB, shell, and persistence APIs to isolate the handler.

The HTTP-alias probe is available as:

```sh
python3 poc/probe_query_topic_auth_bypass_qemu.py setIPv6LanCfg save 'Apply%20Changes","interfacenameds":"<331 A bytes>BBBB'
```

That probe is currently blocked before MQTT by the QEMU CGI fault described above; the command is a reproduction attempt, not a successful HTTP PoC.

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/probe_query_topic_auth_bypass_qemu.py` | Reproduction harness for F28 |
| `poc/repro_ipv6lan_overflow_qemu.py` | Reproduction harness for F28 |

## Impact

Stack-based Buffer Overflow in `ipv6.so:setIPv6LanCfg -> set_DhcpSParam`.

**Preconditions:** valid web session required; attack vector: remotely.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode, isolated sandbox |
| Network isolation | Loopback-only / private namespace |
| Controls | Benign-input control described in PoC |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/probe_query_topic_auth_bypass_qemu.py`, `poc/repro_ipv6lan_overflow_qemu.py` |

## Remediation

1. Replace `strcpy`/`strcat`/`sprintf` with bounded variants (`snprintf`, `strlcpy`) sized to the destination.
2. Reject inputs longer than the documented field length before copying.
3. Build with stack protector, non-executable stack and ASLR.
4. Restrict the management interface to trusted networks.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
