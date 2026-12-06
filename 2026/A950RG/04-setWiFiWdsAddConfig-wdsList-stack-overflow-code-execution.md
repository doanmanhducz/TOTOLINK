# Report 04 — setWiFiWdsAddConfig wdsList Stack-based Buffer Overflow (A950RG)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | A950RG |
| Firmware | V4.1.2cu.5268_B20221104 |
| SHA-256 | `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f` |
| Binary | `/lib/cste_modules/wireless.so` |
| Function | `wireless.so:setWiFiWdsAddConfig (libcstelib.so:checkVar)` |
| CWE | CWE-121 |
| Auth required | Yes — authenticated (valid web session) |
| CVSS 3.1 | 7.2 — AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (HIGH) |
| Firmware download | https://www.totolink.tw/support_view/A950RG |

## Summary

The WDS handler passes attacker-controlled `wdsList` through `libcstelib.so:checkVar`, which accepts strings up to 127 bytes and copies them into a 32-byte stack subregion without checking the destination capacity. The handler then tokenizes on `:` and appends the token with `strcat` into a 32-byte stack buffer. In an exact-handler QEMU harness, a 64-byte all-text test overwrote the saved `$ra`; GDB reported `r31=pc=0x42424242`. A separate marker-only payload made the target uClibc `system()` execute a shell command and create `/tmp/a950rg-wds-marker`. That execution proof used raw bytes accepted by target cJSON and explicitly zeroed the four-byte stack gap before the local destination to terminate the helper's over-read. This stack-gap setup is a harness condition, not request-controlled evidence.

## Root Cause

### Vulnerability — Stack-based Buffer Overflow in `wireless.so:setWiFiWdsAddConfig (libcstelib.so:checkVar)`

```
input: wdsList
  -> wdsList (attacker-controlled)
  -> wireless.so:setWiFiWdsAddConfig (libcstelib.so:checkVar)  [/lib/cste_modules/wireless.so]
  -> stack-based buffer overflow
```

#### Root cause and access path

- Handler: `wireless.so:setWiFiWdsAddConfig`, Ghidra `0x16b44` (ELF offset `0x6b44`).
- Helper: `libcstelib.so:checkVar`, Ghidra `0x16cb0` (ELF offset `0x6cb0`). It accepts `strlen(input) < 0x80`, uses 128-byte temporaries, then copies the result into its caller-provided `param_3` without knowing that the handler supplied only `aiStack_90+3`, a 32-byte remaining region.
- The handler uses a `0xa8`-byte frame. Its `uStack_40` destination begins at frame offset `0x68`; saved `$ra` is at `0xa4`, 60 bytes after the destination. The handler appends each colon-delimited token with unbounded `strcat` and only afterwards checks that the resulting string length is 12.
- `wireless.so`, `libcstelib.so`, and the vendor `cstecgi.cgi` declare `PT_GNU_STACK RWE`. No `__stack_chk` import/check was found in these binaries.
- The ordinary `setting/setWiFiWdsAddConfig` topic is session-gated. On 2026-10-05, a no-cookie `action=upload` query published the exact `setWiFiWdsAddConfig` topic with `wdsList`, `addEffect`, `wifiIdx`, and `comment` fields. Both a benign WDS-list value and the 60-`A` plus `BBBB` overwrite value timed out without a backend reply or captured GDB fault. This supersedes the earlier attempt that faulted before MQTT, but does not establish handler execution or a route-level overflow.

## PoC

### Environment

- Vendor firmware rootfs executed under QEMU user-mode in a disposable, rootless sandbox.
- Loopback-only / private network namespace; no physical or internet-facing router was contacted.
- Synthetic configuration values and harmless marker commands only.

### Reproduction artifacts

- `poc/a950rg_wdsheap_fixture.c`
- `poc/a950rg_wdsheap_harness.c`
- `poc/repro_wds_heap_oob_qemu.py`
- `poc/a950rg_wds_marker_fixture.c`
- `poc/a950rg_wds_stackexec_marker_harness.c`
- `poc/run_wds_marker_gdb_lab.sh`
- `poc/repro_wds_stackexec_marker_qemu.py`

### Negative controls

### Saved-return-address control

```sh
python3 poc/repro_wds_heap_oob_qemu.py 0 0 64
```

The exact target cJSON and `wireless.so` handler receive 60 `A` bytes followed by `BBBB` in `wdsList`.

### Marker-only command execution

```sh
python3 poc/repro_wds_stackexec_marker_qemu.py
```

The harness builds a request-shaped JSON body containing 64 raw bytes, confirms target cJSON preserves all 64 bytes, invokes the exact handler, and uses a short MIPS stub to call the exact target uClibc `system()` with `echo A950RG_WDS_QEMU_MARKER > /tmp/a950rg-wds-marker #`.

**Scope limit:** before invoking the handler, the harness zeroes the four bytes between the `checkVar` output and `uStack_40`. Without this initialization, the helper's non-NUL-terminated 64-byte copy can make `strcat` continue into stale stack data; the marker run therefore proves code execution under the recorded exact-handler stack condition, not a standalone request exploit. The harness stubs request/AP-MIB functions and calls the module directly; it bypasses HTTP, MQTT, session validation, and the real service caller. QEMU captured a later SIGSEGV after marker creation, so normal handler/process completion is not claimed.

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/a950rg_wds_marker_fixture.c` | Reproduction harness for F32 |
| `poc/a950rg_wds_stackexec_marker_harness.c` | Reproduction harness for F32 |
| `poc/a950rg_wdsheap_fixture.c` | Reproduction harness for F32 |
| `poc/a950rg_wdsheap_harness.c` | Reproduction harness for F32 |
| `poc/repro_wds_heap_oob_qemu.py` | Reproduction harness for F32 |
| `poc/repro_wds_stackexec_marker_qemu.py` | Reproduction harness for F32 |
| `poc/run_wds_marker_gdb_lab.sh` | Reproduction harness for F32 |

## Impact

The saved-return-address overwrite is confirmed. Target-uClibc command execution is also demonstrated in the explicitly initialized handler harness. The normal web topic requires a session. Although the shared no-token alias publishes a WDS request, its backend times out before an overwrite or command marker is observed; therefore there is no unauthenticated remote RCE finding for F32. If the actual management route accepts the payload and the service's stack has the required terminator layout, command execution would run with the handler process's privileges; QEMU did not establish the physical process UID. Full HTTP-to-handler evidence, actual caller stack layout, and device-side reliability are still required before claiming submit-ready RCE.

**Preconditions:** valid web session required; attack vector: remotely.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode, isolated sandbox |
| Network isolation | Loopback-only / private namespace |
| Controls | See Negative controls |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/a950rg_wds_marker_fixture.c`, `poc/a950rg_wds_stackexec_marker_harness.c`, `poc/a950rg_wdsheap_fixture.c`, `poc/a950rg_wdsheap_harness.c`, `poc/repro_wds_heap_oob_qemu.py`, `poc/repro_wds_stackexec_marker_qemu.py`, `poc/run_wds_marker_gdb_lab.sh` |

## Remediation

1. Replace `strcpy`/`strcat`/`sprintf` with bounded variants (`snprintf`, `strlcpy`) sized to the destination.
2. Reject inputs longer than the documented field length before copying.
3. Build with stack protector, non-executable stack and ASLR.
4. Restrict the management interface to trusted networks.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
