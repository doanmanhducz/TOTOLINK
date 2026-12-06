# Report 04 — setWiFiWdsAddConfig wdsList Stack-based Buffer Overflow (A950RG)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | A950RG |
| Firmware | V4.1.2cu.5268_B20221104 |
| SHA-256 | `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f` |
| Binary | `/lib/cste_modules/wireless.so, /lib/libcstelib.so` |
| Function | `wireless.so:setWiFiWdsAddConfig / libcstelib.so:checkVar` |
| CWE | CWE-121 |
| Auth required | Yes — valid web session |
| CVSS 3.1 | 7.2 — AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (HIGH) |
| Firmware download | https://www.totolink.tw/support_view/A950RG |

## Summary

`wireless.so:setWiFiWdsAddConfig` passes the request field `wdsList` through `libcstelib.so:checkVar`, which accepts strings up to 127 bytes and copies the result into a 32-byte stack region without knowing the destination size. The handler then appends colon-separated tokens with an unbounded `strcat` into another 32-byte stack buffer. 60 bytes reach the saved return address; with `60*A + BBBB` the exact vendor handler returned to `0x42424242` under QEMU.

## Root Cause

### Vulnerability — size-unaware copy in `checkVar` + unbounded `strcat`

```
POST /cgi-bin/cstecgi.cgi  {"topicurl":"setting/setWiFiWdsAddConfig", ...}
  -> wdsList (attacker-controlled, < 128 bytes accepted)
  -> libcstelib.so:checkVar (Ghidra 0x16cb0) copies into aiStack_90+3 (32 bytes left)
  -> wireless.so:setWiFiWdsAddConfig (Ghidra 0x16b44) strtok(':') + strcat into uStack_40 (frame +0x68)
  -> saved $ra at frame +0xa4 overwritten (offset 60)
```

- The length check (result must be 12 characters) is performed only after the copy.
- `wireless.so`, `libcstelib.so` and `cstecgi.cgi` declare `PT_GNU_STACK RWE`; no `__stack_chk` check was found.
- `setting/setWiFiWdsAddConfig` is not token-exempt, so a valid session is required.

## PoC

### Environment

- Vendor firmware rootfs executed under QEMU user-mode in a disposable, rootless sandbox.
- The vulnerable handler is invoked directly from the exact vendor module, with request and AP-MIB APIs backed by test fixtures.
- Loopback-only / private network namespace; no physical or internet-facing router was contacted.

### Step 1 — Saved return address overwrite

```sh
python3 poc/repro_wds_heap_oob_qemu.py 0 0 64
```

The exact vendor cJSON parser and handler receive `wdsList = 60*"A" + "BBBB"`. QEMU GDB reports:

```
r31 = 0x42424242
pc  = 0x42424242
```

### Step 2 — Execution after the overflow (harness-assisted)

```sh
python3 poc/repro_wds_stackexec_marker_qemu.py
```

A request-shaped JSON body with a 64-byte payload (preserved intact by the vendor cJSON parser) leads to a short MIPS stub calling the vendor uClibc `system()`, which creates `/tmp/a950rg-wds-marker`. For this step the harness initialises four bytes of stack between the `checkVar` output and the destination buffer so that `strcat` terminates.

### Request shape

The handler is reached through the authenticated management endpoint:

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Host: <router-ip>
Content-Type: application/json
Cookie: SESSION_ID=<valid-session>

{"topicurl":"setting/setWiFiWdsAddConfig","token":"<valid-session>","wifiIdx":"0","addEffect":"1","wdsList":"<60 bytes> + <return address>","comment":"wds"}
```

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/repro_wds_heap_oob_qemu.py` | Exact-module harness: `$ra` overwrite |
| `poc/repro_wds_stackexec_marker_qemu.py` | Exact-module harness: marker command after overflow |
| `poc/a950rg_wdsheap_harness.c`, `poc/a950rg_wdsheap_fixture.c` | Harness and fixture sources for the overwrite test |
| `poc/a950rg_wds_stackexec_marker_harness.c`, `poc/a950rg_wds_marker_fixture.c` | Harness and fixture sources for the marker test |
| `poc/run_wds_marker_gdb_lab.sh` | GDB lab runner |

## Impact

- Stack memory corruption in the management service, with control of the saved return address.
- Denial of service of the request handler.
- Because the stack is executable and no stack canary is present, arbitrary code execution in the context of the service is a plausible outcome; execution after the overflow was shown in the harness under the stack condition described in Step 2.

**Preconditions:** valid web session; access to the management interface.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode, isolated sandbox (exact vendor module) |
| Reproduction level | Handler-level (direct invocation of the vulnerable function) |
| Full HTTP path | Not demonstrated |
| Network isolation | Loopback-only / private namespace |
| Controls | N/A |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/repro_wds_heap_oob_qemu.py`, `poc/repro_wds_stackexec_marker_qemu.py` |

## Limitations

- Reproduced at handler level; the request was not delivered end-to-end through lighttpd, the CGI dispatcher and session validation.
- The code-execution step depends on a harness-initialised stack layout; reliable exploitation on a physical device was not demonstrated.
- The privilege level of the service process on a physical device was not verified.

## Remediation

1. Replace `strcpy`/`strcat`/`sprintf` with bounded variants (`snprintf`, `strlcpy`) sized to the destination.
2. Reject inputs longer than the documented field length on the server side before copying.
3. Build with stack protector, non-executable stack and ASLR.
4. Restrict the management interface to trusted networks.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
