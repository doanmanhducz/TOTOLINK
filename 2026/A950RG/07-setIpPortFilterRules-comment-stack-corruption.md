# Report 07 — setIpPortFilterRules comment Stack-based Buffer Overflow (A950RG)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | A950RG |
| Firmware | V4.1.2cu.5268_B20221104 |
| SHA-256 | `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f` |
| Binary | `/lib/cste_modules/firewall.so` |
| Function | `firewall.so:setIpPortFilterRules` |
| CWE | CWE-121 / CWE-120 |
| Auth required | Yes — valid web session |
| CVSS 3.1 | 4.9 — AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H (MEDIUM) |
| Firmware download | https://www.totolink.tw/support_view/A950RG |

## Summary

`firewall.so:setIpPortFilterRules` appends the request field `comment` with `strcat` into a 64-byte stack buffer and then copies that buffer with `strcpy` into a second stack region that overlaps the source 73 bytes higher. Neither operation checks the length. A long comment overflows the first buffer and makes the overlapping `strcpy` keep re-reading the data it is overwriting, smashing the stack until the process faults. A short comment returns normally. An authenticated attacker can crash the management service.

## Root Cause

### Vulnerability — unbounded `strcat` + overlapping `strcpy` on the stack

```
POST /cgi-bin/cstecgi.cgi  {"topicurl":"setting/setIpPortFilterRules", ..., "comment":"<long>"}
  -> comment (attacker-controlled)
  -> firewall.so:setIpPortFilterRules (Ghidra 0x15244, frame 0x128, $ra at sp+0x124)
  -> strcat(local_10c @ sp+0x1c [64 bytes], comment)        (0x15568)
  -> strcpy(&local_c4 + 1 @ sp+0x65, local_10c)             (0x15580)  <- dst overlaps src (+73)
  -> stack overwritten up to and beyond the saved $ra slot -> crash inside strcpy
```

- No length check is applied to `comment`.
- The overlapping copy is undefined behaviour and self-propagates stack contents.
- `setting/setIpPortFilterRules` is subject to the CGI session-token check, so a valid session is required.

## PoC

### Environment

- Vendor firmware rootfs executed under QEMU user-mode in a disposable, rootless sandbox.
- The vulnerable handler is invoked directly from the exact vendor module, with request and AP-MIB APIs backed by test fixtures.
- Loopback-only / private network namespace; no physical or internet-facing router was contacted.

### Step 1 — Benign control

```sh
python3 poc/repro_ipportfilter_overflow_qemu.py
```

Protocol `ALL`, a standard address/port set and `comment=ok`: the handler returns normally.

### Step 2 — Overflow

The same script then sends a 380-byte `comment`. QEMU faults inside the vendor uClibc `strcpy`:

```
PC  = 0x2b33a23c   (inside strcpy)
$ra = 0x2b388588   (copy routine return site)
saved-$ra stack slot of setIpPortFilterRules = 0x42424242 ("BBBB")
```

### Request shape

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Host: <router-ip>
Content-Type: application/json
Cookie: SESSION_ID=<valid-session>

{"topicurl":"setting/setIpPortFilterRules","token":"<valid-session>","protocol":"ALL", <address/port fields as sent by the web UI>, "comment":"<380 bytes>"}
```

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/repro_ipportfilter_overflow_qemu.py` | Exact-module harness: benign control and overflow |
| `poc/a950rg_ipportfilter_harness.c`, `poc/a950rg_ipportfilter_fixture.c` | Harness and fixture sources |
| `poc/run_ipportfilter_handler_gdb_lab.sh` | GDB lab runner |

## Impact

- Stack buffer overflow in the management service; the saved return address slot is overwritten with attacker data.
- Denial of service: the request handler crashes.

**Preconditions:** valid web session; access to the management interface.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode, isolated sandbox (exact vendor module) |
| Reproduction level | Handler-level (direct invocation of the vulnerable function) |
| Full HTTP path | Not demonstrated |
| Network isolation | Loopback-only / private namespace |
| Controls | `comment=ok` returns normally |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/repro_ipportfilter_overflow_qemu.py` |

## Limitations

- Reproduced at handler level; the request was not delivered end-to-end through lighttpd, the CGI dispatcher and session validation.
- The process faults inside `strcpy` before the function returns, so control of the program counter was not achieved; the demonstrated impact is a crash.
- Behaviour on a physical device was not verified.

## Remediation

1. Replace `strcat`/`strcpy` with bounded copies sized to each destination and never copy between overlapping buffers.
2. Reject `comment` values longer than the documented limit on the server side.
3. Build with stack protector, non-executable stack and ASLR; restrict the management interface to trusted networks.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
