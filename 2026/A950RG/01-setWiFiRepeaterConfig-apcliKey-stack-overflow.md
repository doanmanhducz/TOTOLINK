# Report 01 — setWiFiRepeaterConfig Stack-based Buffer Overflow (A950RG)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | A950RG |
| Firmware | V4.1.2cu.5268_B20221104 |
| SHA-256 | `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f` |
| Binary | `/lib/cste_modules/wireless.so` |
| Function | `wireless.so:setWiFiRepeaterConfig` |
| CWE | CWE-121 |
| Auth required | Yes — authenticated (valid web session) |
| CVSS 3.1 | 7.2 — AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (HIGH) |
| Firmware download | https://www.totolink.tw/support_view/A950RG |

## Summary

`wireless.so:setWiFiRepeaterConfig` copies the request's `apcliKey` into a stack buffer with unbounded `strcpy` in WEP key-format `0`. The copy starts at function-frame offset `sp+0x200`; saved `$ra` is at `sp+0x26c`, so 108 input bytes reach it. With `108*A + BBBB`, isolated QEMU reported `r31=pc=0x42424242`. A second harness mode returned into a null-free MIPS proof stub and printed `RPT_EXEC_OK`.

## Root Cause

### Vulnerability — Stack-based Buffer Overflow in `wireless.so:setWiFiRepeaterConfig`

```
input: apcliKey
  -> apcliKey (attacker-controlled)
  -> wireless.so:setWiFiRepeaterConfig  [/lib/cste_modules/wireless.so]
  -> stack-based buffer overflow
```

#### Root cause and access path

- Handler: `wireless.so:setWiFiRepeaterConfig`, Ghidra `0x1286c` (ELF offset `0x286c`).
- Vulnerable copy: Ghidra `0x13100` (ELF offset `0x3100`), with destination `sp+0x200` and `apcliKey` as source.
- Function frame: `sp-0x270`; saved `$ra` at `sp+0x26c`; overwrite distance is `0x6c` (108 bytes). No stack-cookie check or bounded-copy call appears in the function.
- The shipped `cstecgi.cgi` and `wireless.so` advertise an RWX stack (`PT_GNU_STACK` is `RWE`). This is a build property; the proof does not establish a reliable device-side stack address.
- The UI in `web_cste/opmode.asp` posts `topicurl=setting/setWiFiRepeaterConfig` and includes a session token. This ordinary topic is not in the main CGI's token-exempt list. The normal route therefore requires a valid management session.

## PoC

### Environment

- Vendor firmware rootfs executed under QEMU user-mode in a disposable, rootless sandbox.
- Loopback-only / private network namespace; no physical or internet-facing router was contacted.
- Synthetic configuration values and harmless marker commands only.

### QEMU validation

Run the disposable exact-module harness with `python3 poc/repro_repeater_apclikey_overflow_qemu.py MODE`:

- `MODE 0`, short WEP key `abcde`: handler returned; no proof marker.
- `MODE 3`, `108*A + BBBB`: QEMU GDB stopped on SIGSEGV with `r31=0x42424242` and `pc=0x42424242`.
- `MODE 4`, null-free MIPS proof stub in `apcliKey`: the handler's copy executed in the disposable guest, then the stub wrote `RPT_EXEC_OK` to stdout and exited.

Mode 4 includes a transparent test-only `strcpy` interposer. It resolves and calls the exact target uClibc `strcpy`, but first replaces the four saved-return bytes in the fixture string with the actual destination address. This is debugger-equivalent stack calibration; it proves code execution after the overflow in this harness, not an unassisted or reliable HTTP exploit. The handler is called directly with fixture-backed request/MIB APIs; this bypasses JSON parsing, the CGI dispatcher, and its session check. No flash-writing, device, or external-network path is involved.

HTTP-shaped request for later authenticated route validation (not sent):

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Content-Type: application/json
Cookie: SESSION_ID=<valid-session>

{"topicurl":"setting/setWiFiRepeaterConfig","token":"<valid-session>","apcliSsid":"research-ssid","apcliBssid":"00:11:22:33:44:55","apcliChannel":"1","apcliAuthMode":"WEP","apcliEncrypType":"WEP","apcliKeyFormat":"0","apcliKey":"<108-byte-offset-probe>","operationMode":"2","wifiIdx":"0"}
```

For saved-return-address control, the direct harness replaces `<108-byte-offset-probe>` with `108*A + BBBB`. The example request has not been delivered through Lighttpd/CGI; token acceptance, JSON handling, and live AP-MIB behavior remain untested.

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/repro_repeater_apclikey_overflow_qemu.py` | Reproduction harness for F19 |

## Impact

Stack-based Buffer Overflow in `wireless.so:setWiFiRepeaterConfig`.

**Preconditions:** valid web session required; attack vector: remotely.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode, isolated sandbox |
| Network isolation | Loopback-only / private namespace |
| Controls | Benign-input control described in PoC |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/repro_repeater_apclikey_overflow_qemu.py` |

## Remediation

1. Replace `strcpy`/`strcat`/`sprintf` with bounded variants (`snprintf`, `strlcpy`) sized to the destination.
2. Reject inputs longer than the documented field length before copying.
3. Build with stack protector, non-executable stack and ASLR.
4. Restrict the management interface to trusted networks.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
