# Report 02 — setPortForwardRules Stack-based Buffer Overflow (A950RG)

| Field | Details |
|---|---|
| Vendor | TOTOLINK |
| Product | A950RG |
| Firmware | V4.1.2cu.5268_B20221104 |
| SHA-256 | `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f` |
| Binary | `/lib/cste_modules/firewall.so` |
| Function | `firewall.so:setPortForwardRules` |
| CWE | CWE-121 |
| Auth required | Yes — authenticated (valid web session) |
| CVSS 3.1 | 7.2 — AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (HIGH) |
| Firmware download | https://www.totolink.tw/support_view/A950RG |

## Summary

`firewall.so:setPortForwardRules` copies the request's `comment` using an unbounded `strcpy` into a 32-byte stack local. In the exact A950RG V4 5268 handler, 76 bytes reach the saved `$ra`; a direct QEMU harness with `76 * "A" + "BBBB"` stops with `$ra=pc=0x42424242`. The benign control returns normally. This proves handler-level control-flow corruption, not a reliable exploit.

## Root Cause

### Vulnerability — Stack-based Buffer Overflow in `firewall.so:setPortForwardRules`

```
input: comment
  -> comment (attacker-controlled)
  -> firewall.so:setPortForwardRules  [/lib/cste_modules/firewall.so]
  -> stack-based buffer overflow
```

#### Root cause and access path

- **Sample:** A950RG V4 `V4.1.2cu.5268_B20221104`, SHA-256 `fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f`; MIPS32 little-endian.
- **Handler:** `firewall.so:setPortForwardRules`, Ghidra `0x14b50` (ELF `0x4b50`). The handler parses the request's forwarding fields and copies `comment` to a stack buffer without checking its length. The measured distance from the destination to saved `$ra` is 76 bytes.
- **Mitigations:** no canary check was identified; `firewall.so` metadata reports `canary=false`, `nx=false`, and a writable/executable stack. No code execution was shown.
- **Authentication:** ordinary `setting/setPortForwardRules` is subject to the main CGI session-token gate. F21 proves that the separate `UploadCustomModule` query alias can invoke `setUpgradeFW`; the F26-specific HTTP route was not tested.

## PoC

### Environment

- Vendor firmware rootfs executed under QEMU user-mode in a disposable, rootless sandbox.
- Loopback-only / private network namespace; no physical or internet-facing router was contacted.
- Synthetic configuration values and harmless marker commands only.

### PoC and validation

Run from the repository root:

```sh
python3 poc/repro_portforward_overflow_qemu.py
```

The script builds a fixture-backed direct-handler harness using the exact firmware module and target uClibc in a disposable QEMU rootfs. A short comment returns normally. The long comment has 76 `A` bytes followed by `BBBB`; QEMU GDB reports `r31=pc=0x42424242`.

### Oracle scripts

| File | Purpose |
|---|---|
| `poc/repro_portforward_overflow_qemu.py` | Reproduction harness for F26 |

## Impact

Saved-return-address control is confirmed only at handler level. No HTTP-positive route, ROP, command execution, physical-device behavior, or stable exploitability was demonstrated. The normal handler route is session-gated.

**Preconditions:** valid web session required; attack vector: remotely.

## Validation

| Item | Status |
|---|---|
| Environment | QEMU user-mode, isolated sandbox |
| Network isolation | Loopback-only / private namespace |
| Controls | Benign-input control described in PoC |
| Data | Synthetic only |
| Physical device tested | No |
| Evidence artifacts | `poc/repro_portforward_overflow_qemu.py` |

## Remediation

1. Replace `strcpy`/`strcat`/`sprintf` with bounded variants (`snprintf`, `strlcpy`) sized to the destination.
2. Reject inputs longer than the documented field length before copying.
3. Build with stack protector, non-executable stack and ASLR.
4. Restrict the management interface to trusted networks.

## Credit

- Please credit: doanmanhducz (Dokja Doan)
