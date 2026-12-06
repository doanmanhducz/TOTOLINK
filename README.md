# TOTOLINK

Public advisories for issues found in TOTOLINK router firmware. Testing was isolated QEMU only. No physical router was contacted.

This page does not contain request samples.

## X6000R V9.4.0cu.1360_B20241207

| ID | Severity | Advisory | CVE |
|---|---|---|---|
| F01 | Critical 9.8 | [Unauthenticated Remote Command Execution via Stale-Session Takeover + Static-DHCP Injection](2026/X6000R/01-unauth-rce-chain.md) | [CVE-2026-138670](https://doanmanhducz.github.io/LOCKIN/writeups/cve-2026-138670-totolink-x6000r-unauth-rce/) |
| F02 | Medium 6.5 | [Unauthenticated CRPC Remote-Management Enablement via getCrpcConfig](2026/X6000R/02-getCrpcConfig-unauthenticated-crpc-enable.md) | Pending |
| F03 | Medium 6.5 | [Unauthenticated VPN Username Stack Buffer Overflow in vpn_server (setVpnAccountCfg)](2026/X6000R/03-setVpnAccountCfg-vpn_server-username-overflow.md) | Pending |
| F04 | Medium 5.3 | [Unauthenticated Stack Buffer Overflow in getInitCfg via Stored Language Setting](2026/X6000R/04-setLanguageCfg-getInitCfg-stack-overflow.md) | Pending |
| F05 | Medium 5.3 | [Unauthenticated Stack Buffer Overflow in delVpnAccountCfg](2026/X6000R/05-delVpnAccountCfg-stack-overflow.md) | Pending |

Vendor-confirmed fix: F01.

## A950RG V4.1.2cu.5268_B20221104

| ID | Severity | Advisory | CVE |
|---|---|---|---|
| F01 | High 7.2 | [setWiFiRepeaterConfig apcliKey Stack-based Buffer Overflow](2026/A950RG/01-setWiFiRepeaterConfig-apcliKey-stack-overflow.md) | Pending |
| F02 | High 7.2 | [setPortForwardRules comment Stack-based Buffer Overflow](2026/A950RG/02-setPortForwardRules-comment-stack-overflow.md) | Pending |
| F03 | High 7.2 | [setIPv6LanCfg interfacenameds Stack-based Buffer Overflow](2026/A950RG/03-setIPv6LanCfg-interfacenameds-stack-overflow.md) | Pending |
| F04 | High 7.2 | [setWiFiWdsAddConfig wdsList Stack-based Buffer Overflow](2026/A950RG/04-setWiFiWdsAddConfig-wdsList-stack-overflow.md) | Pending |
| F05 | High 8.0 | [cloudupdate_check Update-Response Command Injection](2026/A950RG/05-cloudupdate-response-command-injection.md) | Pending |
| F06 | Medium 4.9 | [setWiFiAclAddConfig comment Heap Memory Corruption](2026/A950RG/06-setWiFiAclAddConfig-comment-heap-corruption.md) | Pending |
| F07 | Medium 4.9 | [setIpPortFilterRules comment Stack-based Buffer Overflow](2026/A950RG/07-setIpPortFilterRules-comment-stack-corruption.md) | Pending |
| F08 | Medium 4.9 | [setWiFiWdsAddConfig comment Heap Memory Corruption](2026/A950RG/08-setWiFiWdsAddConfig-comment-cjson-cleanup-crash.md) | Pending |

Credit: Duc Doan  
Vendor contact: fae@zioncom.net
