# Vulnserver Buffer Overflow — Exploit Development Write-up

A stack-based buffer overflow exploit built against [Vulnserver](https://github.com/stephenbradshaw/vulnserver), an intentionally vulnerable TCP server used for learning Windows exploit development. This write-up documents the methodology I followed, from fuzzing to a working exploit that controls EIP.

> **Fill in the bracketed placeholders below with your actual values before publishing** — don't guess; the TODOs mark exactly what's missing.

## Environment

| | |
|---|---|
| Target | Vulnserver on Windows [TODO: version, e.g. 10 / 7] |
| Target IP | `[TODO]` |
| Debugger | Immunity Debugger + [mona.py](https://github.com/corelanc0d3r/mona) |
| Attacker tools | Python, SPIKE (`generic_send_tcp`) |

## Methodology

### 1. Command fuzzing (SPIKE)
Used `generic_send_tcp` with SPIKE scripts (`stats.spk`, `trun.spk`) to fuzz Vulnserver's commands and identify which one crashes the service. The `TRUN` command was found to be vulnerable.

### 2. Crash confirmation (`1.py`)
Sent an increasing-length buffer to `TRUN` to reproduce the crash and confirm it overwrites EIP.

### 3. Finding the EIP offset (`2.py`, `3.py`)
Sent a cyclic/non-repeating pattern, read the crashed EIP value in Immunity Debugger, and located the exact offset into the buffer where EIP is overwritten.
- **Offset:** `[TODO]` bytes

### 4. Bad character analysis (`4_bad_chars.py`)
Sent the full byte range (`\x01`–`\xff`) and compared the stack dump in Immunity Debugger against the expected bytes to identify which characters get mangled or terminate the buffer early (e.g. `\x00`).
- **Bad characters found:** `[TODO]`

### 5. Finding a JMP ESP (`5.py`, mona.py)
Used `!mona modules` to find a loaded module without memory protections (no ASLR/SafeSEH), then `!mona find -s "\xff\xe4"` to locate a reliable `JMP ESP` instruction to redirect execution into the buffer.
- **Module used:** `[TODO]`
- **JMP ESP address:** `[TODO]`

### 6. Final exploit (`6_exploit.py`)
Combined the offset, JMP ESP return address, a NOP sled, and generated shellcode (bad characters excluded) into a single payload sent to the `TRUN` command, achieving control of execution flow.
- **Payload used:** `[TODO — e.g. msfvenom windows/shell_reverse_tcp, calc.exe popper]`

## Result

`[TODO: describe the outcome — e.g. "achieved a reverse shell as the user running Vulnserver" — and reference the screenshots below]`

## Repository Contents

| File | Purpose |
|---|---|
| `generic_send_tcp`, `trun.spk`, `stats.spk` | SPIKE fuzzing scripts/binary used for initial command fuzzing |
| `1.py` | Crash reproduction |
| `2.py`, `3.py` | EIP offset discovery |
| `4_bad_chars.py` | Bad character identification |
| `5.py` | JMP ESP discovery support |
| `6_exploit.py` | Final working exploit |
| `mona.py` | Corelan's mona.py plugin for Immunity Debugger |

## Screenshots

`[TODO: add a one-line caption for each screenshot in /screenshots or the repo root, e.g. "EIP overwritten with 0x42424242", "Bad character comparison in the stack dump", "Shell obtained after running 6_exploit.py"]`

## References

- [Vulnserver (stephenbradshaw/vulnserver)](https://github.com/stephenbradshaw/vulnserver)
- [Corelan Team — Exploit writing tutorials](https://www.corelan.be/index.php/articles/)
