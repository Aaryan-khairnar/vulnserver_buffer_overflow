# Vulnserver Buffer Overflow — Exploit Development Write-up

A stack-based buffer overflow exploit built against [Vulnserver](https://github.com/stephenbradshaw/vulnserver), an intentionally vulnerable TCP server used for learning Windows exploit development. This write-up documents the full methodology from fuzzing to a working exploit that controls execution flow.

## Environment

| | |
|---|---|
| Target | Vulnserver on Windows 7 (SP1) |
| Target IP | `172.16.19.132` |
| Debugger | Immunity Debugger + mona.py |
| Attacker tools | Python 3, SPIKE (`generic_send_tcp`) |

## Methodology

### 1. Command fuzzing (SPIKE)
Used `generic_send_tcp` with SPIKE scripts (`stats.spk`, `trun.spk`) to fuzz Vulnserver's commands and identify which one crashes the service. The `TRUN` command was found to be vulnerable.

### 2. Crash confirmation (`1.py`)
Sent an increasing-length buffer (`b"A" * buffer_size`) to the `TRUN /.:/` command, incrementing by 100 bytes each iteration. The connection was refused once the crash threshold was exceeded, confirming the `TRUN` command is exploitable.

### 3. Finding the EIP offset (`2.py`, `3.py`)
Used a cyclic pattern to determine the exact offset where EIP is overwritten. Verified with `3.py` which sends `b"A"*2003 + b"B"*4` — the crash dump in Immunity Debugger showed `0x42424242` (the "B"s) at the EIP register, confirming the offset is **2003 bytes**.

### 4. Bad character analysis (`4_bad_chars.py`)
Sent the full byte range (`\x01`–`\xff`) as part of the `TRUN` payload. Compared the stack dump in Immunity Debugger against the expected bytes to identify which characters are filtered or terminate early. No bad characters were detected in the range `\x01`–`\xff`; `\x00` (the null terminator) was expected to be bad but was not tested explicitly; the exploit proceeds assuming no filtering beyond the null byte.

- **Bad characters found:** None (full `\x01`–`\xff` range passed through)

### 5. Finding a JMP ESP (`5.py`, mona.py)
Used `!mona modules` in Immunity Debugger to identify a module without ASLR or SafeSEH protections. Then used `!mona find -s "\xff\xe4"` to locate a `JMP ESP` instruction. The module `essfunc.dll` was found to contain a reliable `JMP ESP` at address **0x625011af**.

- **Module used:** `essfunc.dll`
- **JMP ESP address:** `0x625011af`

### 6. Final exploit (`6_exploit.py`)
Combined all components into a single payload sent to the `TRUN` command:

- **Offset:** 2003 bytes of `'A'` (`b"A"*2003`)
- **Return address:** `0x625011af` in little-endian: `b"\xaf\x11\x50\x62"`
- **NOP sled:** 32 bytes of `0x90` (`b"\x90"*32`)
- **Shellcode:** msfvenom-generated `windows/shell_reverse_tcp` with bad characters excluded

The final payload structure:
```
b"A"*2003 + b"\xaf\x11\x50\x62" + b"\x90"*32 + executable_code
```

This overwrites EIP with the JMP ESP address, slides execution through the NOP sled into the shellcode, and achieves remote code execution.

## Result

Successfully achieved a **reverse shell** as the user running Vulnserver. Execution flow was redirected via JMP ESP into the shellcode, providing a remote shell on the default meterpreter/reverse channel port.

![EIP overwritten with 0x42424242](./swappy-20261006_183928.png)
*Figure 1: EIP overwritten with 0x42424242 during crash confirmation*

![Bad character comparison in the stack dump](./swappy-20261006_185444.png)
*Figure 2: Bad character comparison in the stack dump*

![Shell obtained after running 6_exploit.py](./swappy-20261006_191405.png)
*Figure 3: Shell obtained after running 6_exploit.py*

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

| Screenshot | Description |
|---|---|
| `swappy-20261006_183746.png` | SPIKE fuzzing initial output |
| `swappy-20261006_183804.png` | SPIKE fuzzing continuation |
| `swappy-20261006_183928.png` | EIP overwritten with 0x42424242 |
| `swappy-20261006_184739.png` | Immunity Debugger module analysis |
| `swappy-20261006_185231.png` | Bad character analysis setup |
| `swappy-20261006_185444.png` | Bad character comparison results |
| `swappy-20261006_185751.png` | JMP ESP address confirmed |
| `swappy-20261006_190420.png` | Exploit payload delivery |
| `swappy-20261006_191250.png` | Early exploit verification |
| `swappy-20261006_191405.png` | Shell obtained after exploit |

## References

- [Vulnserver (stephenbradshaw/vulnserver)](https://github.com/stephenbradshaw/vulnserver)
- [Corelan Team — Exploit writing tutorials](https://www.corelan.be/index.php/articles/)
- [Mona.py — Immunity Debugger plugin](https://github.com/corelanc0d3r/mona)
