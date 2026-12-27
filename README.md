# ObfShield v3

Single-file Windows PE protector (GUI + CLI). Input an x86/x64 EXE/DLL, get a hardened output with obfuscation, evasion, anti-debug, anti-VM, anti-analysis, persistence, and encryption.

Builder: Python 3 (stdlib only) + `mingw-w64` cross-compiler. Target: Windows x86 / x64.

[🤑Made By LILBIG4DEV🥹]

## Features

- **No IAT / API hashing** — ROR13 + PEB LDR walk, shuffled API table per build, runtime-XOR strings; output PE has an empty import directory.
- **Indirect syscalls (x64)** — `Zw*` SSN derivation by sorted export RVA (works on hooked ntdll) + `0F 05 C3` gadget jump.
- **Payload crypto** — ChaCha20 (random key/nonce per build) + LZSS compression; bound files encrypted with the same key.
- **VEH page vault** — mapped payload is re-encrypted per 4 KB page, marked `PAGE_NOACCESS`, decrypted on demand by a vectored exception handler.
- **Anti-debug** — `IsDebuggerPresent`, PEB `BeingDebugged`, `NtGlobalFlag`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess(DebugObjectHandle)`, QPC timing.
- **Anti-VM** — CPUID hypervisor/brand, RAM/CPU/disk/screen, VM processes, VM drivers, BIOS/SMBIOS manufacturer, MAC OUI.
- **Anti-analysis** — sleep fast-forward, cursor idle + uptime, parent-process check, jittered delay gate.
- **Anti-dump** — PE header wipe after mapping + page vault.
- **Persistence (opt-in)** — HKCU Run, `schtasks /sc onlogon`, Startup folder, Windows service (`sc create`), WMI event subscription; custom drop path / run value / task name; optional self-melt.
- **Output modes** — `inprocess` EXE, `hollowing` (suspended host), `dll`, `shellcode` (PIC raw binary).
- **Extras** — global mutex, block unsigned DLL injection (`ProcessSignaturePolicy`), polymorphic junk predicates, file binder with auto-drop/exec, donor icon + `VS_VERSION_INFO` cloning, JSON build profiles, 4-tab tkinter GUI.

## Install

Windows (with Python 3 + [mingw-w64](https://www.mingw-w64.org/)):

```bat
python3 obfshield.py payload.exe -o protected.exe --all
python3 obfshield.py --gui
```

Linux / WSL cross-build:

```bash
sudo apt install mingw-w64 python3
python3 obfshield.py payload.exe -o protected.exe --all
```

`stub_v3.c` is the C runtime template embedded in `obfshield.py`; edit it and re-sync `STUB_TEMPLATE` if changing the stub.

## CLI

```
usage: obfshield.py [-h] [input] [-o OUTPUT] [--gui] [--all]
                    [--anti-debug] [--anti-vm] [--anti-analysis] [--anti-dump]
                    [--delay] [--persistence] [--encryption] [--obfuscation]
                    [--compression] [--melt] [--indirect-syscall] [--api-hashing]
                    [--block-dll] [--veh-vault] [--mutex] [--binder]
                    [--no-<feature>] [--mode {inprocess,hollowing,dll,shellcode}]
                    [--host HOST] [--drop-path PATH] [--run-value NAME]
                    [--task-name NAME] [--persist-methods run,schtasks,startup,service,wmi]
                    [--bind FILE] [--bind-exec] [--donor EXE]
                    [--company STR] [--product STR] [--desc STR]
                    [--save-profile FILE] [--profile FILE]
```

Examples:

```bash
python3 obfshield.py payload.exe -o protected.exe --all
python3 obfshield.py payload.exe --all --mode hollowing --donor legit.exe
python3 obfshield.py payload.exe --all --persist-methods run,schtasks,wmi --drop-path "%APPDATA%\Update\svc.exe"
python3 obfshield.py payload.exe --all --bind note.pdf --bind-exec
python3 obfshield.py payload.exe --all --mode shellcode -o loader.bin
python3 obfshield.py --save-profile stealth.json --all --no-persistence
python3 obfshield.py payload.exe --profile stealth.json
```

## GUI

`python3 obfshield.py --gui` opens 4 tabs: **Build**, **Evasion**, **Payload / Persistence**, **Identity / Host**, with presets (All / Stealth / Minimal), profile load/save, and a build log. Persistence is opt-in by default in the GUI; `--all` enables everything.

## Releases / CI

`.github/workflows/build-release.yml` runs on pushes to `main`, on `v*` tags, and via manual dispatch. It installs `mingw-w64`, compiles temporary x86 + x64 payloads, protects them with `--all`, asserts both outputs have an empty import directory, deletes all temporary build files, and packages only the tool source + checksums into a GitHub Release when a `v*` tag is pushed (or on manual dispatch). No demo/sample binaries are included.

## Limits

Userland packer: a kernel debugger, a dump after the payload is mapped and executing, or a `VirtualAlloc` break still recovers the payload. Anti-VM/anti-debug are checks, not walls. The GUI requires `tkinter` on desktop Python; CI verifies the CLI build path only.

> For authorized testing / research / personal use only.
