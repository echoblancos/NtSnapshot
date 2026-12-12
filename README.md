# NtSnapshot

LSASS process memory snapshot tool using direct NT syscalls and a custom minidump writer.

Full writeup : [EchoBlancos](https://echoblancos/tradecraft/ntsnapshot-lsass-dump/en)

## Features

- **No MiniDumpWriteDump** custom minidump format writer; DbgHelp.dll is never loaded
- **Direct syscalls** all NT API calls go through hand-written assembly stubs, bypassing userland hooks
- **XOR-encrypted output** dump file is XOR-encrypted on disk (key: `0xA5`)
- **No sensitive strings** target process name and API names are XOR-obfuscated in the binary
- **Randomized output** each run produces a unique filename in `%TEMP%`
- **Wide OS support** Windows 7 SP1 through Windows 11 24H2 / Server 2025

## Supported Windows Versions

| Version | Build |
|---|---|
| Windows 7 SP1 / Server 2008 R2 | 7601 |
| Windows 8 / Server 2012 | 9200 |
| Windows 8.1 / Server 2012 R2 | 9600 |
| Windows 10 (all) | 10240–19045 |
| Windows 11 21H2–24H2 | 22000–26100 |
| Windows Server 2016–2025 | 14393–26100 |

## Build

Cross-compile from Linux:

```bash
# Install dependencies
sudo apt install mingw-w64 nasm

# Build
chmod +x build.sh && ./build.sh
```

Output: `NtSnapshot.exe`

## Usage

Run in an **elevated** (Administrator) command prompt:

```
.\NtSnapshot.exe
```

The tool will:
1. Detect the OS version and select correct syscall numbers
2. Locate the target process via `NtQuerySystemInformation`
3. Open a handle with minimal access rights
4. Write an XOR-encrypted minidump to `%TEMP%\<random>.tmp`

## Decrypting the Output

```python
data = open('output.tmp', 'rb').read()
open('output.dmp', 'wb').write(bytes([b ^ 0xA5 for b in data]))
```

## Parsing the Dump

```bash
#KvcForensic
python3 -c "d=open('1EB85B8B.tmp','rb').read();open('dump.dec','wb').write(bytes([b^0xC8 for b in d]))"
KvcForensic_static --analyze-dump --input dump.dec --output result.txt --templates KvcForensic.json --format both --full --reveal-secrets"
```

## Disclaimer

This tool is intended for authorized security testing and research only. Use responsibly and only on systems you have explicit permission to test.
