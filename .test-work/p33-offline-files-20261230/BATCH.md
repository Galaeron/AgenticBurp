# P33 and P45: files of the application, read offline

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests only: files the operator hands over. Everything is an action of the operator (`python -m harness.app_files <file>`), nothing runs by itself. Round 9, one session: P33 first, then P45. Push after each kind of file.

## One reader for all
**The file is hostile.** Nothing of it is ever run, imported or loaded by a library that can run code (no pickle, no YAML tags, no macros). Unpacking by code of our own over the standard library: limits for size, number of entries, depth and ratio; no path out of the folder, no links; a temporary folder of the run that is removed. A broken file gives a result that says so. Parsers in Python; a tool that is missing (apktool, jadx, binwalk) is named and never needed.
What comes out: routes and hosts (as leads for the crawl, each asked of the scope; out of scope is listed, never contacted), secrets (kind, place and a masked form by the project's redaction; never the value), settings that are wrong, versions of parts (matched with the advisories the project already reads). Findings carry file and place; what only a file shows is confirmed by the file and says so, what needs the server stays a lead.

## P33: programs of the application
1. **Electron** (`asar`): `nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`, a preload that hands out too much, `shell.openExternal` with a foreign value, protocols it registers, update over http.
2. **Android** (APK, AAB): manifest (binary XML read by code of our own): `debuggable`, `allowBackup`, `usesCleartextTraffic`, exported parts without a permission, deep links, network configuration, provider paths; texts of `classes.dex` and `resources.arsc` for routes and secrets. **iOS** (IPA): `Info.plist` (binary form too), exceptions of ATS, schemes, entitlements.
3. **Web3** (Solidity source, ABI): only what reading shows for certain: `tx.origin` for permission, an unprotected `selfdestruct` or owner change, an old compiler, a private key in a script. Nothing is sent to a chain.

## P45: firmware, captures, binaries
1. **Firmware**: a container found by its signature (gzip, xz, zip, tar, SquashFS as far as Python can read it, cpio, U-Boot image); in it accounts with a fixed password hash (form and kind, never cracked), private keys, start scripts that open telnet, versions of known parts.
2. **Captures** (pcap, pcapng): protocols and hosts, logins in clear text (protocol and place, no password), Modbus, S7, DNP3, BACnet, OPC UA: which function was used, writes without a login as an observation. Read only; nothing is replayed.
3. **Binaries** (ELF, PE, Mach-O): protections (NX, PIE, RELRO, canary, CFG, signature), texts for hosts, versions and secrets.

## Look-alikes that stay unconfirmed
Test keys and example keys of a library, a hash of nothing, a route in a comment of a library, an empty or shrouded program, an exported part with a permission, a version text in a licence file, a zip bomb, an entry `../../x`, a link that points out, a file that claims to be another kind, a file cut in the middle.

## Limits
`app_files.*` in config.yaml: `max_file_mb`, `max_unpacked_mb`, `max_entries`, `max_depth`, `max_seconds`. Each reader takes time in proportion to the size: tested with 10 MB of the worst text.

## Tests and the real thing
Small files built by the test itself; no foreign binary in the repository. Check against real ones in your scratch folder: an Electron program from npm (`electron`, `@electron/asar` to build one), an APK built by the Android tools from Maven or taken from a GitHub release, Linux programs of this machine compared with `readelf` and `checksec`, a capture written by a library from PyPI, a firmware image of an open project from GitHub. Random damage to each kind of file: a thousand broken files a reader, no crash, no hang, nothing written outside the folder.
New classes and rows only where no class of the project fits; golden fixtures: additions only.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.

Token limit of the session: 350k, so no handover before that.

## One repair first
`soap_action` asks each account the agreeing requests. When the capture is the refused account's, the refused operation's own answer is not known, and a
crossed request that gets it under the other name counts for nothing (the npm package `soap` names the answer after the body). Another account of the run
that gets the operation in the same examination shows its fields: use them. Stay within the ceiling of 20 and add the case to `test_message_checks.py`.
