# P33 and P45 handoff: files of the application, read offline

Branch `claude/r9c-offline-files`, from `f634a3a`. Two repairs, P33 and P45 are built. `python -m harness.app_files FILE ...
[--json FILE] [--target URL --out FILE]`; how to use it: USER_MANUAL.md section 9.

## Repairs
- `soap_action` (5ba71a1): a crossed answer waits until another account of the run shows the refused operation's own fields. No request
  more, at most 20 as before. The new test fails on the old code.
- `verb_tamper` (49fe02f): a role that holds a list of answers counts as refused. Where the caller may read the page (GET or HEAD, no path that
  reads like a change), the first of at most three other identities that is refused takes its place: 1 to 3 requests more, only then. A
  write is never sent again as somebody else, so a refused write whose capture is the allowed account's stays unasked.

## `harness/app_files/` (config: `app_files.*`; no new class, no golden file, no catalog row)
- `box.py`: limits, and our own readers of zip, tar, cpio, asar, gzip, xz, bzip2, zstd, LZMA. `reading.py`: the kind of a file by its content,
  never by its name. `texts.py`: routes, secrets. `report.py`, `crawl.py` (`--out`: at most 200 GET routes of the target). Then one module a kind.
- Nothing is sent by any of it; nothing of a file is run or written to the disk.
- Words: "shown by the file", "lead", "looks like an example". Secrets: kind, place, masked form; none is tried.

## Deviations
1. The brief wants a temporary folder that is removed. Nothing is written at all: everything is read in memory. An entry can then leave no folder.
2. Parts are compared with `github_advisories.snapshot_path` only: the online lookup would send names from a private program.
3. The findings stay in the report of the command. They do not go into the store or an engagement; routes do, by `--out`.
4. A finding for several programs is one row for each missing protection.

## Checked with real files (in a scratch folder, nothing kept)
- Electron: draw.io 24.7.17 (Mac, 135 MB), MarkText 0.17.1 (Windows, 110 MB): each finding on draw.io's preload script was read by hand.
- Android: NewPipe 0.27.2 against androguard: the same exported parts, 1,041 packed XML files read, none of 84,533 texts of the code
  missing. The same app in the form of a bundle (aapt2 convert): the same seven findings. iOS: UTM SE 4.5.4 (217 MB).
- Solidity: OpenZeppelin 4.9.6 (no false finding), Uniswap v2 core.
- Programs: 1,210 of this machine against readelf (NX, PIE, RELRO, canary): 37 differ, all in the canary only: files
  without one whose table of strings does not name libc, where nothing is said on purpose. 57 Windows and Mac files against lief: none differs.
- SquashFS from mksquashfs with gzip, xz, zstd, not packed, without fragments: every file and link the same. The Home Assistant image
  (240 MB): read; its kernel (LZO) and EROFS part are not, and the report names them.
- Captures of real libraries on loopback, as pcap and pcapng: pymodbus, python-snap7, asyncua, pyftpdlib, http.server, dnp3-python, bacpypes3 (packets).
- Time: about 0.2 s for each unpacked MB; the largest took 78 s and 1 GB of memory (with the P33 readers alone for the iOS app).
- 1,000 damaged files of each of 22 forms: no crash, no file opened. 10 MB of the worst text for each search: in proportion.
- Twenty conditions removed on purpose: 17 were caught, tests were added for the other three, now all are.

## Not checked, and limits
- No real AAB from a store, no signed iOS app of a store, no contract compiled with solc. No image with vendor LZMA in SquashFS.
- Not read, but named: LZO, LZ4, UBI, JFFS2, CramFS, EROFS, ext, S7comm-plus, protected OPC UA. Shrouded or packed programs say little.
- A Boolean of the manifest that a resource holds is named and not looked up. `shell.openExternal` is always a lead.
- Minified scripts: the names of settings survive, "a check is near" is a guess within 600 characters.
- Contracts: "shown" only where no condition stands before the act; behind one it is a lead. In a test, a mock, a script or a document it is a
  small lead (a chain key in a deployment script stays shown). A key that reads like a sentence is not recognised.
- Logins are recognised by port or form; HTTP/2 and WebSocket are not read. 200 kB of each side of a connection are kept.
- A crafted program can hide a value from every search by building it while it runs.

## Changelog lines
- New: `python -m harness.app_files` reads programs (Electron, Android, iOS), contracts, firmware, network captures and binaries offline.
- Fixed: `soap_action` confirms where only the refused account's capture of the operation is there.
- Fixed: `verb_tamper` sees a refusal between two accounts of one role, and judges it whichever account comes first.

## Verification (Python 3.14.6, requirements.lock, requirements-lint.txt, playwright 1.63.0)
- Touched and neighbouring modules, ruff, mypy, import rules, settings stub, error policy, history references: green.
- Full suite, `python -m harness.suite full --strict-skips`, once, on `fc1984f`: **exit 1**: 809 modules, 12,321 tests, 10 skipped (none beyond the
  allowlist), 1 module failed; `testing/` 445, `evaluation_integrity/` 60 and pytest-native 38 passed. The failure: `test_coverage_split`, because
  `coverage_model` did not name the new helper `_seen_statuses`. Repaired in `c0d414a` (one name in an import); then that module and all
  94 that use the coverage model or tracker are green, with ruff, mypy and the import rules. The full suite has not run again since.
- Not run: Windows, a live target.

## Exact next step
Merge into the round's branch; then the full suite there and one Windows run.
