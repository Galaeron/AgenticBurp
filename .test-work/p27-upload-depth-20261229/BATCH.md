# P27: what an upload really does

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Built in one session with [P18b](../p18b-browser-storage-20261229/BATCH.md): P18b first.
Owner's decision D5 (2026-12-29): **harmless files only, removed afterwards; on practice targets only until the owner has reviewed one live trial.**

## Build 1: practice targets, one place for the rule
`engagement.practice_targets` (empty): hosts the operator owns for practice. One function says whether an address is one; every one of them has to be listed, a loopback address too (owner's side, 2026-12-29: a tunnel on 127.0.0.1 can lead elsewhere). Checks that carry "practice targets only" ask it at **every** send and refuse with a clear reason elsewhere; config cannot turn that off, only a code change
after the owner's review. P23 will use the same function.

## Build 2: in `file_upload_validator.py` or modules beside it, each with its own switch (off)
"Practice only" is marked (P). Every file is small, holds a random marker and computes at most the product of two random numbers: no command, no network call, no file access, no shell of any kind.
1. **Active content** (P) (CWE-434). A file in the language of the recognised platform that prints that product. Proven when the product comes back, and the same file under a harmless name comes back as text.
2. **Server settings** (P) (CWE-434). One per-folder settings file that maps one random, made-up extension to plain text or adds one harmless header; never one that makes files run. Proven when the header or type shows on our own file and is gone after removal.
3. **Archive paths** (P) (CWE-22). A ZIP and a TAR with one entry `../<random>.txt` one level up, still inside the site; never an absolute path, never an existing name. Proven when that address serves the marker and did not exist before. Symbolic links: only one that points at our own file in the same archive.
4. **Two kinds in one** (CWE-434/79). An image that is also a page: extends today's `.html` proof; the browser driver decides whether the marker runs on the application's own site.
5. **Image and document tools** (P) (CWE-918/611). SVG or a document whose only reference is **our listener**, by `call_proof.py` with both kinds of control. No decompression bomb, no large picture.
6. **Upload race** (P) (CWE-362/367). A file that is refused or removed a moment later is read in that moment; at most 10 reads.
7. **Photo location** (CWE-1230 or the closest: say why). A picture with made-up GPS data that the run uploads: is it still there when the picture is read as a visitor. Low.
8. **Remote file inclusion** (CWE-98). A captured parameter that names a file or page takes our listener's address; the listener answers with **plain text** holding the product as an expression in the recognised language's own form (P for that). A fetch without evaluation is what `ssrf` reports; no double finding.

## Removal, before anything is sent
How a file goes away has to be known first: a captured delete of the run's own object, or a practice target the operator can reset (said in its entry). Otherwise the check does not start. After it: removal, and a read that shows it is gone. If one stays: first line of the result, with its exact address, and the check stops.

## Proof and limits
`random_order.follows`; each upload is a write, 3 a side; reads `READ_REPEATS`. `active_enabled`, `allow_mutating_replay`, own entries in `mutating_ceiling_by_check`, at most `max_files` (default 12) a run and a size limit. Forced off by passive-only. Each number in config.yaml. All else in the results of today's upload check stays the same.

## Look-alikes that stay unconfirmed (tests and clean twin)
The file served as text or as a download; served from another site without the application's cookies; extraction that drops `..` or refuses; a name the server changes; a page that shows the upload's text and does arithmetic by itself; metadata removed; a tool that asks for our address only because a link preview does.

## Tests
Servers on 127.0.0.1, written for the test, one switch for each flaw; a real PHP or similar only if it is there. The practice rule: a listed name, a name that resolves to loopback and is not listed, a redirect from a practice target to another host, a host that changes its address between two sends. New rows or classes, golden fixtures (additions
only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
