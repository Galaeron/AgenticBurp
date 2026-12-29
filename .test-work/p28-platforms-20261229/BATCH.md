# P28, P29 and P30: checks for known platforms

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Round 8, one session: P28 (engine and frameworks), P29 (shop and content systems), P30 (operations tools).

## P28: one engine, packs that only add data
`validators.platform_packs` (off), one switch a pack. A pack is a data file in the repository: how the platform is recognised, and items. An item has a path or request, what it proves, its marker, its control, its class and severity, and a source for a reader. A pack holds **no code**; what an item needs beyond the engine's proofs becomes a proof in the engine, with its own test.
Recognition: at least two independent signs from captures (header, cookie name, address form, page text) or one plus a read of a fixed harmless address; the reason stands in the result. A pack of a platform that was not recognised sends nothing.
Proofs of the engine: a page that only this platform makes (all of its markers, structure and not a single word); a debug page that shows our own random value; a setting that is read back; a value of our own that comes back computed or signed. **Control for every item**: a random address beside it, and the same address on a page that is known not to be it; a site that answers everything with 200 is recognised first.
First packs: Next.js, Django, FastAPI, NestJS, Spring Boot, Flask, ASP.NET, Ruby on Rails, Go, PHP. Good items: debug mode, a console that is open (seen, **never used**), an API description, source maps, a default signing key (checked on a value of our own), the middleware bypass by header (on a page of the run, by `access_shown.py`), settings files served as text (kind and names of keys, **no values**).

## P29: WordPress, Drupal, Joomla, Magento, PrestaShop, Moodle
Data only. Version from fixed files; a version alone is an **observation** ("known flaws exist for it", with their numbers from the advisories the project already reads, D3: no new outside lookup). Items: list of accounts without a login (count and form, no names), an installer that is still open (seen, never sent), backup of the settings file, directory lists, a REST address that shows drafts of the run's own account. No login tries: P22 has them.

## P30: Spring Actuator, Grafana, Prometheus, Jenkins, GitHub Enterprise, GitLab, Vault
Data only, on addresses of the scope; no port scan. Confirmed: a **named protected page is read without a login** and is that page. A login page with status 200, a public start page, a health address that says "UP" are nothing. A memory or environment dump is recognised by its first bytes or key names, the read is cut there (`Range` or an early close) and nothing of it is kept. Nothing is started, changed or logged into.

## Limits
Reads only (`GET`, `HEAD`); no item writes. `active_enabled`; forced off by passive-only. `max_requests` a pack and a run, politeness as in the content check, each address once in a run and shared with `content_exposure` so that nothing is asked for twice. Each number in config.yaml. Secrets in an answer: kind and name, never the value (the project's redaction).
Proof: `READ_REPEATS` reads a side in a random order; chance and turns no more than 1 in 1,000.

## Look-alikes that stay unconfirmed (tests and clean twin)
A site that answers everything with 200; a blog post that shows an actuator answer; a documentation copy of a platform's page; a login page with 200; a debug page without debugging; a patched version; a key that looks like the default one; a platform behind a proxy that hides it.

## Tests
A test server that plays each platform from recorded, made-up answers, right and wrong setting; one test that walks through every item of every pack (marker found, control silent, patched silent) and fails for an item without a control. The package contains the data files. New rows or classes, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
