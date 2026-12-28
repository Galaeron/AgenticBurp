# Safety proxy setup: CA trust, per-client configuration, and what's actually verified

This covers getting `harness/safety_proxy_addon.py` running and pointed
at by the clients that can go through it: Burp's JVM, and tools you start
by hand (curl, sqlmap). The harness's own target traffic does **not** go
through it, whatever the environment says: see §2. Read `safety_proxy_addon.py`'s own
module docstring first if you haven't -- it explains the fail-closed
design decisions this setup guide assumes.

**Honesty label for this whole document, per this project's own
vocabulary:** everything below is either (a) confirmed by reading the
actual source of the library/tool in question in this session -- marked
**source-verified** -- or (b) standard, well-documented behavior for a
piece of software this sandbox cannot run (a real Burp instance, a real
browser) -- marked **documented, not verified here**. Nothing below is
guessed from memory without one of those two labels.

---

## 1. Install and run the proxy

```bash
cd harness
pip install -r requirements-proxy.txt --break-system-packages
mitmdump -s safety_proxy_addon.py --listen-port 8888
```

First run generates a CA certificate at `~/.mitmproxy/mitmproxy-ca-cert.pem`
(and a few sibling files in other formats) if one doesn't already exist.
**Documented, not verified here** -- this is mitmproxy's own standard
first-run behavior; this sandbox has no way to start a long-running proxy
process and connect a real client to it, so the actual file getting
written was not observed in this session.

The proxy reads the same policy as the harness: `config.yaml` with
`config.local.yaml` merged over it. At startup it logs the files it read
and the effective `validators.active_enabled`, `allow_mutating_replay` and
`server.allowed_hosts`. The rules of engagement (excluded paths and hosts, window, `max_phase`,
`captured_only`) come from the same files and hold for every request; a tunnel whose content is not
HTTP is ended while one is set. An overlay that is not valid YAML, not a mapping,
or has a repeated, misspelt or wrong-typed key stops it from starting.

If `running()` logs `refusing to start` and raises `ProxyConfigurationError`,
mitmproxy has been given `--set ignore_hosts=...`, `allow_hosts=...`,
`tcp_hosts=...`, or `udp_hosts=...` somewhere in its config/CLI flags.
Remove it. The addon treats this as fatal on purpose -- see its docstring.

---

## 2. The harness itself -- which of its traffic follows `HTTP_PROXY`

**Source-verified**, and held by the tests named below. Setting
`HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` before starting `server.py` does
**not** route target traffic through the safety proxy:

| Traffic | Environment proxy | Where it is decided |
|---|---|---|
| Target requests of a run | never used | `run_context_destination._target_client` (`trust_env=False`); `test_target_proxy_env.py` |
| sqlmap and ffuf inside a run | never used for the target | the tool talks to the run's own loopback proxy (`tool_proxy.py`), which resends through the run |
| Model server on this machine | never used | `ollama_client_wire.model_client_options`; `test_model_proxy_env.py` |
| Remote model server or provider | used | httpx's default |
| Public lookups (GitHub advisories, npm, PyPI, CISA KEV) | used | httpx's default |

- **Target requests** connect to the address the run checked against its scope,
  so a proxy cannot take over resolving the target. The run's own transport
  applies `safety_gate.py` to each of them. There is no setting for an upstream
  proxy, and `SSL_CERT_FILE` does not apply to them; to trust a private CA use
  `transport.tls.ca_bundle` ([HTTPS_TRUST_POLICY.md](docs/HTTPS_TRUST_POLICY.md)).
- **A model server on this machine** is one whose `base_url` host is `localhost`,
  `*.localhost`, a loopback address (127.0.0.0/8, ::1) or 0.0.0.0 / ::. Its prompts
  hold captured traffic, so they go straight to it. Any other host counts as
  remote, this machine's own LAN address or name included: use a loopback
  address, or list the host in `NO_PROXY`, to keep those prompts off a proxy.
- If a **remote** model server or the public lookups are to go through this proxy
  (they are then subject to its policy, which refuses a POST by default), it must
  also be trusted: `export SSL_CERT_FILE=~/.mitmproxy/mitmproxy-ca-cert.pem`.

---

## 3. Trust the CA -- sqlmap started by hand

**Source-verified this session** (cloned sqlmap's own repository and
read `lib/request/httpshandler.py` and `lib/request/connect.py`
directly, rather than assuming):

- sqlmap's own `HTTPSConnection.connect()` **unconditionally disables
  certificate and hostname validation** for every HTTPS connection it
  makes (`ctx.check_hostname = False`, `ctx.verify_mode = ssl.CERT_NONE`)
  -- this is sqlmap's own default behavior, not something this project
  configures. Concretely: **sqlmap needs no CA trust configuration at
  all** to work through this proxy, because it never validates any
  upstream certificate in the first place, MITM or not.
- `--proxy` is wired through a standard `urllib.request.ProxyHandler`,
  fully compatible with pointing it at a local mitmproxy instance:

```bash
sqlmap -u "https://target.test/vulnerable?id=1" --proxy=http://127.0.0.1:8888
```

The sqlmap that `validators/sqlmap.py` starts inside a run is not affected by
this: it is pointed at the run's own loopback proxy, which replays each request
through the run's transport and its gate, and no `--proxy` is added.

---

## 4. Trust the CA -- Burp's JVM

**Documented, not verified here** -- this sandbox has no real Burp
instance or JVM keystore to test against; the steps below are the
standard, well-known procedure for adding a CA to a JVM truststore, not
something confirmed working against Burp specifically in this session.

1. In Burp: **Settings → Network → Connections → Upstream Proxy Servers**
   → add a rule routing outbound traffic to `127.0.0.1:8888` (the safety
   proxy). Burp supports upstream proxy chaining natively -- no code
   change to `ValidationExecutor.java` is needed for this step itself.
2. The JVM Burp runs in needs to trust the safety proxy's CA for its
   *own* outbound TLS connections to succeed once traffic is chained
   through an intercepting upstream proxy (as opposed to a simple
   tunneling proxy, which wouldn't need this because it never presents
   its own certificate). Import the CA into that JVM's trust store:

```bash
# Convert mitmproxy's PEM CA to a DER cert if needed, then:
keytool -importcert -trustcacerts \
  -alias agenticburp-safety-proxy \
  -file ~/.mitmproxy/mitmproxy-ca-cert.pem \
  -keystore "$JAVA_HOME/lib/security/cacerts" \
  -storepass changeit
```

   Which JVM this needs to target depends on how Burp itself is launched
   (its own bundled JRE vs. a system JVM) -- **this detail specifically
   was not verified in this session** and needs confirming against
   whatever Burp installation this is actually run against.
3. Restart Burp after the keystore change.

**This is the least-verified leg of the whole setup.** If step 2 is
wrong for a given Burp installation (wrong JVM, wrong keystore), Burp's
own outbound requests will fail TLS handshakes against the safety
proxy -- which, per `safety_proxy_addon.py`'s fail-closed design, means
those requests simply don't happen (safe by construction) rather than
silently bypassing the proxy. The failure mode here is "Burp traffic
stops working," loudly, not "Burp traffic quietly skips the gate."

---

## 5. What "done" looks like -- the live-target verification this still needs

Everything above is either source-verified against the real library
code or standard documented procedure -- **none of it has been run
end-to-end against a real target**. Before trusting this in a real
engagement:

1. Start the proxy, point a plain `curl` (with `--cacert
   ~/.mitmproxy/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8888`) at
   a real HTTPS test target, and confirm the request actually completes
   and the proxy's log shows it being evaluated.
2. Confirm a GET passes through unmodified end to end.
3. Confirm a POST is blocked with `validators.active_enabled=false`
   (the config default) -- check for the 403 response body this addon
   returns.
4. In `harness/config.local.yaml` (never `config.yaml`, which stays at safe
   defaults), turn `validators.active_enabled` and
   `validators.allow_mutating_replay` on and list the target's host in
   `server.allowed_hosts` (with active testing on, an empty scope blocks
   everything). Restart the proxy, check its startup log names both files
   and the loosened switches, and confirm the same POST now succeeds and
   reaches the real target.
5. Send more mutating requests than `HARD_MAX_COMBINED_MUTATING_PER_WINDOW`
   to the same host within the window and confirm the proxy starts
   blocking them itself, independent of whether `safety_gate.py`'s
   in-process ceiling would have allowed it.
6. Point Burp at the proxy per §4, and confirm Burp's own traffic
   (not just curl's) is visible in the proxy's log.
7. Point a sqlmap you start by hand at it per §3, and confirm its traffic
   is visible too.

Steps 6 and 7 in particular are the ones this sandbox structurally
cannot do (no real Burp, no real sqlmap binary, no real network target)
-- they're the actual remaining verification gap, not a formality.
