"""VG-2: what a validator may do to the target, declared as data.

Labels describe the most a validator MAY do on some path, not what one run did.
This is a declaration checked by harness/test_validator_effects.py; nothing
enforces it at dispatch (an owner decision, docs/VALIDATION_IMPROVEMENT_GUIDE.md).
"""
SENDS_NOTHING = "sends_nothing"        # decides from the captured exchange only
READS = "reads"                        # sends GET/HEAD/OPTIONS to the target
WRITES = "writes"                      # may send a non-read method (POST/PUT/PATCH/DELETE)
USES_CREDENTIALS = "uses_credentials"  # sends a run identity's session or token
BURST = "burst"                        # sends many requests back-to-back on purpose
OUT_OF_BAND = "out_of_band"            # needs a callback/collaborator listener
BROWSER = "browser"                    # drives a headless browser
EXTERNAL_TOOL = "external_tool"        # runs a host tool or container (sqlmap, ...)

# VG-8: what the read-only oracle may re-run (no writes, bursts, callbacks, browser or tool).
READ_ONLY_EFFECTS = frozenset({SENDS_NOTHING, READS, USES_CREDENTIALS})

ALL_EFFECTS = frozenset({SENDS_NOTHING, READS, WRITES, USES_CREDENTIALS, BURST,
                         OUT_OF_BAND, BROWSER, EXTERNAL_TOOL})
