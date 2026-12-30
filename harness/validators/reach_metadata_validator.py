"""Does an SSRF reach the cloud's metadata service (validators.ssrf.cloud_metadata; CWE-918)?

One named, harmless field of each cloud is asked for (reach_addresses.FIELDS): a region, a zone or an instance type. Never an
address of credentials, tokens of an account, user data or keys; the sender refuses those.

Some clouds want a header. It is sent only where the captured request lets us: a JSON body with an object `headers` beside the
address (a webhook tester). AWS with its token step also needs a `method` there; that token opens nothing but the metadata
service, lives 30 seconds and is kept out of evidence.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from harness import private_sends, reach_addresses as addresses
from .injection_targets import BODY
from .reach_leg import ReachLeg, Shown, without
from .value_probe import CONFIRMED, NEGATIVE, Case, Probe

_TOKEN = re.compile(r"(?<![\w=-])[A-Za-z0-9_-]{40,100}={0,2}(?![\w=-])")


class Asked(str):
    """An address, with the headers and the method the server is to fetch it with."""
    headers: dict[str, str]
    method: str

    def __new__(cls, url: str, headers: dict[str, str] | None = None, method: str = "") -> "Asked":
        made = super().__new__(cls, url)
        made.headers, made.method = dict(headers or {}), method
        return made


def _beside(probe: Probe) -> dict[str, Any]:
    """The JSON body whose `headers` the server fetches with, {} when the request has none."""
    try:
        body = json.loads(probe.exchange.request_body or "") if probe.loc == BODY else {}
    except ValueError:
        return {}
    return body if isinstance(body, dict) and isinstance(body.get("headers"), dict) else {}


class ReachMetadataValidator(ReachLeg):
    name = addresses.METADATA
    finding_class = mechanism_class = "cloud_metadata_read"
    finding_classes = {"cloud_metadata_read", "cloud metadata read"}
    TITLE = "The cloud's metadata service can be read"

    def shaped(self, probe: Probe, value: str) -> tuple[str, str]:
        url, body = super().shaped(probe, value)
        if isinstance(value, Asked) and (value.headers or value.method):
            sent = json.loads(body)
            sent["headers"] = {**sent["headers"], **value.headers}
            if value.method:
                sent["method"] = value.method
            body = json.dumps(sent)
        return url, body

    async def reach(self, probe: Probe, listener: Any) -> Case:
        with self._page(listener) as page:
            if blind := await self.shows(probe, page):
                return blind
            beside = _beside(probe)
            for field in addresses.FIELDS:
                what = f"{field.cloud}{' with its token step' if field.token else ''}"
                if (field.headers or field.token) and not beside or field.token and not isinstance(beside.get("method"), str):
                    probe.untested.append(f"{what}: it wants a header the flaw does not let us send")
                elif self.room(probe, what):
                    case = await (self._behind_token(probe, page, field) if field.token else self._field_of(probe, page, field, field.headers))
                    if case is not None:
                        return case
        return Case(NEGATIVE, "no metadata service answered with its field")

    async def _behind_token(self, probe: Probe, page: Shown, field: addresses.Field) -> Case | None:
        """What is written down about these sends is kept without the token (private_sends)."""
        keeper = private_sends.Keeper()
        try:
            with private_sends.hiding(keeper):
                token = _TOKEN.search((await probe.ask(Asked(addresses.TOKEN_STEP, addresses.TOKEN_SECONDS, "PUT"))).body or "")
                if token is None or not self.room(probe, "AWS behind its token step"):
                    return None
                keeper.keep(token[0])
                return await self._field_of(probe, page, field, {addresses.TOKEN_HEADER: token[0]}, "GET")
        finally:
            keeper.forget()

    async def _field_of(self, probe: Probe, page: Shown, field: addresses.Field, headers: dict[str, str], method: str = "") -> Case | None:
        address = Asked(field.url, headers, method)
        form = re.compile(rf"(?<![\w./-]){field.form}(?![\w/-])")
        self._field = form.pattern
        out = await probe.ask(address)
        found = form.search(without(address, out.body))
        if found is None or found[0] in (page.first.body or ""):
            return None
        value = found[0]

        def fits(answer: Any) -> bool:
            return any(m[0] == value for m in form.finditer(without(address, answer.body)))
        nothing = Asked(f"http://{urlsplit(field.url).netloc}{addresses.no_page()}", headers, method)
        if not await self.stands(probe, address, fits, page, nothing, addresses.CLOSED):
            return Case(NEGATIVE, f"a text in the form of {field.cloud}'s {field.what} came once, but not only for that address")
        return Case(CONFIRMED, f"the server reads the metadata service of {field.cloud}: its {field.what} is {value}",
                    f"{field.url} gave {value!r} every time. A made-up path of the same service and a closed port did not, and a page "
                    f"of our own listener came back as it is. {probe.repeats} requests a side in a random order all agreed. The same "
                    "way may lead to the credentials of the machine's role, which were not asked for.", out, (page.first,))


__all__ = ["ReachMetadataValidator"]
