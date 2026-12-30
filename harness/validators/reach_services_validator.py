"""Which internal services does an SSRF reach (validators.ssrf.internal_services; CWE-918)?

Asked are the target's own loopback and the addresses engagement_terms.internal_addresses lists, on the few ports of
reach_addresses.SERVICES and BANNERS. A service is proven by the page or the greeting it is known by. Nothing is changed in it:
no command, no login, no key is read. A port that only answers differently from a closed one is a lead.
"""
from __future__ import annotations

import re
from typing import Any

from harness import reach_addresses as addresses
from .reach_leg import ReachLeg, without
from .value_probe import CONFIRMED, LEAD, NEGATIVE, Case, Probe


def _shape(address: str, out: Any) -> tuple[int, int]:
    return out.status, len(re.sub(r"\d+", "0", (out.body or "").replace(address, "")))


class ReachServicesValidator(ReachLeg):
    name = addresses.SERVICES_LEG
    finding_class = mechanism_class = "internal_service_reach"
    finding_classes = {"internal_service_reach", "internal service reach"}
    TITLE = "An internal service can be reached"

    async def reach(self, probe: Probe, listener: Any) -> Case:
        with self._page(listener) as page:
            if blind := await self.shows(probe, page):
                return blind
            closed = [_shape(addresses.CLOSED, await probe.ask(addresses.CLOSED)) for _ in range(1 if not probe.read_only else 2)]
            open_ports: list[str] = []
            for address, services in self._places():
                if not self.room(probe, address):
                    continue
                out = await probe.ask(address)
                for service in services:
                    known = re.compile(service.known_by)

                    def fits(answer: Any, known: re.Pattern[str] = known, address: str = address) -> bool:
                        return known.search(without(address, answer.body)) is not None
                    if not fits(out) or fits(page.first):
                        continue
                    self._field = service.known_by
                    if not await self.stands(probe, address, fits, page, addresses.CLOSED):
                        return Case(NEGATIVE, f"a text of {service.name} came once, but not only for its address")
                    return Case(CONFIRMED, f"the server reaches {service.name} at {address} and shows its answer",
                                f"{address} gave the text {service.name} is known by every time; a closed port did not, and a page of our "
                                f"own listener came back as it is. {probe.repeats} requests a side in a random order all agreed.",
                                out, (page.first,))
                if len(closed) == 2 and closed[0] == closed[1] != _shape(address, out):
                    open_ports.append(address)
        if open_ports:
            return Case(LEAD, f"the port seems open: {', '.join(dict.fromkeys(open_ports))} answered differently from a closed port, "
                              "without a text we know")
        return Case(NEGATIVE, "no internal service on the short list answered")

    @staticmethod
    def _places() -> list[tuple[str, list[addresses.Service]]]:
        """Each address once, with the services that may be there."""
        places: dict[str, list[addresses.Service]] = {}
        for host in ("127.0.0.1", *addresses.internal_addresses()):
            for service in addresses.SERVICES:
                places.setdefault(f"http://{host}:{service.port}{service.path}", []).append(service)
            for service in addresses.BANNERS:
                places.setdefault(f"gopher://{host}:{service.port}{service.path}", []).append(service)
        return list(places.items())


__all__ = ["ReachServicesValidator"]
