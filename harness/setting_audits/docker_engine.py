"""Docker: the containers of the engine behind a socket the operator names, read by GET alone.

Whoever may open that socket may do everything with the engine: it knows no lesser right. So the
audit always counts it as an account that can write.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from harness.setting_audits.calls import Caller, checked
from harness.setting_audits.contract import NotRead, Provider, Reading, Rule, each
from harness.setting_audits.kubernetes import HOST_FOLDER, PRIVILEGED

BASE = "http://docker.invalid"           # the socket is asked, whatever name stands here
ENGINE_SOCKET = Rule(
    "engine_socket_in_a_container", "A container does not hold the socket that controls every container.", "critical",
    "Take the socket out of the container, or put a proxy before it that lets only the needed reads through.")
_PATH = re.compile(r"/(?:version|containers/json|containers/[a-f0-9-]{12,64}/json)\Z")


def reads(method: str, url: str, body: bytes) -> bool:
    return method == "GET" and _PATH.match(urlsplit(url).path) is not None


def is_socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


@dataclass
class Docker:
    calls: Caller
    path: str
    skipped: dict[str, str] = field(default_factory=dict)

    async def identity(self) -> str:
        if not is_socket(self.path):
            raise NotRead("there is no such socket on this machine")
        said = checked(await self.calls.ask("GET", BASE + "/version")).json()
        return self.path if isinstance(said.get("ApiVersion"), str) else ""

    async def writes(self) -> list[str]:
        return ["everything: a Docker socket knows no lesser right"]

    async def control(self) -> bool:
        return (await self.calls.ask("GET", f"{BASE}/containers/{secrets.token_hex(32)}/json")).status == 404

    async def _each(self, rule: Rule, judge) -> list[Reading]:
        answer = checked(await self.calls.ask("GET", BASE + "/containers/json?all=1"))
        try:
            listed = json.loads(answer.text)
        except ValueError:
            raise NotRead("the answer is not JSON") from None
        names = [str(c.get("Id")) for c in listed if isinstance(c, dict)] if isinstance(listed, list) else []

        async def read(one: str) -> list[Reading]:
            said = checked(await self.calls.ask("GET", f"{BASE}/containers/{one}/json")).json()
            state = said.get("State") if isinstance(said.get("State"), dict) else {}
            off = "" if state and state.get("Running") is True else "the container is stopped"
            name = f"container {str(said.get('Name')).lstrip('/')}"
            return [Reading(rule, name, setting, by_design=off) for setting in judge(said)]
        return await each(self.skipped, rule, names, read)

    async def privileged(self) -> list[Reading]:
        return await self._each(PRIVILEGED, lambda said: ["it runs privileged"] if (said.get("HostConfig") or {}).get("Privileged") is True else [])

    @staticmethod
    def _mounts(said: dict, socket: bool) -> list[str]:
        held = [m for m in said.get("Mounts") or () if isinstance(m, dict) and m.get("Type") == "bind"
                and any(str(m.get(k)).endswith("docker.sock") for k in ("Source", "Destination")) == socket]
        return [f"it mounts {m.get('Source')} of the machine" + ("" if socket else " and may write to it" if m.get("RW") else " to read")
                for m in held]

    async def sockets(self) -> list[Reading]:
        return await self._each(ENGINE_SOCKET, lambda said: self._mounts(said, True))

    async def folders(self) -> list[Reading]:
        return await self._each(HOST_FOLDER, lambda said: self._mounts(said, False))

    def provider(self) -> Provider:
        return Provider("docker", self.path, "docker.invalid", self.calls, self.identity, self.writes, self.control, [
            (PRIVILEGED, self.privileged), (ENGINE_SOCKET, self.sockets), (HOST_FOLDER, self.folders)], self.skipped,
            asked_wrong="a question about a container that does not exist")
