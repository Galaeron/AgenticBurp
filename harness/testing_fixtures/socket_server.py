"""A WebSocket server on 127.0.0.1 for the tests of socket_client (validators.messages.websocket).

/live        needs the cookie sid of an account in `logins`; {"type": "find" | "safe" | "getOrder" | "echo" | "close" | "flood"}
/plain       the same without a greeting
/silent      takes everything and answers nothing
"""
from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any

from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve


def _cities(name: Any, bound: bool) -> Any:
    db = sqlite3.connect(":memory:")
    try:
        db.execute("create table p(name text, city text)")
        db.execute("insert into p values('anna', 'Rome')")
        rows = db.execute("select city from p where name=?", (str(name),)) if bound else db.execute(f"select city from p where name='{name}'")
        return [r[0] for r in rows]
    except sqlite3.Error as error:
        return f"sqlite3.OperationalError: {error}"
    finally:
        db.close()


class SocketServer:
    """`owner_only`: another account's getOrder is refused."""

    def __init__(self, owner_only: bool = True) -> None:
        self.logins = {"owner-session": "owner", "other-session": "other"}
        self.owner_only = owner_only
        self.heard: list[tuple[str, str]] = []      # (account, text)
        self.opened: list[str] = []
        self.server = serve(self._talk, "127.0.0.1", 0, process_request=self._door, compression=None)
        self.base = f"http://127.0.0.1:{self.server.socket.getsockname()[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def _account(self, request: Any) -> str:
        return self.logins.get((request.headers.get("Cookie") or "").partition("sid=")[2].partition(";")[0], "")

    def _door(self, connection: Any, request: Any) -> Any:
        self.opened.append(request.path)
        return None if request.path == "/silent" or self._account(request) else connection.respond(401, "sign in first")

    def _talk(self, socket: Any) -> None:
        account = self._account(socket.request)
        try:
            if socket.request.path == "/live":
                socket.send('{"type": "welcome"}')
            for text in socket:
                self.heard.append((account, text))
                if socket.request.path != "/silent":
                    self._answer(socket, account, json.loads(text))
        except ConnectionClosed:
            pass

    def _answer(self, socket: Any, account: str, message: dict[str, Any]) -> None:
        kind = message.get("type") if isinstance(message, dict) else None
        if kind == "getOrder":
            allowed = account == "owner" or not self.owner_only
            socket.send(json.dumps({"type": "order", "id": message.get("id"), "owner": "owner", "total": 1299, "street": "Elm Road 5"} if allowed
                                   else {"type": "error", "status": 403, "error": "forbidden"}))
        elif kind in ("find", "safe"):
            socket.send(json.dumps({"type": "found", "cities": _cities(message.get("name"), kind == "safe")}))
        elif kind == "echo":
            socket.send(json.dumps(message))
        elif kind == "close":
            socket.close(4401, "session ended")
        elif kind == "flood":
            while True:
                socket.send(json.dumps({"n": "x" * 200}))

    def __enter__(self) -> "SocketServer":
        self.thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.server.shutdown()
        self.thread.join(30)


__all__ = ["SocketServer"]
