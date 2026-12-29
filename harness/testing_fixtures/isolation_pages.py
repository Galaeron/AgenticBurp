"""Pages for browser_isolation: each flaw, and what looks like it and is safe.

Used by test_browser_isolation (served on 127.0.0.1) and by the clean twin. A page is a
function of the request: `signed_in` says whether the login cookie arrived, so what a visitor
of another website gets depends on what the browser sent.
"""
from __future__ import annotations

import itertools
from collections.abc import Callable
from typing import NamedTuple

NAME, MAIL = "Alice Archer", "alice.archer@shop.example"
HTML, JS, JSON = "text/html; charset=utf-8", "text/javascript", "application/json"


class Asked(NamedTuple):
    path: str
    signed_in: bool
    headers: dict[str, str]         # lower-case names


class Answer(NamedTuple):
    body: str
    kind: str = HTML
    status: int = 200
    headers: tuple[tuple[str, str], ...] = ()


Page = Callable[[Asked], Answer]
LOGIN_FORM = ("<!doctype html><title>Sign in</title><h1>Sign in</h1><form method=post action=/session>"
              "<input name=user><input name=pass type=password><button>Sign in</button></form>")
_DELETE = "<form method=post action=/account/close><button>Close my account</button></form>"


def _account(button: str = _DELETE, *, script: str = "", style: str = "", **headers: str) -> Page:
    """An account page: the user's name and a button that acts; the login form for anyone else."""
    extra = tuple((k.replace("_", "-"), v) for k, v in headers.items())

    def page(asked: Asked) -> Answer:
        shown = f"<h1>Hello {NAME}</h1>{button}" if asked.signed_in else LOGIN_FORM
        return Answer(f"<!doctype html><title>Account</title>{style}<body>{shown}{script}", headers=extra)
    return page


# --- framing ---------------------------------------------------------------------------

FRAME_FLAWS: dict[str, Page] = {
    "form": _account(),
    "script_button": _account("<button id=go>Pay now</button>",
                              script="<script>const b = document.getElementById('go'); if (b) b.onclick = () => "
                                     "fetch('/pay', {method: 'POST', body: '{}'})</script>"),
    # The browser does not let a frame of another site take the window without a click.
    "buster_that_fails": _account(script="<script>if (top !== self) top.location = self.location.href</script>"),
}
_counter = itertools.count()
FRAME_SAFE: dict[str, Page] = {
    "login_form_only": lambda asked: Answer(LOGIN_FORM),
    "x_frame_options": _account(X_Frame_Options="SAMEORIGIN"),
    "frame_ancestors": _account(Content_Security_Policy="frame-ancestors 'self'"),
    "public_widget": lambda asked: Answer("<!doctype html><p>12 people like this</p><form method=post action=/like>"
                                          "<button>Like</button></form>"),
    "buster_that_works": _account(style="<style>body{display:none}</style>", script=(
        "<script>if (top === self) document.body.style.display = 'block'; else top.location = self.location.href</script>")),
    "nothing_acts": _account("<a href=/help>Help</a><button id=x>Show more</button>"),
    "covered_button": _account(_DELETE + "<div style='position:fixed;inset:0;background:#fff'></div>"),
    "disabled_button": _account(_DELETE.replace("<button>", "<button disabled>")),
    "only_signs_out": _account("<form method=post action=/logout><button>Sign out</button></form>"),
    "writes_by_itself": _account("<button>Show more</button>", script=(
        "<script>if (document.body.innerText.includes('Hello')) setInterval(() => fetch('/seen', {method: 'POST'}), 90)</script>")),
}
# The signed-in state shows and a click acts, but the same button is there for everybody.
FRAME_LEADS: dict[str, Page] = {
    "newsletter": lambda asked: Answer(
        f"<!doctype html><p>{'Hello ' + NAME if asked.signed_in else 'Welcome'}</p>"
        "<form method=post action=/newsletter><button>Subscribe</button></form>"),
}


# --- script inclusion ---------------------------------------------------------------------

def _data(text: str, kind: str = JS, empty: str = "", **headers: str) -> Page:
    extra = tuple((k.replace("_", "-"), v) for k, v in headers.items())
    return lambda asked: Answer(text if asked.signed_in else empty, kind, headers=extra)


_USER = f'{{"name": "{NAME}", "mail": "{MAIL}", "orders": [41, 43]}}'
_NOBODY = '{"name": "", "mail": "", "orders": []}'       # the same shape: no sign tells the two apart
SCRIPT_FLAWS: dict[str, Page] = {
    "callback": _data(f"show({_USER});", empty="show({});"),
    "callback_as_json": _data(f"show({_USER})", JSON, "show({})"),
    "global": _data(f"var profile = {_USER};", empty="var profile = null;"),
    "const": _data(f"const profile = {_USER};", empty="const profile = null;"),
    "member": _data(f"App.config.user = {_USER};", empty="App.config.user = {};"),
}
SCRIPT_SAFE: dict[str, Page] = {
    "public_script": lambda asked: Answer("var settings = {currency: 'EUR', version: '4.2.0'};", JS),
    "public_jsonp": lambda asked: Answer('show({"rate": "1.0842"})', JS),
    "guarded_json": _data(")]}'\n" + _USER, JSON, ")]}'\n" + _NOBODY),
    "json_nosniff": _data(f"[{_USER}]", JSON, f"[{_NOBODY}]", X_Content_Type_Options="nosniff"),
    "json_object": _data(_USER, JSON, _NOBODY),
    # Read by a setter on Array or Object.prototype once; no browser of today calls one for a literal.
    "json_array": _data(f"[{_USER}]", JSON, f"[{_NOBODY}]"),
    "resource_policy": _data(f"var profile = {_USER};", empty=f"var profile = {_NOBODY};", Cross_Origin_Resource_Policy="same-origin"),
    "fetch_metadata": lambda asked: Answer(
        f"show({_USER if asked.signed_in and asked.headers.get('sec-fetch-site') in (None, 'none', 'same-origin') else '{}'});", JS),
}


# --- cross-site leaks -----------------------------------------------------------------------

def _frames(count: int) -> str:
    return "<iframe srcdoc=x></iframe>" * count


def _signed(yes: str, no: str) -> Page:
    return lambda asked: Answer("<!doctype html>" + (yes if asked.signed_in else no))


_GIF = "<svg xmlns='http://www.w3.org/2000/svg' width='{w}' height='7'/>"
LEAK_FLAWS: dict[str, Page] = {
    "frames": _signed(f"<h1>Hello {NAME}</h1>{_frames(3)}", LOGIN_FORM),
    "status": lambda asked: Answer("ok('1')", JS) if asked.signed_in else Answer("no", JS, 401),
    "image_size": lambda asked: Answer(_GIF.format(w=40 if asked.signed_in else 12), "image/svg+xml"),
    "message": _signed(f"<h1>Hello {NAME}</h1><script>(opener || parent).postMessage('ready', '*')</script>", LOGIN_FORM),
    "cut_window": lambda asked: Answer("<!doctype html><h1>Shop</h1>", headers=(
        ("Cross-Origin-Opener-Policy", "same-origin"),) if asked.signed_in else ()),
}
LEAK_SAFE: dict[str, Page] = {
    "same_shape": _signed(f"<h1>Hello {NAME}</h1>", LOGIN_FORM),
    "same_policy": lambda asked: Answer(
        "<!doctype html>" + (_frames(2) if asked.signed_in else ""), headers=(
            ("Cross-Origin-Opener-Policy", "same-origin"), ("X-Frame-Options", "DENY"))),
}


def turning_frames() -> Page:
    """The number of frames changes with every answer, whoever asks."""
    turn = itertools.count()
    return lambda asked: Answer("<!doctype html>" + _frames(next(turn) % 4))


def leaves_the_scope() -> Page:
    """Sends a visitor without a login to a sign-in service the run may not contact. Another page there may
    look the same to a stranger: what the harness did not load is no sign."""
    return lambda asked: Answer(f"<!doctype html><h1>Hello {NAME}</h1>{_frames(2)}") if asked.signed_in else Answer(
        "", status=302, headers=(("Location", "http://sign-in.example/"),))


def orders(mode: str) -> Page:
    """/orders/<id>, where 41 is the user's. "leaks": the user's order has frames, everything else is
    404. "public": anyone sees order 41. "foreign": 41 is somebody else's, refused like a missing one."""
    def page(asked: Asked) -> Answer:
        mine = asked.path.endswith("/41") and mode != "foreign" and (asked.signed_in or mode == "public")
        return Answer(f"<!doctype html><h1>Order 41</h1>{_frames(2)}") if mine else Answer(
            "<!doctype html><h1>No such order</h1>", status=200 if mode == "foreign" else 404)
    return page
