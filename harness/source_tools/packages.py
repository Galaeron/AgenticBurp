"""The names in lock files: one letter off a known package, or a name that the public registry does not know.

The second kind lets a stranger register the name and have it installed instead of the company's own. A package whose lock file
names a private registry is held there and is no lead, and its name is never told to a public one. Asking needs
`privacy.external_lookups`, `source.packages.ask_registries` and the registry's name in `engagement_terms.outside_services`,
because it learns the names asked for. Nothing is registered or installed.
"""
from __future__ import annotations

import asyncio
import json
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from harness import outside_lookup
from harness.source_map.folder import is_test, shown

NPM, PYPI, GEMS, PACKAGIST = "npm", "pypi", "rubygems", "packagist"
# ecosystem -> (its name in engagement_terms.outside_services, the address asked, the hosts that mean the public registry)
REGISTRIES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    NPM: ("npm_registry", "https://registry.npmjs.org/{}", ("registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com")),
    PYPI: ("pypi_registry", "https://pypi.org/pypi/{}/json", ("pypi.org", "files.pythonhosted.org", "pypi.python.org")),
    GEMS: ("rubygems_registry", "https://rubygems.org/api/v1/gems/{}.json", ("rubygems.org",)),
    PACKAGIST: ("packagist_registry", "https://repo.packagist.org/p2/{}.json", ("packagist.org", "repo.packagist.org", "api.github.com", "github.com")),
}
_NAME = {NPM: re.compile(r"(?:@[a-z0-9~-][\w.~-]*/)?[a-zA-Z0-9~-][\w.~-]*\Z"), PYPI: re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?\Z"),
         GEMS: re.compile(r"[A-Za-z0-9][\w.-]*\Z"), PACKAGIST: re.compile(r"[a-z0-9][\w.-]*/[a-z0-9][\w.-]*\Z")}

# Names that are imitated because everybody knows them. A name of these lists is never an imitation of another one.
KNOWN: dict[str, frozenset[str]] = {
    NPM: frozenset("""react react-dom lodash express axios chalk commander debug moment request async bluebird underscore uuid webpack babel-core typescript
        eslint prettier jest mocha chai sinon jquery vue angular next nuxt svelte rxjs redux react-redux react-router react-router-dom styled-components classnames
        prop-types dotenv cors body-parser cookie-parser express-session helmet morgan multer passport passport-local passport-jwt jsonwebtoken bcrypt bcryptjs
        mongoose mongodb mysql mysql2 sequelize knex redis ioredis socket.io socket.io-client nodemailer nodemon cross-env cross-spawn rimraf mkdirp glob minimist yargs
        inquirer ora colors color semver validator joi yup ajv ejs handlebars mustache nunjucks marked highlight.js serialize-javascript js-yaml xml2js cheerio puppeteer
        playwright cypress electron electron-builder node-fetch cross-fetch got superagent form-data qs querystring url path-to-regexp http-proxy-middleware http-server
        winston pino bunyan crypto-js node-forge date-fns dayjs luxon ramda immutable immer formik three d3 chart.js bootstrap tailwindcss postcss autoprefixer sass
        less style-loader css-loader file-loader ts-node ts-loader tslib vite rollup esbuild parcel gulp grunt browserify fs-extra graceful-fs chokidar event-stream ws
        eventemitter3 regenerator-runtime core-js preact ember nestjs fastify koa hapi graphql apollo-server prisma typeorm aws-sdk firebase stripe
        discord.js web3 ethers sharp jimp pdfkit archiver tar unzipper adm-zip""".split()),
    PYPI: frozenset("""requests urllib3 numpy pandas scipy matplotlib django flask fastapi uvicorn gunicorn starlette pydantic sqlalchemy alembic celery redis
        boto3 botocore awscli setuptools wheel pip virtualenv pytest coverage tox mock black flake8 pylint mypy isort click colorama rich typer jinja2 markupsafe
        werkzeug itsdangerous cryptography pycryptodome pycrypto pyjwt python-jose passlib bcrypt paramiko fabric ansible pyyaml toml tomli simplejson ujson orjson lxml
        beautifulsoup4 html5lib selenium scrapy aiohttp httpx websockets tornado twisted gevent greenlet eventlet pillow opencv-python scikit-learn scikit-image
        tensorflow keras torch torchvision transformers openai anthropic langchain nltk spacy gensim xgboost lightgbm seaborn plotly bokeh dash streamlit jupyter
        notebook ipython psycopg2 psycopg2-binary psycopg mysqlclient pymysql pymongo mongoengine peewee elasticsearch kafka-python pika python-dateutil pytz tzdata
        arrow pendulum six attrs cattrs marshmallow jsonschema python-dotenv docutils sphinx mkdocs markdown pygments tqdm psutil protobuf grpcio
        google-auth google-api-python-client oauthlib requests-oauthlib certifi idna charset-normalizer chardet packaging pyparsing djangorestframework
        django-cors-headers django-filter whitenoise flask-login flask-sqlalchemy flask-wtf flask-cors stripe twilio sentry-sdk web3""".split()),
    GEMS: frozenset("""rails rake rack sinatra puma unicorn devise nokogiri json activerecord activesupport actionpack sidekiq redis pg mysql2 sqlite3 rspec minitest
        capybara bundler thor pry byebug rubocop jwt bcrypt omniauth cancancan pundit httparty faraday rest-client haml slim sass sassc uglifier turbolinks jbuilder
        carrierwave paperclip kaminari will_paginate grape resque delayed_job whenever dotenv figaro""".split()),
    PACKAGIST: frozenset("""laravel/framework symfony/symfony symfony/console symfony/http-foundation guzzlehttp/guzzle monolog/monolog phpunit/phpunit doctrine/orm
        doctrine/dbal twig/twig league/flysystem nesbot/carbon ramsey/uuid vlucas/phpdotenv firebase/php-jwt phpmailer/phpmailer predis/predis slim/slim
        yiisoft/yii2 cakephp/cakephp codeigniter/framework""".split()),
}


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str = ""
    file: str = ""
    line: int = 0
    held_by: str = ""       # the host its lock file takes it from: a private registry or a repository; "public" for the known ones
    mixed: bool = False     # its installer looks in a private place and in the public registry, and takes the higher version

    @property
    def private(self) -> bool:
        return self.held_by not in ("", "public")


@dataclass
class PackageReport:
    packages: int = 0
    files: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    lookalikes: list[dict] = field(default_factory=list)
    unknown_to_the_registry: list[dict] = field(default_factory=list)
    held_by_a_private_registry: int = 0
    asked: int = 0
    not_asked: str = ""

    def to_dict(self) -> dict:
        return {name: value for name, value in vars(self).items() if value or name == "packages"}


# -- lock files

def _host(address: Any) -> str:
    """Where an address in a lock file points: "public" is decided by the reader of the ecosystem."""
    if not isinstance(address, str) or not address:
        return ""
    if address.startswith(("file:", "link:", "workspace:", ".", "/")):
        return "a folder"
    try:
        return (urlsplit(address.removeprefix("git+")).hostname or "").lower()
    except ValueError:
        return ""


def _held(ecosystem: str, address: Any) -> str:
    host = _host(address)
    return "public" if host in REGISTRIES[ecosystem][2] else host


def _npm_lock(text: str) -> Iterator[Package]:
    data = json.loads(text)
    for place, row in (data.get("packages") or {}).items():
        if "node_modules/" in place and isinstance(row, dict) and not row.get("link"):
            name = row.get("name") or place.rpartition("node_modules/")[2]
            yield Package(NPM, str(name), str(row.get("version") or ""), held_by=_held(NPM, row.get("resolved")))
    waiting = [data.get("dependencies") or {}] if not data.get("packages") else []
    while waiting:
        for name, row in waiting.pop().items():
            if isinstance(row, dict):
                yield Package(NPM, name, str(row.get("version") or ""), held_by=_held(NPM, row.get("resolved")))
                if isinstance(row.get("dependencies"), dict):
                    waiting.append(row["dependencies"])


def _yarn_lock(text: str) -> Iterator[Package]:
    name = version = ""
    for line in [*text.splitlines(), "end:"]:
        if line and not line.startswith((" ", "#")):
            if name:
                yield Package(NPM, name, version)
            head = line.strip('":').split(",")[0].strip('" ')
            name, version = head[:head.rfind("@")] if head.rfind("@") > 0 else "", ""
            if re.match(r"(?:workspace|link|portal|file|patch):", head[head.rfind("@", 0, head.find(":")) + 1:]):
                name = ""           # the project itself, or a folder of it
        elif (m := re.match(r'\s+version:? "?([^"\s]+)', line)):
            version = m[1]
        elif name and (m := re.match(r'\s+resolution: "[^"]*[:&]__archiveUrl=([^"&]+)', line)):
            yield Package(NPM, name, version, held_by=_held(NPM, unquote(m[1])))
            name = ""
        elif (m := re.match(r'\s+resolved "([^"]+)"', line)) and name:
            yield Package(NPM, name, version, held_by=_held(NPM, m[1]))
            name = ""


def _toml_lock(text: str) -> Iterator[Package]:
    """poetry.lock and uv.lock"""
    for row in tomllib.loads(text).get("package", []):
        source = row.get("source") if isinstance(row.get("source"), dict) else {}
        address = source.get("url") or source.get("registry") or source.get("editable") or source.get("virtual") or source.get("directory")
        yield Package(PYPI, str(row.get("name") or ""), str(row.get("version") or ""), held_by=_held(PYPI, address))


def _pipfile_lock(text: str) -> Iterator[Package]:
    data = json.loads(text)
    sources = {row.get("name"): row.get("url") for row in (data.get("_meta") or {}).get("sources", []) if isinstance(row, dict)}
    for part in ("default", "develop"):
        for name, row in (data.get(part) or {}).items():
            row = row if isinstance(row, dict) else {}
            yield Package(PYPI, name, str(row.get("version") or "").lstrip("="), held_by=_held(PYPI, row.get("git") or sources.get(row.get("index"))))


def _requirements(text: str) -> Iterator[Package]:
    """`--index-url` alone holds the names. With an `--extra-index-url` pip looks in both and takes the higher version."""
    main = [m[1] for m in re.finditer(r"(?m)^\s*(?:-i|--index-url)[ =]\s*(\S+)", text)]
    mixed = bool(re.search(r"(?m)^\s*--extra-index-url[ =]", text))
    index = "" if mixed or not main or _held(PYPI, main[-1]) == "public" else _held(PYPI, main[-1])
    for number, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:(==|===|~=|>=|<=|!=|<|>|@)\s*([^\s;,#\\]+))?\s*(?:(?:[;,#\\]|--[a-z]).*)?$", line):
            direct = m[2] == "@"
            yield Package(PYPI, m[1], m[3] or "" if m[2] in ("==", "===") else "", line=number, held_by=_held(PYPI, m[3]) if direct else index, mixed=mixed and not direct)


def _gemfile_lock(text: str) -> Iterator[Package]:
    """GEM is a registry, and one with two remotes mixes them; GIT is a repository, PATH a folder of the project."""
    block, remotes = "", list[str]()
    for number, line in enumerate(text.splitlines(), 1):
        if line and not line.startswith(" "):
            block, remotes = line.strip(), []
        elif m := re.match(r"  remote: (\S+)", line):
            remotes.append(m[1])
        elif m := re.match(r"    ([A-Za-z0-9][\w.-]*) \(([^)]+)\)$", line):
            mixed = block == "GEM" and len({_held(GEMS, one) for one in remotes}) > 1
            held = "a folder" if block == "PATH" else "" if mixed or not remotes else _held(GEMS, remotes[-1]) if block == "GEM" else _host(remotes[-1]) or "a repository"
            yield Package(GEMS, m[1], m[2], line=number, held_by=held, mixed=mixed)


def _composer_lock(text: str) -> Iterator[Package]:
    data = json.loads(text)
    for row in [*(data.get("packages") or []), *(data.get("packages-dev") or [])]:
        source = row.get("source") or row.get("dist") or {}
        yield Package(PACKAGIST, str(row.get("name") or ""), str(row.get("version") or ""), held_by=_held(PACKAGIST, source.get("url")))


_READERS: tuple[tuple[re.Pattern[str], Callable[[str], Iterator[Package]]], ...] = (
    (re.compile(r"(?:package-lock|npm-shrinkwrap)\.json$"), _npm_lock), (re.compile(r"yarn\.lock$"), _yarn_lock), (re.compile(r"(?:poetry|uv)\.lock$"), _toml_lock),
    (re.compile(r"Pipfile\.lock$"), _pipfile_lock), (re.compile(r"requirements[\w.-]*\.(?:txt|lock)$"), _requirements), (re.compile(r"Gemfile\.lock$"), _gemfile_lock),
    (re.compile(r"composer\.lock$"), _composer_lock))


def is_lock(name: str) -> bool:
    return any(shape.search(name) for shape, _ in _READERS)


def read_locks(files: Iterable[tuple[str, str]], report: PackageReport, most: int = 20_000) -> list[Package]:
    """The packages of (path, text) pairs, each name and version once."""
    out: dict[tuple, Package] = {}
    for path, text in files:
        reader = next((r for shape, r in _READERS if shape.search(path.rpartition("/")[2])), None)
        if reader is None or is_test(path):
            continue
        try:
            found = [p for p in reader(text) if _NAME[p.ecosystem].match(p.name) and len(p.name) <= 214]
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            report.unreadable.append(shown(path))
            continue
        report.files.append(shown(path))
        for p in found[:most]:
            known = out.get((p.ecosystem, p.name.lower(), p.version))
            if known is None or p.private and not known.private:
                out[p.ecosystem, p.name.lower(), p.version] = Package(p.ecosystem, p.name, shown(p.version)[:60], shown(path), p.line, shown(p.held_by), p.mixed)
    return list(out.values())[:most]


# -- one letter off

def one_off(a: str, b: str) -> bool:
    """One sign more, less, changed, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    if len(a) == len(b):
        return a[start + 1:] == b[start + 1:] or (a[start:start + 2] == b[start:start + 2][::-1] and a[start + 2:] == b[start + 2:])
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[start + 1:] == shorter[start:]


def _plain(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower()) if ecosystem == PYPI else name.lower()


def lookalike(package: Package) -> str:
    """The known package this name is one sign off, or "". Names under five signs are too close to each other to say."""
    name = _plain(package.ecosystem, package.name)
    known = KNOWN[package.ecosystem]
    if name in known or len(name) < 5:
        return ""
    return next((other for other in sorted(known) if len(other) >= 5 and one_off(name, other)), "")


# -- the registry

async def ask(packages: list[Package], *, report: PackageReport, services: Iterable[str], lookups: bool, most: int, pause: float) -> list[Package]:
    """The packages whose name their public registry does not know (404)."""
    allowed = set(services)
    if not lookups:
        report.not_asked = "privacy.external_lookups is off"
        return []
    names: dict[tuple[str, str], Package] = {}
    kept_back = set()
    for p in packages:
        if p.held_by:           # the lock file says where it comes from: public, or a place that keeps the name to itself
            continue
        if REGISTRIES[p.ecosystem][0] not in allowed:
            kept_back.add(REGISTRIES[p.ecosystem][0])
            continue
        names.setdefault((p.ecosystem, _plain(p.ecosystem, p.name)), p)
    if kept_back:
        report.not_asked = f"engagement_terms.outside_services does not name {', '.join(sorted(kept_back))}"
    unknown = []
    for (ecosystem, name), p in list(names.items())[:most]:
        if name in KNOWN[ecosystem]:
            continue
        if report.asked:
            await asyncio.sleep(pause)
        report.asked += 1
        try:
            answer = await outside_lookup.read(REGISTRIES[ecosystem][1].format(quote(name, safe="@/" if ecosystem == PACKAGIST else "@")), max_bytes=32 * 1024 * 1024)
        except outside_lookup.LookupFailed:
            continue            # no answer says nothing about the name
        if answer.status == 404:
            unknown.append(p)
    if len(names) > most:
        report.not_asked = f"{len(names) - most} names past source.packages.max_names"
    return unknown


async def check(files: Iterable[tuple[str, str]], *, services: Iterable[str] = (), lookups: bool = False, ask_registries: bool = False, max_names: int = 200,
                pause: float = 0.5) -> tuple[PackageReport, list[Package]]:
    report = PackageReport()
    packages = read_locks(files, report)
    report.packages = len(packages)
    report.held_by_a_private_registry = sum(p.private for p in packages)

    def row(p: Package, **more: Any) -> dict:
        return {"ecosystem": p.ecosystem, "name": p.name, "version": p.version, "file": p.file, **({"line": p.line} if p.line else {}),
                **({"two_sources_mixed": True} if p.mixed else {}), **more}
    seen = set()
    for p in packages:
        if not p.private and (other := lookalike(p)) and (p.ecosystem, p.name) not in seen:
            seen.add((p.ecosystem, p.name))
            report.lookalikes.append(row(p, one_letter_off=other))
    if ask_registries:
        report.unknown_to_the_registry = [row(p) for p in await ask(packages, report=report, services=services, lookups=lookups, most=max_names, pause=pause)]
    else:
        report.not_asked = "source.packages.ask_registries is off"
    return report, packages


__all__ = ["KNOWN", "Package", "PackageReport", "REGISTRIES", "ask", "check", "is_lock", "lookalike", "one_off", "read_locks"]
