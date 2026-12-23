"""Operator declarations of concrete ownership and route entitlements."""
from __future__ import annotations
import logging
from urllib.parse import urlsplit
from harness.principals import OwnershipLedger, OwnershipFact
from harness.protected_routes import parse_pattern, _parse_host_key, _key_matches
from harness.route_globs import _target_of

log = logging.getLogger(__name__)


def _entry(entry, known_names=None):
    if not isinstance(entry, dict):
        raise ValueError('entry must be a mapping')
    if set(entry) - {'path', 'owner', 'shared_with', 'public', 'authenticated'}:
        raise ValueError('unknown ownership field')
    method, _ = parse_pattern(entry.get('path'))
    # Reuse the protected-routes pattern syntax/matcher, but ownership must preserve concrete object IDs.
    path = entry['path'].split()[-1]
    owner = entry.get('owner', '')
    shares = entry.get('shared_with', [])
    if not isinstance(owner, str) or (owner and not owner.strip()):
        raise ValueError('owner must be a nonempty identity name')
    if not isinstance(shares, list) or any(not isinstance(x, str) or not x.strip() for x in shares):
        raise ValueError('shared_with must be a list of identity names')
    for flag in ('public', 'authenticated'):
        if flag in entry and type(entry[flag]) is not bool:
            raise ValueError(f'{flag} must be a boolean')
    if not (owner or shares or entry.get('public') or entry.get('authenticated')):
        raise ValueError('no ownership or entitlement declared')
    if known_names is not None and any(n not in known_names for n in [owner, *shares] if n):
        raise ValueError('owner/shared identity is not registered for this target')
    return method, tuple("*" if segment == "{id}" else segment for segment in path.split('/')[1:])


def _config_owners(config) -> dict:
    """authz.owners ({} when unset) of typed settings, a LoadedConfig or a config
    dict. Of a dict only the authz section is parsed, for unknown keys and types
    (merged over config.yaml's, which ships no owners), so a misspelt authz key or
    owners that do not map host strings to lists raise ConfigError. Not
    section_of: config_schema.validate_config calls config_problems, and
    section_of's parse would run validate_config again."""
    from harness import config_model
    if config is None or isinstance(config, dict):
        authz = config_model.section_types_only('authz', (config or {}).get('authz'))
    else:
        authz = config_model.settings_from(config).authz
    return dict(authz.owners or {})


def config_problems(config):
    """Every malformed authz.owners entry, for every host, as warning text. A
    section the typed config refuses (see _config_owners) is reported as its
    ConfigError's problems rather than raised: config_schema.validate_config
    reports, and loading such a config raises the same error."""
    from harness.config_model import ConfigError
    try:
        mapping = _config_owners(config)
    except ConfigError as exc:
        return [f'authz: {problem}; ignored' for problem in exc.problems]
    problems = []
    for host, entries in mapping.items():
        try:
            _parse_host_key(host)
        except ValueError as exc:
            problems.append(f'authz.owners[{host!r}]: {exc}')
            continue
        for index, entry in enumerate(entries):
            try:
                _entry(entry)
            except ValueError as exc:
                problems.append(f'authz.owners[{host!r}][{index}]: {exc}')
    return problems


def configured_owners(config):
    """authz.owners (None when unset) of typed settings, a LoadedConfig or a
    config dict. Only the authz section of a dict is parsed (strictly: a misspelt
    authz key, or owners that do not map hosts to lists, raise ConfigError), so a
    run's config snapshot with derived keys is accepted."""
    from harness import config_model
    if config is None or isinstance(config, dict):
        return config_model.section_from('authz', (config or {}).get('authz')).owners
    return config_model.settings_from(config).authz.owners


def load_ownership(config, target_url, identities, *, engagement_owners=None):
    """The ownership ledger for `target_url` from the config's authz.owners
    (typed settings, a LoadedConfig or a config dict: see configured_owners) and
    an engagement's own declared owners. An entry that does not parse is logged
    and ignored; the section's shape is checked strictly."""
    ledger = OwnershipLedger()
    known = {i.get('name') for i in identities}
    target = _target_of(target_url)
    scheme = urlsplit(target_url).scheme.lower()
    mapping = configured_owners(config) or {}
    problems = config_problems({'authz': {'owners': mapping}})
    lists = []
    for host, entries in mapping.items():
        try:
            if target and _key_matches(_parse_host_key(host), target, scheme):
                lists.append((f'config authz.owners[{host!r}]', entries))
        except ValueError:
            pass
    if engagement_owners is not None:
        lists.append(('engagement owners', engagement_owners))
    for source, entries in lists:
        if not isinstance(entries, list):
            problems.append(f'{source}: owners must be a list')
            continue
        for index, entry in enumerate(entries):
            try:
                method, segments = _entry(entry, known)
            except ValueError as exc:
                problems.append(f'{source}[{index}] ignored: {exc}')
                continue
            provenance = f"{source}[{index}] path {entry['path']!r}; most specific path wins, method wins ties; conflicting equal-specificity entries are unknown"
            fact = OwnershipFact(object_ref='', owner_principal_id=entry.get('owner', ''),
                shared_with=frozenset(entry.get('shared_with', [])), public=entry.get('public', False),
                authenticated=entry.get('authenticated', False), provenance=provenance)
            ledger.declare_pattern(target_url, method, segments, fact)
    for problem in dict.fromkeys(problems):
        log.warning('ownership: %s', problem)
    return ledger
