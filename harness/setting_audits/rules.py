"""The rules the setting audits hold a provider's settings against."""
from __future__ import annotations

from harness.setting_audits.contract import Rule

OPEN_STORAGE = Rule(
    "storage_open_to_everybody", "Storage is read only by those it is meant for; nothing lets everybody in.", "high",
    "Take the public grant away and switch on the provider's block of public access for the account.")
SHARED_COPY = Rule(
    "copy_shared_with_everybody", "A copy of a database or disk is shared with named accounts at most, never with everybody.", "high",
    "Stop sharing the copy, then treat what it held as read by others.")
ADMIN_PORT = Rule(
    "administration_port_open_to_the_world", "An administration port is reached from known addresses only.", "high",
    "Limit the rule to the addresses of those who administer, or use the provider's own session service.")
SECOND_FACTOR = Rule(
    "administrator_without_second_factor", "Every account that may administer needs a second factor to sign in.", "high",
    "Register a second factor for the account, or take its password away.")
OLD_KEY = Rule(
    "key_older_than_a_year", "A long-lived key is replaced at least once a year.", "medium",
    "Make a new key, move its users over, and delete the old one.")
AUDIT_LOG = Rule(
    "audit_log_off", "Changes in the account are written to a log that is kept.", "medium",
    "Switch the log on for all regions and keep it where the account's administrators cannot delete it.")
ROLE_FOR_ANYBODY = Rule(
    "role_anybody_may_take", "A role is taken only by named accounts and services.", "critical",
    "Name the accounts that may take the role, or delete it.")
RAISE_OWN_RIGHTS = Rule(
    "user_can_raise_own_rights", "A user cannot give themselves rights they were not given.", "high",
    "Take the right away, or limit it with a boundary.")
METADATA_V1 = Rule(
    "metadata_service_version_1", "A machine's metadata service answers only to a session token.", "medium",
    "Require session tokens (version 2) on the machine.")
GUEST_RIGHTS = Rule(
    "guests_see_the_directory", "A guest sees no more of the directory than their own entry.", "medium",
    "Set the guests' access to the most restricted level, and let only administrators invite.")

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}


def admin_ports_in(first: int, last: int) -> list[int]:
    return [port for port in ADMIN_PORTS if first <= port <= last]


def ports_text(ports: list[int]) -> str:
    return ", ".join(f"{port} ({ADMIN_PORTS[port]})" for port in sorted(set(ports)))
