"""Spot names that nobody registered, under a domain ending that answers for everything.

Some registries (.ph among them) answer for every name under their ending,
registered or not, and point them all at one parking server. A server like
that can get a certificate for any name it's asked for, so the certificate
logs fill with lookalike names that were never registered: an email scanner
following a phishing link, junk stuck to the front of the address and all, is
enough to make one. They lead nowhere, so listing them only costs space and
page checks.

To find such an ending, look up a made-up name under it. If that resolves, the
ending is a catch-all, and a name that resolves only to the catch-all's
addresses isn't registered. Only ICANN endings are probed: a platform such as
workers.dev also answers for made-up names, but its real tenants share its
addresses, so they couldn't be told apart.
"""

from __future__ import annotations

import datetime as dt
import secrets
import socket
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor

from .hosts import PublicSuffixList

# A host's addresses, or None if it has none or the lookup failed.
Resolver = Callable[[str], "frozenset[str] | None"]

RECHECK = dt.timedelta(days=1)    # how long a probe result is trusted
PROBES = 2                        # made-up names per ending; a parking server may answer from a few addresses
WORKERS = 64


def resolve(host: str) -> frozenset[str] | None:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return None
    return frozenset(str(i[4][0]) for i in infos) or None


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


class CatchAll:
    """Which endings are catch-alls, remembered between runs in `known`:
    {ending: {"ips": [...], "checked": iso}}, with an empty list for an ending
    whose made-up names don't resolve."""

    def __init__(self, psl: PublicSuffixList, resolver: Resolver, known: dict[str, dict],
                 now: dt.datetime) -> None:
        self.psl, self.resolver, self.now = psl, resolver, now
        self.known = {s: k for s, k in known.items() if now - _parse(k["checked"]) < RECHECK}

    def ending(self, host: str) -> str:
        return self.psl.public_suffix(host, private=False)

    def _probe(self, ending: str) -> list[str]:
        ips: set[str] = set()
        for _ in range(PROBES):
            got = self.resolver(f"pb-{secrets.token_hex(10)}.{ending}")
            if got:
                ips |= got
        return sorted(ips)

    def catchalls(self, hosts: Iterable[str]) -> dict[str, frozenset[str]]:
        """The catch-all endings among these hosts' endings, with their addresses."""
        endings = {self.ending(h) for h in hosts}
        endings.discard("")
        todo = sorted(e for e in endings if e not in self.known)
        if todo:
            with ThreadPoolExecutor(WORKERS) as pool:
                for e, ips in zip(todo, pool.map(self._probe, todo)):
                    self.known[e] = {"ips": ips, "checked": _iso(self.now)}
        return {e: frozenset(self.known[e]["ips"]) for e in endings if self.known[e]["ips"]}

    def unregistered(self, hosts: Iterable[str]) -> tuple[set[str], set[str]]:
        """(hosts that only reach a catch-all, hosts under a catch-all that are registered).

        Hosts not under a catch-all ending are in neither set, nor is one whose
        lookup failed, so it's looked at again next time."""
        hosts = list(hosts)
        traps = self.catchalls(hosts)
        under = [h for h in hosts if self.ending(h) in traps]
        if not under:
            return set(), set()
        with ThreadPoolExecutor(WORKERS) as pool:
            found = list(pool.map(self.resolver, under))
        junk, real = set(), set()
        for h, ips in zip(under, found):
            if ips is None:
                continue
            (junk if ips <= traps[self.ending(h)] else real).add(h)
        return junk, real
