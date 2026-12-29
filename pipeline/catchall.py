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

A single registered domain can do the same (wildcard DNS). There the names
are registered, but nobody chose them: a server that gets certificates on
demand takes whatever name a visitor or a scanner asks for, so the logs fill
with names like `update.www.sharepoint.example.se`. `wildcard` finds hosts
that lead only to such a domain's catch-all addresses, so the detector can
ask their page for proof instead of trusting the name.
"""

from __future__ import annotations

import datetime as dt
import secrets
import socket
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor

from .hosts import PublicSuffixList

# A host's addresses, or None if it has none or the lookup failed. A resolver
# may raise TryAgain when the answer didn't come in time, so that a slow
# nameserver isn't taken as "no such name".
Resolver = Callable[[str], "frozenset[str] | None"]

RECHECK = dt.timedelta(days=1)    # how long a probe result is trusted
PROBES = 2                        # made-up names per ending; a parking server may answer from a few addresses
WORKERS = 64


class TryAgain(Exception):
    """The lookup failed for now (a timeout, say); the name may well exist."""


def resolve(host: str) -> frozenset[str] | None:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        if exc.errno == socket.EAI_AGAIN:
            raise TryAgain(host) from exc
        return None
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
                 now: dt.datetime, domains: dict[str, dict] | None = None) -> None:
        self.psl, self.resolver, self.now = psl, resolver, now
        fresh = lambda store: {s: k for s, k in store.items() if now - _parse(k["checked"]) < RECHECK}
        self.known = fresh(known)                 # endings
        self.domains = fresh(domains or {})       # registered domains, same shape

    def ending(self, host: str) -> str:
        return self.psl.public_suffix(host, private=False)

    def _lookup(self, host: str) -> frozenset[str] | None:
        try:
            return self.resolver(host)
        except TryAgain:
            return None

    def _probe(self, ending: str) -> list[str] | None:
        """Addresses made-up names under ending resolve to, or None if a
        lookup timed out and there's no answer yet."""
        ips: set[str] = set()
        for _ in range(PROBES):
            try:
                got = self.resolver(f"pb-{secrets.token_hex(10)}.{ending}")
            except TryAgain:
                if not ips:
                    return None
                continue
            if got:
                ips |= got
        return sorted(ips)

    def _answers(self, names: set[str], store: dict[str, dict]) -> dict[str, frozenset[str] | None]:
        """The addresses made-up names under each of names resolve to (empty
        if none, None if the lookups timed out), probing those not in store
        and remembering the answers there."""
        todo = sorted(n for n in names if n not in store)
        if todo:
            with ThreadPoolExecutor(WORKERS) as pool:
                for n, ips in zip(todo, pool.map(self._probe, todo)):
                    if ips is not None:
                        store[n] = {"ips": ips, "checked": _iso(self.now)}
        return {n: frozenset(store[n]["ips"]) if n in store else None for n in names}

    def catchalls(self, hosts: Iterable[str]) -> dict[str, frozenset[str]]:
        """The catch-all endings among these hosts' endings, with their addresses."""
        endings = {self.ending(h) for h in hosts}
        endings.discard("")
        return {e: ips for e, ips in self._answers(endings, self.known).items() if ips}

    def wildcard(self, hosts: Iterable[str]) -> tuple[set[str], set[str]]:
        """(hosts below a registered domain that answers for any name and that
        lead only to its catch-all addresses, hosts settled either way).

        A host on a platform such as pages.dev is never in the first set: the
        platform itself answers for made-up names, so its tenants can't be
        told apart. A host whose lookups failed is in neither set."""
        reg_of, settled = {}, set()
        for h in hosts:
            r = self.psl.registrable(h)
            if r is None or r == h:
                settled.add(h)                    # nothing in front of a domain to doubt
            else:
                reg_of[h] = r
        icann = {r: self.psl.registrable(r, private=False) for r in set(reg_of.values())}
        answers = self._answers(set(reg_of.values()) | {i for i in icann.values() if i}, self.domains)
        under = []
        for h, r in reg_of.items():
            platform = answers.get(icann[r]) if icann[r] and icann[r] != r else frozenset()
            if answers[r] is None or platform is None:
                continue                          # no answer yet: try again next run
            if not answers[r] or platform:
                settled.add(h)
            else:
                under.append(h)
        if not under:
            return set(), settled
        with ThreadPoolExecutor(WORKERS) as pool:
            found = list(pool.map(self._lookup, under))
        wild = set()
        for h, ips in zip(under, found):
            if ips is None:
                continue
            settled.add(h)
            if ips <= answers[reg_of[h]]:
                wild.add(h)
        return wild, settled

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
            found = list(pool.map(self._lookup, under))
        junk, real = set(), set()
        for h, ips in zip(under, found):
            if ips is None:
                continue
            (junk if ips <= traps[self.ending(h)] else real).add(h)
        return junk, real
