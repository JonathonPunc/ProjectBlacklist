"""Early warning: spot brand-lookalike hosts in new TLS certificates.

Each run reads the certificates logged since the last run (pipeline.ct),
scores every hostname (pipeline.lookalike), and:

  score >= FLAG      flagged straight away
  score == FLAG - 1  borderline: its home page is checked (pipeline.pagecheck),
                     now and on later runs for up to a day, and flagged if the
                     page asks for a password or secret and names the brand

Names that only lead to a registry's catch-all server (pipeline.catchall)
were never registered, so they're skipped, and dropped if already held.
When PILE or more flagged names sit under one registered domain that answers
for any name, a scanner probably made them up, so the name alone doesn't
count: they get a page check like a borderline name. Scammers use such
domains too, so names still count when there are only a few, when the domain's
own name looks like a brand's, or when another feed or a page check has
caught any name on it.

Flagged hosts stay listed for TTL. To measure how well this works, each run
also notes when a flagged host shows up in one of the other feeds (phishunt,
CERT Polska, HaGeZi, ...): already there when we flagged it, or later, and
then how much later. Hosts that never show up there aren't necessarily wrong:
those feeds miss plenty.

State lives in state/early-warning.json on the dist branch.
"""

from __future__ import annotations

import datetime as dt
import json
import statistics
import time
from collections.abc import Callable, Iterable
import zlib
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path

from . import catchall, ct, pagecheck
from .fetch import FetchError, Getter, cached
from .seen import SeenDomains
from .hosts import ancestors, normalize
from .lookalike import FLAG, Detector

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
# Tiled logs that publish names tiles. Each Let's Encrypt certificate is in one
# or both of these, so reading both catches about half again as many as one.
LOG_FAMILIES = ("Let's Encrypt Willow", "Let's Encrypt Sycamore")
# GitHub starts scheduled runs late or not at all when it's busy, so a run may
# find several hours of certificates waiting. It reads them for up to
# CT_BUDGET, saving its place as it goes; the next run carries on from there.
# Only a backlog beyond MAX_TILES (about 12 hours of Let's Encrypt) is skipped.
MAX_TILES = 48_000                # per log (~12M certificates); beyond it, skip ahead
CT_BUDGET = dt.timedelta(minutes=15)
CT_CHUNK = 1_000                  # tiles read from one log before switching to the next
CT_WORKERS = 16
PAGE_CHECKS = 3_000               # per run; about an hour's borderline names plus re-checks
PAGE_WORKERS = 128
# All page checks in one run. With CT_BUDGET this keeps the detector well
# inside the job's 40-minute limit, so the other lists still get published.
PAGE_BUDGET = dt.timedelta(minutes=10)
RECHECK_AFTER = dt.timedelta(minutes=50)  # just under the hourly run, which often starts late
MAX_TRIES = 3
PENDING_FOR = dt.timedelta(days=1)
TTL = dt.timedelta(days=14)
PILE = 10                         # flagged names under one domain that make it suspect as scanner junk
WILDCARD_REASON = "under a domain that answers any name"


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def select_logs(log_list: dict, now: dt.datetime) -> list[ct.Log]:
    """Usable shards of LOG_FAMILIES that can hold a certificate issued now."""
    horizon = now + dt.timedelta(days=400)
    out = []
    for op in log_list.get("operators", []):
        for log in op.get("tiled_logs", []):
            desc = log.get("description", "")
            if not desc.startswith(LOG_FAMILIES) or "usable" not in log.get("state", {}):
                continue
            ti = log.get("temporal_interval", {})
            try:
                start = dt.datetime.fromisoformat(ti["start_inclusive"].replace("Z", "+00:00"))
                end = dt.datetime.fromisoformat(ti["end_exclusive"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                continue
            if end > now and start < horizon:
                out.append(ct.Log(desc, log["monitoring_url"].rstrip("/")))
    return sorted(out, key=lambda lg: lg.name)


@dataclass
class Result:
    hosts: set[str]
    notes: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


class EarlyWarning:
    def __init__(self, *, dist: Path, cache: Path, get: Getter, detector: Detector,
                 now: dt.datetime, page_get: pagecheck.PageGetter | None = None,
                 clock: Callable[[], float] = time.monotonic, seen: SeenDomains | None = None,
                 resolve: catchall.Resolver | None = None) -> None:
        self.path = dist / "state" / "early-warning.json"
        self.cache, self.get, self.det, self.now = cache, get, detector, now
        self.page_get = page_get or pagecheck.fetch_page
        self.clock = clock
        self.seen = seen                              # optional memory of domains seen before
        data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}
        self.cursors: dict[str, int] = data.get("cursors", {})
        self.pending: dict[str, dict] = data.get("pending", {})
        self.flagged: dict[str, dict] = data.get("flagged", {})
        # Domains whose names piled up, and when one was last seen. Remembered so
        # that they don't have to pile up again once the first ones are gone.
        self.piles: dict[str, str] = {d: t for d, t in data.get("piles", {}).items()
                                      if now - _parse(t) <= TTL}
        self.catchall = catchall.CatchAll(detector.psl, resolve or catchall.resolve,
                                          data.get("catchall", {}), now, data.get("wildcards", {}))

    # -- certificates -------------------------------------------------------
    def _new_names(self, notes: list[str]) -> tuple[set[str], int]:
        raw, how = cached(LOG_LIST_URL, self.cache / "ct-log-list.json",
                          max_age=dt.timedelta(days=1), now=self.now, get=self.get)
        logs = select_logs(json.loads(raw), self.now)
        if not logs:
            notes.append("no Certificate Transparency logs selected")
        names: set[str] = set()
        certs = 0
        work: list[list] = []                         # [log, next entry, end]
        for log in logs:
            try:
                size = ct.checkpoint_size(self.get(f"{log.url}/checkpoint").decode("utf-8", "replace"))
            except (FetchError, ValueError) as exc:
                notes.append(f"{log.name}: {exc}")
                continue
            end = size // ct.TILE * ct.TILE
            start = self.cursors.get(log.url)
            if start is None or start > end:
                self.cursors[log.url] = end           # new log: start from now, don't backfill
                notes.append(f"{log.name}: starting at entry {end:,}")
                continue
            if end - start > MAX_TILES * ct.TILE:
                skipped = end - MAX_TILES * ct.TILE - start
                start = end - MAX_TILES * ct.TILE
                self.cursors[log.url] = start
                notes.append(f"{log.name}: fell behind, skipped {skipped:,} certificates")
            if start < end:
                work.append([log, start, end])
        # Take the logs in turns, a chunk at a time, so running out of time
        # leaves each one partly read rather than one read and one untouched.
        deadline = self.clock() + CT_BUDGET.total_seconds()
        while work and self.clock() < deadline:
            for w in list(work):
                log, pos, end = w
                stop = min(end, pos + CT_CHUNK * ct.TILE)
                try:
                    for _, ns in ct.read_names(log, pos, stop, self.get, workers=CT_WORKERS):
                        certs += 1
                        names.update(ns)
                except (FetchError, ValueError, OSError, EOFError, zlib.error) as exc:
                    # OSError, EOFError and zlib.error: a corrupt or cut-off gzip tile.
                    notes.append(f"{log.name}: {exc}; will retry from entry {pos:,}")
                    work.remove(w)
                    continue
                self.cursors[log.url] = w[1] = stop
                if stop >= end:
                    work.remove(w)
                if self.clock() >= deadline:
                    break
        left = sum(end - pos for _, pos, end in work)
        if left:
            notes.append(f"out of time: {left:,} certificates left for the next run")
        # Drop cursors for shards that have left the list.
        live = {lg.url for lg in logs}
        self.cursors = {u: c for u, c in self.cursors.items() if u in live}
        return names, certs

    # -- page checks --------------------------------------------------------
    def _terms(self, brand: str) -> list[str]:
        b = next((b for b in self.det.brands if b.name == brand), None)
        if b is None:
            return [brand.lower()]
        return [brand.lower(), *b.strong, *b.weak]

    def _password_counts(self, host: str) -> bool:
        """False when every brand name in host is a service that signs in
        without a password (WhatsApp, Telegram)."""
        flat = host.replace("-", "")
        named = {t for t in self.det.strong if t not in self.det.short and t in flat}
        return not named or not named <= self.det.no_password_login

    def _page_proof(self, host: str, f: dict) -> bool:
        """f was flagged on what its page asked for, by the current rules."""
        return any(r.startswith("page asks") and
                   (self._password_counts(host) or not r.startswith("page asks for a password"))
                   for r in f.get("reasons", []))

    def _owned(self, host: str) -> bool:
        reg = self.det.psl.registrable(host, private=False)
        return self.det.owns(reg) if reg else False

    def _check_pages(self, notes: list[str]) -> int:
        due = [h for h, p in self.pending.items()
               if p["tries"] == 0
               or (p["tries"] < MAX_TRIES and self.now - _parse(p["last"]) >= RECHECK_AFTER)]
        # First checks before re-checks, then names on domains we had never
        # seen a certificate for (likely just registered), newest first: a
        # phishing page is usually up in its first hours, and a name waits at
        # most PENDING_FOR. A name with no domain-memory answer counts as new.
        due = sorted(due, key=lambda h: (self.pending[h]["tries"] > 0,
                                         self.pending[h].get("new_domain") is False,
                                         -_parse(self.pending[h]["first"]).timestamp()))[:PAGE_CHECKS]
        if not due:
            return 0
        # Count the try before fetching, and save, so a run that never gets
        # past this point (killed at the job's time limit, say) doesn't leave
        # the same hosts waiting at zero tries for the next run to hang on.
        for host in due:
            self.pending[host]["tries"] += 1
            self.pending[host]["last"] = _iso(self.now)
        self.save(memory=False)
        pool = ThreadPoolExecutor(PAGE_WORKERS)
        futures = {pool.submit(self.page_get, h): h for h in due}
        done, late = wait(futures, timeout=PAGE_BUDGET.total_seconds())
        # Don't wait for stragglers: each one ends by its own deadline
        # (pagecheck.PAGE_DEADLINE). Checks that never started get their try back.
        pool.shutdown(wait=False, cancel_futures=True)
        unstarted = [futures[f] for f in late if f.cancelled()]
        for host in unstarted:
            self.pending[host]["tries"] -= 1
        if late:
            notes.append(f"page checks out of time: {len(late) - len(unstarted)} abandoned, "
                         f"{len(unstarted)} left for the next run")
        for fut in done:
            host = futures[fut]
            p = self.pending[host]
            try:
                page = fut.result()
            except Exception as exc:                  # a page getter bug shouldn't end the run
                notes.append(f"page check of {host} failed: {type(exc).__name__}: {exc}")
                continue
            if page is None:
                continue
            kind, why = pagecheck.verdict(page, self._terms(p["brand"]), self._owned,
                                          password_counts=self._password_counts(host))
            if kind == "phish":
                self._flag(host, p["score"] + 2, p["reasons"] + [why], first=p["first"])
                del self.pending[host]
            elif kind == "brand-site":
                del self.pending[host]
        return len(due) - len(unstarted)

    # -- bookkeeping --------------------------------------------------------
    def _rescore(self) -> None:
        """Apply detector changes to names already held, not just new ones.

        A name now on a brand's own domain (one added to brands.toml, say) is
        dropped. A name that no longer scores FLAG, and whose page didn't
        prove it by the current rules, goes back for a page check, unless
        another feed has since listed it."""
        self.pending = {h: p for h, p in self.pending.items() if self.det.score(h) is not None}
        for host, f in list(self.flagged.items()):
            s = self.det.score(host)
            if s is None:
                del self.flagged[host]
            elif s.score < FLAG and not f.get("confirmed") and not self._page_proof(host, f):
                del self.flagged[host]
                if s.score == FLAG - 1:
                    self.pending[host] = {"first": _iso(self.now), "last": _iso(self.now), "tries": 0,
                                          "score": s.score, "reasons": s.reasons, "brand": s.brand}

    def _drop_unregistered(self) -> int:
        """Drop held names that only lead to a catch-all, and mark the rest
        under a catch-all ending as registered so they aren't looked up again."""
        held = {**self.pending, **self.flagged}
        junk, real = self.catchall.unregistered(h for h, f in held.items() if not f.get("registered"))
        for h in real:
            held[h]["registered"] = True
        for h in junk:
            self.flagged.pop(h, None)
            self.pending.pop(h, None)
        return len(junk)

    def _wildcard(self, hosts: Iterable[str]) -> tuple[set[str], set[str]]:
        """(hosts that are part of a pile under a domain answering any name,
        hosts looked up and found not to be). See PILE."""
        reg = self.det.psl.registrable
        under: dict[str, set[str]] = {}
        for h in hosts:
            r = reg(h)
            if r and r != h:
                under.setdefault(r, set()).add(h)
        held: dict[str, set[str]] = {}
        caught = set()                            # domains with a name proven bad
        for h, f in self.flagged.items():
            r = reg(h)
            if r in under or r in self.piles:
                held.setdefault(r, set()).add(h)
                if f.get("confirmed") or self._page_proof(h, f):
                    caught.add(r)
        for r in caught:
            self.piles.pop(r, None)
        doubt = []
        for r, hs in under.items():
            s = self.det.score(r)
            if (r not in caught and (r in self.piles or len(hs | held.get(r, set())) >= PILE)
                    and not (s is not None and s.score >= FLAG - 1)):   # the owner chose a brand-like name
                doubt += hs
        wild, settled = self.catchall.wildcard(doubt)
        for h in wild:
            self.piles[reg(h)] = _iso(self.now)
        return wild, settled - wild

    def _to_page_check(self, host: str, score: int, reasons: list[str], brand: str) -> None:
        self.pending[host] = {"first": _iso(self.now), "last": _iso(self.now), "tries": 0,
                              "score": score, "reasons": [*reasons, WILDCARD_REASON],
                              "brand": brand, "wildcard": True}

    def _demote_wildcards(self) -> int:
        """Send held names flagged by name alone in a pile under a wildcard
        domain to a page check. Each is looked up once."""
        todo = [h for h, f in self.flagged.items()
                if not f.get("wildcard_checked") and not f.get("confirmed") and not self._page_proof(h, f)]
        wild, settled = self._wildcard(todo)
        for h in settled:
            self.flagged[h]["wildcard_checked"] = True
        for h in wild:
            f = self.flagged.pop(h)
            s = self.det.score(h)
            self._to_page_check(h, f["score"], f["reasons"], s.brand if s else "")
        return len(wild)

    def _flag(self, host: str, score: int, reasons: list[str], *, first: str | None = None) -> None:
        if host not in self.flagged:
            self.flagged[host] = {"first": first or _iso(self.now), "flagged": _iso(self.now),
                                  "score": score, "reasons": reasons}

    def confirm(self, others: dict[str, set[str]]) -> None:
        """Record when a flagged host first shows up in another feed."""
        for host, f in self.flagged.items():
            if f.get("confirmed"):
                continue
            names = [host, *ancestors(host)]
            for sid, hosts in others.items():
                if any(n in hosts for n in names):
                    f["confirmed"] = {"at": _iso(self.now), "by": sid}
                    break

    def _stats(self) -> dict:
        flagged = list(self.flagged.values())
        conf = [f for f in flagged if f.get("confirmed")]
        lead = [(_parse(f["confirmed"]["at"]) - _parse(f["flagged"])).total_seconds() / 3600 for f in conf]
        ahead = [h for h in lead if h > 0]           # confirmed the run we flagged it: already there
        return {"listed": len(flagged), "pending page check": len(self.pending),
                "already in other feeds": len(lead) - len(ahead),
                "later seen in other feeds": len(ahead),
                "median hours ahead": round(statistics.median(ahead), 1) if ahead else None}

    def run(self) -> Result:
        notes: list[str] = []
        self._rescore()
        dropped = self._drop_unregistered()
        demoted = self._demote_wildcards()
        names, certs = self._new_names(notes)
        hosts = {normalize(n[2:] if n.startswith("*.") else n) for n in names}
        hosts.discard(None)
        reg_of: dict[str, str] = {}
        new_regs: set[str] = set()
        if self.seen is not None:
            for h in hosts:
                r = self.det.psl.registrable(h)
                if r:
                    reg_of[h] = r
            new_regs = self.seen.add(reg_of.values())
        candidates = []
        for h in hosts:
            if h in self.flagged:
                continue
            s = self.det.score(h)
            if s is not None and (s.score >= FLAG or (s.score == FLAG - 1 and h not in self.pending)):
                candidates.append((h, s))
        junk, real = self.catchall.unregistered(h for h, _ in candidates)
        wild, _ = self._wildcard(h for h, s in candidates if s.score >= FLAG and h not in junk)
        new_flags = new_pending = 0
        for h, s in candidates:
            if h in junk:
                continue
            if h in wild:
                if h not in self.pending:
                    self._to_page_check(h, s.score, s.reasons, s.brand)
                    new_pending += 1
            elif s.score >= FLAG:
                self._flag(h, s.score, s.reasons)
                self.pending.pop(h, None)
                new_flags += 1
            else:
                self.pending[h] = {"first": _iso(self.now), "last": _iso(self.now), "tries": 0,
                                   "score": s.score, "reasons": s.reasons, "brand": s.brand}
                if h in reg_of:
                    self.pending[h]["new_domain"] = reg_of[h] in new_regs
                new_pending += 1
            if h in real:
                (self.flagged.get(h) or self.pending[h])["registered"] = True
        before = len(self.flagged)
        checked = self._check_pages(notes)
        by_page = len(self.flagged) - before
        # Expire.
        self.flagged = {h: f for h, f in self.flagged.items() if self.now - _parse(f["flagged"]) <= TTL}
        self.pending = {h: p for h, p in self.pending.items()
                        if p["tries"] < MAX_TRIES and self.now - _parse(p["first"]) <= PENDING_FOR}
        notes.insert(0, f"{certs:,} new certificates, {len(hosts):,} names: {new_flags} flagged by name, "
                        f"{new_pending} borderline, {checked} pages checked, {by_page} flagged by page")
        if junk or dropped:
            traps = sorted(e for e, k in self.catchall.known.items() if k["ips"])
            notes.append(f"catch-all endings ({', '.join(traps)}): skipped {len(junk):,} new names "
                         f"and dropped {dropped:,} held ones that nobody registered")
        if wild or demoted:
            notes.append(f"wildcard domains: {len(wild):,} new names and {demoted:,} held ones "
                         f"sent to a page check instead of flagged by name")
        if self.seen is not None:
            regs = set(reg_of.values())
            warm = "" if self.seen.warm else " (still warming up: most look new for the first 60 days)"
            notes.append(f"domain memory: {len(new_regs):,} of {len(regs):,} domains seen for the first time"
                         f"{warm}; about {self.seen.estimate():,} remembered"
                         + ("; started a new generation" if self.seen.rotated else ""))
        return Result(set(self.flagged), notes, self._stats())

    def save(self, *, memory: bool = True) -> None:
        """Write state; memory=False skips the (large) domain memory."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {"cursors": self.cursors, "pending": self.pending, "flagged": self.flagged,
                "catchall": self.catchall.known, "wildcards": self.catchall.domains,
                "piles": self.piles}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.path)
        if memory and self.seen is not None:
            self.seen.save()


def previous_hosts(dist: Path, now: dt.datetime) -> set[str] | None:
    """Hosts the last good run listed and still within TTL, for a run where the
    detector failed. None if there is no readable saved state."""
    path = dist / "state" / "early-warning.json"
    try:
        flagged = json.loads(path.read_text(encoding="utf-8")).get("flagged", {})
        return {h for h, f in flagged.items() if now - _parse(f["flagged"]) <= TTL}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
