"""Tests for the early-warning detector. No network: CT logs and pages are faked."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import shutil
import struct
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path

from pipeline import catchall, ct, early, pagecheck, seen
from pipeline.seen import SeenDomains
from pipeline.build import PSL_URL, TRANCO_URL, Builder
from pipeline.fetch import FetchError
from pipeline.hosts import PublicSuffixList
from pipeline.lookalike import FLAG, Detector
from tests.test_pipeline import PSL, ROOT, T0, tranco_zip

PSL_PLUS = PSL.replace("// ===END ICANN DOMAINS===", "top\nph\ncom.ph\nme\nbe\nnl\norg.uk\n// ===END ICANN DOMAINS===")

CONFIG = {
    "keywords": ["login", "verify", "secure", "account", "wallet"],
    "risky_tlds": ["top"],
    "tunnel_words": ["vpn", "vless"],
    "no_password_login": ["whatsapp"],
    "not_brands": ["finance", "enpass", "applied"],
    "brand": [
        {"name": "PayPal", "strong": ["paypal"], "domains": ["paypal.com"]},
        {"name": "Apple", "strong": ["icloud", "appleid"], "word_start": ["icloud"], "weak": ["apple"],
         "domains": ["apple.com", "icloud.com"]},
        {"name": "Discord", "strong": ["discord"], "domains": ["discord.com"]},
        {"name": "Binance", "strong": ["binance"], "domains": ["binance.com"]},
        {"name": "Meta", "strong": ["facebook", "whatsapp"], "domains": ["facebook.com"]},
        {"name": "DHL", "strong": ["dhl"], "domains": ["dhl.com", "dhlparcel.nl", "cloud.com"]},
        {"name": "Chase", "weak": ["chase"], "domains": ["chase.com"]},
        {"name": "E-ZPass", "strong": ["ezpass"], "domains": []},
    ],
}


def detector() -> Detector:
    return Detector(CONFIG, PublicSuffixList(PSL_PLUS))


class Lookalike(unittest.TestCase):
    def setUp(self) -> None:
        self.d = detector()

    def score(self, host: str) -> int:
        s = self.d.score(host)
        return s.score if s else -1

    def test_flags_brand_with_phishing_words(self) -> None:
        self.assertGreaterEqual(self.score("paypal-login-verify.com"), FLAG)
        self.assertGreaterEqual(self.score("pay-pal-secure.pages.dev"), FLAG)     # split by a hyphen
        self.assertGreaterEqual(self.score("paypal.com.account-check.top"), FLAG)  # carries the real domain
        self.assertGreaterEqual(self.score("paypa1-login.com"), FLAG)             # 1 for l
        self.assertGreaterEqual(self.score("paypai-login.com"), FLAG)             # typo
        self.assertGreaterEqual(self.score("chase-secure-login.top"), FLAG)       # weak word + evidence

    def test_brand_alone_is_borderline_not_flagged(self) -> None:
        self.assertEqual(self.score("paypal-shop.com"), FLAG - 1)
        self.assertLess(self.score("chase-login.com"), FLAG)

    def test_real_brand_domains_never_scored(self) -> None:
        self.assertIsNone(self.d.score("paypal.com"))
        self.assertIsNone(self.d.score("login.paypal.com"))
        self.assertIsNone(self.d.score("pages.dev"))

    def test_brand_name_under_a_country_code_is_the_brands(self) -> None:
        for host in ("dhl.be", "cloud.mail.parcel.dhl.be", "paypal.co.uk", "dhlparcel.be", "facebook.com.ph"):
            self.assertIsNone(self.d.score(host), host)
        # Not the exact name, a generic label of a listed domain (cloud.com),
        # or a country code anyone can buy: still judged.
        for host in ("dhl-login.be", "paypal-secure.co.uk", "cloud.be", "paypal.io", "paypal.me",
                     "paypal.org.uk"):
            self.assertIsNotNone(self.d.score(host), host)
        self.assertGreaterEqual(self.score("dhl-login-verify.be"), FLAG)

    def test_real_domain_inside_a_name_needs_other_evidence(self) -> None:
        # VPN "bug host" names carry a real domain but nothing else: page check.
        self.assertEqual(self.score("cache.paypal.com.somevps.org"), FLAG - 1)
        self.assertGreaterEqual(self.score("secure.paypal.com.somevps.org"), FLAG)
        self.assertIn("carries paypal.com", self.d.score("cache.paypal.com.somevps.org").reasons)

    def test_ordinary_words_are_not_brands(self) -> None:
        for host in ("purchased.com", "kintai-cloud.com", "multicloud.com", "di-scordino.com",
                     "finance-login.com", "enpass-login.com", "applied-login.com", "adhlabs.com",
                     "vcloud-login.com"):
            self.assertLess(self.score(host), FLAG - 1, host)

    def test_lookalike_unicode(self) -> None:
        # "fасebook" with a Cyrillic а and с
        host = "fасebook".encode("idna").decode("ascii") + ".ph"
        s = self.d.score(host)
        self.assertIsNotNone(s)
        self.assertGreaterEqual(s.score, FLAG)
        self.assertIn("lookalike letters", s.reasons)

    def test_vpn_tunnel_names_not_scored(self) -> None:
        self.assertEqual(self.score("graph.facebook.com.vlesscf.top"), 0)

    def test_real_config_loads(self) -> None:
        d = Detector.load(ROOT / "data" / "brands.toml", PublicSuffixList(PSL_PLUS))
        self.assertGreater(len(d.brands), 20)
        self.assertGreaterEqual(d.score("paypal-login-verify.com").score, FLAG)

    def test_real_config_false_positives_seen_in_production(self) -> None:
        d = Detector.load(ROOT / "data" / "brands.toml", PublicSuffixList(PSL_PLUS))
        # Walmart's own domains.
        self.assertIsNone(d.score("mfa.wal-mart.com"))
        self.assertIsNone(d.score("support.walmartdataventures.com"))
        # "gmail" inside another word: Chiang Mai, someone's address as a name.
        for host in ("chiangmailocal.org", "support.imgmail.com", "update.txgzgmail.example.com"):
            s = d.score(host)
            self.assertNotEqual(s.brand, "Google", host)
        self.assertGreaterEqual(d.score("gmail-login-verify.com").score, FLAG)
        self.assertGreaterEqual(d.score("secure-gmail-login.com").score, FLAG)


# ---------------------------------------------------------------- CT ---

def leaf(names: list[str], ts: int = 1) -> bytes:
    """A precert TileLeaf whose TBS holds a subjectAltName with these names."""
    gn = b"".join(b"\x82" + bytes([len(n)]) + n.encode() for n in names)
    seq = b"\x30" + bytes([len(gn)]) + gn
    ext = ct.SAN_OID + b"\x04" + bytes([len(seq)]) + seq
    tbs = b"\x30\x00" + ext
    out = struct.pack(">QH", ts, 1) + b"\x00" * 32
    out += len(tbs).to_bytes(3, "big") + tbs + b"\x00\x00"           # TBS, no extensions
    out += (3).to_bytes(3, "big") + b"abc" + b"\x00\x00"             # pre-certificate, empty chain
    return out


class CT(unittest.TestCase):
    def test_tile_path(self) -> None:
        self.assertEqual(ct.tile_path(1234067), "x001/x234/067")
        self.assertEqual(ct.tile_path(5), "005")
        self.assertEqual(ct.tile_path(1000), "x001/000")

    def test_data_tile(self) -> None:
        data = leaf(["a.example.com", "*.b.example.com"], 7) + leaf(["c.example.org"], 8)
        self.assertEqual(list(ct.tile_entries(data)),
                         [(7, ["a.example.com", "*.b.example.com"]), (8, ["c.example.org"])])

    def test_names_tile(self) -> None:
        rows = [{"Timestamp": 5, "Subject": {"CommonName": "x.com"}, "DNS": ["x.com", "www.x.com"]},
                {"Timestamp": 6, "Subject": {"CommonName": "only-cn.com"}}]
        data = "\n".join(json.dumps(r) for r in rows).encode()
        self.assertEqual(list(ct.names_entries(data)), [(5, ["x.com", "www.x.com"]), (6, ["only-cn.com"])])

    def test_checkpoint(self) -> None:
        self.assertEqual(ct.checkpoint_size("log.example/2027h1\n1234\nhash=\n\n— sig\n"), 1234)
        with self.assertRaises(ValueError):
            ct.checkpoint_size("<html>")


# ---------------------------------------------------------- pagecheck ---

class PageCheck(unittest.TestCase):
    owned = staticmethod(lambda h: h.endswith("paypal.com"))

    def test_login_form_naming_brand(self) -> None:
        page = pagecheck.Page("x.top", '<title>PayPal: Log in</title><input type="password" name=p>')
        self.assertEqual(pagecheck.verdict(page, ["paypal"], self.owned)[0], "phish")

    def test_secret_phrase(self) -> None:
        page = pagecheck.Page("x.top", "<p>Enter your MetaMask secret recovery phrase</p>")
        self.assertEqual(pagecheck.verdict(page, ["metamask"], self.owned)[0], "phish")

    def test_redirect_to_real_brand(self) -> None:
        page = pagecheck.Page("www.paypal.com", "")
        self.assertEqual(pagecheck.verdict(page, ["paypal"], self.owned)[0], "brand-site")

    def test_needs_both_signals(self) -> None:
        self.assertEqual(pagecheck.verdict(pagecheck.Page("x.top", "<p>PayPal accepted here</p>"),
                                           ["paypal"], self.owned)[0], "none")
        self.assertEqual(pagecheck.verdict(pagecheck.Page("x.top", '<input type="password">'),
                                           ["paypal"], self.owned)[0], "none")

    def test_password_alone_does_not_count_when_told(self) -> None:
        tool = pagecheck.Page("x.top", '<title>WhatsApp sender</title><input type="password">')
        code = pagecheck.Page("x.top", "<title>WhatsApp</title><p>Enter your verification code</p>")
        self.assertEqual(pagecheck.verdict(tool, ["whatsapp"], self.owned)[0], "phish")
        self.assertEqual(pagecheck.verdict(tool, ["whatsapp"], self.owned, password_counts=False)[0], "none")
        self.assertEqual(pagecheck.verdict(code, ["whatsapp"], self.owned, password_counts=False)[0], "phish")


# -------------------------------------------------------------- early ---

LOG_URL = "https://mon.example-ct.test/2027h1"


def log_list(desc: str = "Let's Encrypt Willow2027h1") -> bytes:
    return json.dumps({"operators": [{"name": "Let's Encrypt", "tiled_logs": [{
        "description": desc, "monitoring_url": LOG_URL + "/", "state": {"usable": {}},
        "temporal_interval": {"start_inclusive": "2026-12-16T00:00:00Z",
                              "end_exclusive": "2027-06-17T00:00:00Z"}}]}]}).encode()


def names_tile(names_per_entry: list[list[str]]) -> bytes:
    lines = [json.dumps({"Timestamp": 1, "DNS": ns}) for ns in names_per_entry]
    lines += [json.dumps({"Timestamp": 1, "DNS": ["filler.example.com"]})] * (ct.TILE - len(lines))
    return gzip.compress("\n".join(lines).encode())


class FakeCT:
    def __init__(self) -> None:
        self.size = 2 * ct.TILE + 10
        self.tiles: dict[int, bytes] = {}
        self.pages: dict[str, pagecheck.Page | None] = {}
        self.calls: list[str] = []
        self.page_calls: list[str] = []
        self.dns: dict[str, frozenset[str] | str | None] = {}  # exact names, or "*.ending"; "timeout" times out
        self.lookups: list[str] = []

    def get(self, u: str) -> bytes:
        self.calls.append(u)
        if u == early.LOG_LIST_URL:
            return log_list()
        if u == PSL_URL:
            return PSL_PLUS.encode()
        if u == TRANCO_URL:
            return tranco_zip()
        if u == f"{LOG_URL}/checkpoint":
            return f"example\n{self.size}\nhash\n".encode()
        prefix = f"{LOG_URL}/tile/names/"
        if u.startswith(prefix):
            index = int(u[len(prefix):].replace("x", "").replace("/", ""))
            if index in self.tiles:
                return self.tiles[index]
            return names_tile([])
        raise FetchError(f"{u}: HTTP 404")

    def page(self, host: str) -> pagecheck.Page | None:
        self.page_calls.append(host)
        return self.pages.get(host)

    def resolve(self, host: str) -> frozenset[str] | None:
        self.lookups.append(host)
        got = self.dns.get(host)
        if host not in self.dns:
            labels = host.split(".")
            for i in range(1, len(labels)):
                wild = "*." + ".".join(labels[i:])
                if wild in self.dns:
                    got = self.dns[wild]
                    break
        if got == "timeout":
            raise catchall.TryAgain(host)
        return got


class EarlyWarningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.dist, self.cache = self.tmp / "dist", self.tmp / "cache"
        self.web = FakeCT()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def ew(self, now: dt.datetime) -> early.EarlyWarning:
        return early.EarlyWarning(dist=self.dist, cache=self.cache, get=self.web.get,
                                  detector=detector(), now=now, page_get=self.web.page,
                                  resolve=self.web.resolve)

    def run_once(self, now: dt.datetime) -> early.Result:
        e = self.ew(now)
        r = e.run()
        e.save()
        return r

    def test_select_logs(self) -> None:
        logs = early.select_logs(json.loads(log_list()), T0)
        self.assertEqual([lg.url for lg in logs], [LOG_URL])
        self.assertEqual(early.select_logs(json.loads(log_list("Some Other Log")), T0), [])
        far = T0 + dt.timedelta(days=365 * 2)
        self.assertEqual(early.select_logs(json.loads(log_list()), far), [])     # expired shard

    def test_out_of_time_leaves_the_rest_for_the_next_run(self) -> None:
        self.run_once(T0)                                        # cursor at tile 2
        self.web.size = 6 * ct.TILE
        self.web.tiles[2] = names_tile([["paypal-login-verify.com"]])
        self.web.tiles[5] = names_tile([["facebook-login-verify.com"]])
        ticks = iter(range(0, 10**6, 500))                       # each look at the clock: +500 s
        with mock.patch.object(early, "CT_CHUNK", 1):
            e = early.EarlyWarning(dist=self.dist, cache=self.cache, get=self.web.get, detector=detector(),
                                   now=T0 + dt.timedelta(hours=1), page_get=self.web.page,
                                   resolve=self.web.resolve, clock=lambda: next(ticks))
            r = e.run()
            e.save()
        self.assertEqual(r.hosts, {"paypal-login-verify.com"})
        self.assertTrue(any("left for the next run" in n for n in r.notes), r.notes)
        self.assertEqual(e.cursors[LOG_URL], 3 * ct.TILE)        # kept its place
        r = self.run_once(T0 + dt.timedelta(hours=2))
        self.assertEqual(r.hosts, {"paypal-login-verify.com", "facebook-login-verify.com"})
        self.assertFalse(any("skipped" in n for n in r.notes), r.notes)

    def test_new_names_are_page_checked_first(self) -> None:
        self.run_once(T0)
        path = self.dist / "state" / "early-warning.json"
        state = json.loads(path.read_text())
        def pend(first: dt.datetime) -> dict:
            return {"first": early._iso(first), "last": early._iso(first), "tries": 0,
                    "score": 3, "reasons": [], "brand": "PayPal"}
        state["pending"] = {"paypal-older.com": pend(T0), "paypal-newer.com": pend(T0 + dt.timedelta(hours=1))}
        path.write_text(json.dumps(state))
        with mock.patch.object(early, "PAGE_CHECKS", 1):
            self.run_once(T0 + dt.timedelta(hours=2))
        self.assertEqual(self.web.page_calls, ["paypal-newer.com"])

    def test_hosts_on_brand_domains_are_dropped_from_earlier_flags(self) -> None:
        self.run_once(T0)
        path = self.dist / "state" / "early-warning.json"
        state = json.loads(path.read_text())
        old = {"first": "2026-01-01T00:00:00Z", "flagged": early._iso(T0), "score": 4, "reasons": []}
        state["flagged"] = {"cloud.mail.parcel.dhl.be": old, "dhl-login-verify.be": old,
                            "cache.paypal.com.somevps.org": old,                  # old rule: back to pending
                            "www.paypal.com.othervps.org": {**old, "confirmed": {"at": early._iso(T0), "by": "hagezi-tif"}}}
        state["pending"] = {"dhl.be": {"first": early._iso(T0), "last": early._iso(T0), "tries": 0,
                                       "score": 3, "reasons": [], "brand": "DHL"}}
        path.write_text(json.dumps(state))
        r = self.run_once(T0 + dt.timedelta(hours=1))
        self.assertEqual(r.hosts, {"dhl-login-verify.be", "www.paypal.com.othervps.org"})
        self.assertEqual(set(json.loads(path.read_text())["pending"]), {"cache.paypal.com.somevps.org"})
        self.assertNotIn("dhl.be", self.web.page_calls)

    def test_first_run_starts_at_the_head_without_backfill(self) -> None:
        r = self.run_once(T0)
        self.assertEqual(r.hosts, set())
        self.assertFalse(any("/tile/" in u for u in self.web.calls))
        state = json.loads((self.dist / "state" / "early-warning.json").read_text())
        self.assertEqual(state["cursors"][LOG_URL], 2 * ct.TILE)

    def test_flags_by_name_and_by_page(self) -> None:
        self.run_once(T0)
        self.web.size = 4 * ct.TILE + 3
        self.web.tiles[2] = names_tile([["paypal-login-verify.com"], ["*.paypal-shop.com", "paypal-shop.com"],
                                        ["paypal.com"], ["ordinary.org"]])
        self.web.tiles[3] = names_tile([["facebook-gifts.com"]])
        self.web.pages["paypal-shop.com"] = pagecheck.Page(
            "paypal-shop.com", "<title>PayPal</title><input type='password'>")
        self.web.pages["facebook-gifts.com"] = pagecheck.Page("facebook-gifts.com", "<p>hello</p>")
        r = self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertEqual(r.hosts, {"paypal-login-verify.com", "paypal-shop.com"})
        self.assertNotIn("/tile/names/004", " ".join(self.web.calls))     # partial tile skipped
        state = json.loads((self.dist / "state" / "early-warning.json").read_text())
        self.assertEqual(state["cursors"][LOG_URL], 4 * ct.TILE)
        self.assertIn("facebook-gifts.com", state["pending"])                # checked again later
        self.assertIn("names paypal", state["flagged"]["paypal-shop.com"]["reasons"][-1])

    def test_pending_rechecked_then_dropped(self) -> None:
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["facebook-gifts.com"]])
        t = T0 + dt.timedelta(minutes=30)
        self.run_once(t)
        self.run_once(t + dt.timedelta(minutes=30))                          # too soon to re-check
        self.assertEqual(self.web.page_calls.count("facebook-gifts.com"), 1)
        self.run_once(t + dt.timedelta(hours=2))
        self.run_once(t + dt.timedelta(hours=4))
        self.assertEqual(self.web.page_calls.count("facebook-gifts.com"), 3)
        state = json.loads((self.dist / "state" / "early-warning.json").read_text())
        self.assertNotIn("facebook-gifts.com", state["pending"])

    def test_confirmation_and_expiry(self) -> None:
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["paypal-login-verify.com"]])
        t = T0 + dt.timedelta(minutes=30)
        self.run_once(t)
        e = self.ew(t + dt.timedelta(hours=5))
        e.run()
        e.confirm({"phishunt": {"paypal-login-verify.com"}})
        self.assertEqual(e._stats()["later seen in other feeds"], 1)
        self.assertEqual(e._stats()["median hours ahead"], 5.0)
        e.save()
        r = self.run_once(t + early.TTL + dt.timedelta(hours=1))
        self.assertEqual(r.hosts, set())

    def test_already_listed_elsewhere_is_not_counted_as_ahead(self) -> None:
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["paypal-login-verify.com"], ["facebook-login-verify.com"]])
        e = self.ew(T0 + dt.timedelta(minutes=30))
        e.run()
        e.confirm({"hagezi-tif": {"facebook-login-verify.com"}})          # the same run: no lead
        stats = e._stats()
        self.assertEqual((stats["already in other feeds"], stats["later seen in other feeds"]), (1, 0))
        self.assertIsNone(stats["median hours ahead"])

    def test_unregistered_names_under_a_catch_all_are_skipped(self) -> None:
        self.run_once(T0)
        path = self.dist / "state" / "early-warning.json"
        state = json.loads(path.read_text())
        old = {"first": early._iso(T0), "flagged": early._iso(T0), "score": 5, "reasons": []}
        state["flagged"] = {"4facebook-login-verify.ph": old, "paypal-login-verify.com": old}
        path.write_text(json.dumps(state))
        self.web.dns = {"*.ph": frozenset({"162.4.84.242"}),             # the registry's parking server
                        "paypal-secure-login.ph": frozenset({"203.0.113.9"}),   # really registered
                        "paypal-login-verify.com": frozenset({"203.0.113.7"})}
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["facebook-login-verify.ph"], ["www.facebook-login-verify.com.ph"],
                                        ["paypal-secure-login.ph"], ["facebook-login-verify.top"]])
        r = self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertEqual(r.hosts, {"paypal-login-verify.com", "paypal-secure-login.ph", "facebook-login-verify.top"})
        self.assertTrue(any("skipped 2 new names and dropped 1 held" in n for n in r.notes), r.notes)
        state = json.loads(path.read_text())
        self.assertTrue(state["flagged"]["paypal-secure-login.ph"]["registered"])
        self.assertEqual(state["catchall"]["ph"]["ips"], ["162.4.84.242"])
        self.assertEqual(state["catchall"]["top"]["ips"], [])
        self.assertNotIn("paypal-login-verify.com", self.web.lookups)    # .com isn't a catch-all
        self.web.lookups.clear()
        self.run_once(T0 + dt.timedelta(hours=1))                       # endings and registered names remembered
        self.assertEqual(self.web.lookups, [])

    def test_password_box_alone_does_not_flag_a_whatsapp_tool(self) -> None:
        self.run_once(T0)
        path = self.dist / "state" / "early-warning.json"
        state = json.loads(path.read_text())
        def by_page(term: str) -> dict:
            return {"first": early._iso(T0), "flagged": early._iso(T0), "score": 5,
                    "reasons": ["brand Meta", f"page asks for a password and names {term}"]}
        state["flagged"] = {"whatsapp-gifts.com": by_page("whatsapp"), "facebook-gifts.com": by_page("facebook")}
        path.write_text(json.dumps(state))
        self.web.pages["whatsapp-gifts.com"] = pagecheck.Page(
            "whatsapp-gifts.com", "<title>WhatsApp bulk sender</title><input type='password'>")
        self.web.pages["whatsapp-prizes.com"] = pagecheck.Page(
            "whatsapp-prizes.com", "<title>WhatsApp</title><p>Enter the verification code we sent</p>")
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["whatsapp-prizes.com"]])
        r = self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertEqual(r.hosts, {"facebook-gifts.com", "whatsapp-prizes.com"})
        self.assertIn("whatsapp-gifts.com", json.loads(path.read_text())["pending"])   # back for a check
        self.assertIn("whatsapp-gifts.com", self.web.page_calls)

    def wildcard_run(self, held: dict[str, dict], new: list[str], now: dt.datetime, tile: int = 2) -> early.Result:
        """Add held names to the state, then run with certificates for new."""
        path = self.dist / "state" / "early-warning.json"
        state = json.loads(path.read_text())
        old = {"first": early._iso(T0), "flagged": early._iso(T0), "score": 4,
               "reasons": ["brand PayPal", "words secure"]}
        state["flagged"].update({h: {**old, **extra} for h, extra in held.items()})
        path.write_text(json.dumps(state))
        self.web.size = (tile + 1) * ct.TILE
        self.web.tiles[tile] = names_tile([[n] for n in new])
        r = self.run_once(now)
        self.state = json.loads(path.read_text())
        return r

    def test_a_pile_of_names_under_a_wildcard_domain_needs_page_proof(self) -> None:
        self.run_once(T0)
        self.web.dns = {"*.wild-host.com": frozenset({"192.0.2.10"}),
                        "*.paypal-login-verify.com": frozenset({"192.0.2.20"})}
        junk = [f"x{i}.secure-paypal.wild-host.com" for i in range(early.PILE)]
        own = [f"x{i}.secure.paypal-login-verify.com" for i in range(early.PILE)]   # its own name is the brand's
        for h in junk:
            self.web.pages[h] = pagecheck.Page(h, "<title>Hosted by Example Hosting</title>")
        r = self.wildcard_run(dict.fromkeys(junk + own, {}), [], T0 + dt.timedelta(minutes=30))
        self.assertEqual(r.hosts, set(own))
        self.assertTrue(any(f"0 new names and {early.PILE} held" in n for n in r.notes), r.notes)
        self.assertTrue(self.state["pending"][junk[0]]["wildcard"])
        # Remembered: once they're gone, one more name doesn't start a new pile,
        # but a page that asks for a password still gets a name listed.
        bad = "login.paypal.wild-host.com"
        self.web.pages[bad] = pagecheck.Page(bad, "<title>PayPal</title><form><input type='password'></form>")
        r = self.wildcard_run({}, ["new.secure-paypal.wild-host.com", bad], T0 + dt.timedelta(days=2), tile=3)
        self.assertEqual(r.hosts, set(own) | {bad})
        self.assertFalse(set(junk) & set(self.state["pending"]))

    def test_a_few_names_under_a_wildcard_domain_still_count(self) -> None:
        self.run_once(T0)
        self.web.dns = {"*.find-help.com": frozenset({"192.0.2.10"})}
        held = [f"x{i}.secure-paypal.find-help.com" for i in range(early.PILE - 2)]
        r = self.wildcard_run(dict.fromkeys(held, {}), ["login.paypal.find-help.com"], T0 + dt.timedelta(minutes=30))
        self.assertEqual(r.hosts, {*held, "login.paypal.find-help.com"})
        self.assertNotIn("find-help.com", self.state["wildcards"])       # not even looked up

    def test_a_pile_with_a_proven_name_still_counts(self) -> None:
        proofs = {"confirmed": {"at": early._iso(T0), "by": "x"}}, {"reasons": ["page asks for a password and names paypal"]}
        for i, proof in enumerate(proofs):
            self.run_once(T0)
            self.web.dns = {f"*.scam{i}-host.com": frozenset({"192.0.2.10"})}
            held = {f"x{n}.secure-paypal.scam{i}-host.com": {} for n in range(early.PILE)}
            held[f"x0.secure-paypal.scam{i}-host.com"] = proof
            r = self.wildcard_run(held, [], T0 + dt.timedelta(minutes=30))
            self.assertLessEqual(set(held), r.hosts)

    def test_a_pile_of_real_names_still_counts(self) -> None:
        self.run_once(T0)                                    # no made-up name resolves here
        held = dict.fromkeys((f"x{i}.secure-paypal.plain-host.com" for i in range(early.PILE)), {})
        r = self.wildcard_run(held, [], T0 + dt.timedelta(minutes=30))
        self.assertEqual(r.hosts, set(held))

    def test_log_failure_keeps_cursor(self) -> None:
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        real = self.web.get

        def broken(u: str) -> bytes:
            if "/tile/" in u:
                raise FetchError(f"{u}: HTTP 503")
            return real(u)
        self.web.get = broken
        r = self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertTrue(any("will retry" in n for n in r.notes))
        state = json.loads((self.dist / "state" / "early-warning.json").read_text())
        self.assertEqual(state["cursors"][LOG_URL], 2 * ct.TILE)


class BuilderIntegration(unittest.TestCase):
    def test_early_warning_build_publishes_small_list(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        try:
            web = FakeCT()
            dist, cache = tmp / "dist", tmp / "cache"
            Builder(repo=ROOT, dist=dist, cache=cache, get=web.get, now=T0,
                    page_get=web.page, resolve=web.resolve).run(["early-warning"])
            web.size = 3 * ct.TILE
            web.tiles[2] = names_tile([["paypal-login-verify.com"]])
            rep = Builder(repo=ROOT, dist=dist, cache=cache, get=web.get, now=T0 + dt.timedelta(minutes=30),
                          page_get=web.page, resolve=web.resolve).run(["early-warning"])
            self.assertTrue(rep.builds["early-warning"].published, rep.builds["early-warning"].failure)
            text = (dist / "early-warning" / "domains.txt").read_text()
            self.assertIn("\npaypal-login-verify.com\n", text)
            self.assertIn("License: CC0-1.0", text)
            # The warning sits right under the title in every format.
            for fmt in ("domains.txt", "hosts.txt", "abp.txt", "dnsmasq.conf", "unbound.conf", "rpz.zone"):
                lines = (dist / "early-warning" / fmt).read_text().splitlines()
                at = next(i for i, ln in enumerate(lines) if "Title:" in ln)
                self.assertIn("WARNING: experimental", lines[at + 1], fmt)
            self.assertEqual(rep.early["listed"], 1)
        finally:
            shutil.rmtree(tmp)

    def test_brands_file_is_valid(self) -> None:
        cfg = tomllib.loads((ROOT / "data" / "brands.toml").read_text())
        names = [b["name"] for b in cfg["brand"]]
        self.assertEqual(len(names), len(set(names)))
        for b in cfg["brand"]:
            self.assertTrue(b.get("strong") or b.get("weak"), b["name"])
            for t in b.get("word_start", ()):
                self.assertIn(t, b.get("strong", ()), b["name"])


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------- seen ---

class SeenDomainsTests(unittest.TestCase):
    BITS = 1 << 16

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def mem(self, now: dt.datetime) -> SeenDomains:
        return SeenDomains(self.tmp / "seen", now, bits=self.BITS)

    def test_remembers_across_runs(self) -> None:
        m = self.mem(T0)
        self.assertEqual(m.add(["a.com", "b.pages.dev", "a.com"]), {"a.com", "b.pages.dev"})
        self.assertEqual(m.add(["a.com", "c.com"]), {"c.com"})
        m.save()
        m = self.mem(T0 + dt.timedelta(hours=1))
        self.assertEqual(m.add(["a.com", "b.pages.dev", "d.com"]), {"d.com"})
        self.assertFalse(m.warm)
        self.assertTrue(self.mem(T0 + dt.timedelta(days=61)).warm)

    def test_generations_forget_slowly(self) -> None:
        m = self.mem(T0)
        m.add(["old.com"])
        m.save()
        m = self.mem(T0 + seen.ROTATE_AFTER)                 # rotates: old.com is in the older generation
        self.assertTrue(m.rotated)
        self.assertEqual(m.add(["old.com"]), set())          # still remembered
        m.save()
        m = self.mem(T0 + 2 * seen.ROTATE_AFTER)             # rotates again; old.com was refreshed
        self.assertEqual(m.add(["old.com"]), set())
        m.save()
        m = self.mem(T0 + 3 * seen.ROTATE_AFTER)
        m.save()
        m = self.mem(T0 + 4 * seen.ROTATE_AFTER)             # not seen for two rotations: forgotten
        self.assertEqual(m.add(["old.com"]), {"old.com"})

    def test_resized_memory_starts_over(self) -> None:
        m = self.mem(T0)
        m.add(["a.com"])
        m.save()
        m = SeenDomains(self.tmp / "seen", T0, bits=self.BITS * 2)
        self.assertEqual(m.add(["a.com"]), {"a.com"})


class SeenInEarlyWarning(EarlyWarningTests):
    def ew(self, now: dt.datetime) -> early.EarlyWarning:
        return early.EarlyWarning(dist=self.dist, cache=self.cache, get=self.web.get, detector=detector(),
                                  now=now, page_get=self.web.page, resolve=self.web.resolve,
                                  seen=SeenDomains(self.tmp / "seen", now, bits=1 << 16))

    def test_names_on_new_domains_are_checked_first(self) -> None:
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["www.paypal-shop.com"]])     # an established domain...
        self.run_once(T0 + dt.timedelta(hours=1))
        self.web.tiles[3] = names_tile([["store.paypal-shop.com"], ["paypal-mart.com"]])
        self.web.size = 4 * ct.TILE
        self.web.page_calls.clear()
        r = self.run_once(T0 + dt.timedelta(hours=2))                  # ...and a brand-new one
        state = json.loads((self.dist / "state" / "early-warning.json").read_text())
        self.assertIs(state["pending"]["store.paypal-shop.com"]["new_domain"], False)
        self.assertIs(state["pending"]["paypal-mart.com"]["new_domain"], True)
        self.assertTrue(any("domain memory: " in n for n in r.notes), r.notes)
        self.web.page_calls.clear()
        for h in state["pending"]:
            state["pending"][h]["tries"] = 0
        (self.dist / "state" / "early-warning.json").write_text(json.dumps(state))
        with mock.patch.object(early, "PAGE_CHECKS", 1):
            self.run_once(T0 + dt.timedelta(hours=3))
        self.assertEqual(self.web.page_calls, ["paypal-mart.com"])


class CatchAllTests(unittest.TestCase):
    def setUp(self) -> None:
        self.web = FakeCT()
        self.web.dns = {"*.ph": frozenset({"162.4.84.242", "162.4.84.243"}),
                        "*.workers.dev": frozenset({"104.21.0.1"}),
                        "shop.paypal-help.ph": frozenset({"162.4.84.242", "198.51.100.4"})}
        self.psl = PublicSuffixList(PSL_PLUS + "\n// ===BEGIN PRIVATE DOMAINS===\nworkers.dev\n")

    def ca(self, now: dt.datetime = T0, known: dict | None = None) -> catchall.CatchAll:
        return catchall.CatchAll(self.psl, self.web.resolve, known or {}, now)

    def test_only_names_that_reach_nothing_but_the_catch_all_are_junk(self) -> None:
        junk, real = self.ca().unregistered(["a.paypal-login.ph", "paypal.com.ph", "shop.paypal-help.ph",
                                             "paypal-login.workers.dev", "paypal-login.com"])
        self.assertEqual(junk, {"a.paypal-login.ph", "paypal.com.ph"})
        self.assertEqual(real, {"shop.paypal-help.ph"})                 # one address of its own
        self.assertNotIn("paypal-login.workers.dev", self.web.lookups)  # platforms aren't probed

    def test_failed_lookup_is_neither(self) -> None:
        self.web.dns = {"*.nl": frozenset({"192.0.2.1"}), "gone.nl": None}
        self.assertEqual(self.ca().unregistered(["gone.nl"]), (set(), set()))

    def test_wildcard_domains(self) -> None:
        self.web.dns = {"*.wild-host.com": frozenset({"192.0.2.10"}),
                        "own.wild-host.com": frozenset({"198.51.100.5"}),
                        "*.workers.dev": frozenset({"104.21.0.1"})}
        hosts = ["update.sharepoint.wild-host.com", "own.wild-host.com", "wild-host.com",
                 "login.paypal-tools.com", "x.paypal-login.workers.dev"]
        wild, settled = self.ca().wildcard(hosts)
        self.assertEqual(wild, {"update.sharepoint.wild-host.com"})
        self.assertEqual(settled, set(hosts))        # a platform's tenants are never doubted

    def test_timeouts_are_retried_not_remembered(self) -> None:
        self.web.dns = {"*.slow-host.com": "timeout", "*.ph": "timeout"}
        c = self.ca()
        self.assertEqual(c.wildcard(["a.b.slow-host.com"]), (set(), set()))
        self.assertEqual(c.unregistered(["paypal-login.ph"]), (set(), set()))
        self.assertNotIn("slow-host.com", c.domains)
        self.assertNotIn("ph", c.known)
        self.web.dns = {"*.slow-host.com": frozenset({"192.0.2.10"})}
        self.assertEqual(c.wildcard(["a.b.slow-host.com"])[0], {"a.b.slow-host.com"})

    def test_resolve_tells_a_timeout_from_no_such_name(self) -> None:
        import socket
        for errno, expect in ((socket.EAI_AGAIN, catchall.TryAgain), (socket.EAI_NONAME, None)):
            with mock.patch.object(socket, "getaddrinfo", side_effect=socket.gaierror(errno, "x")):
                if expect is None:
                    self.assertIsNone(catchall.resolve("a.example.com"))
                else:
                    self.assertRaises(expect, catchall.resolve, "a.example.com")

    def test_probe_results_expire(self) -> None:
        c = self.ca()
        c.catchalls(["a.ph", "b.com"])
        self.assertEqual(len(self.web.lookups), 2 * catchall.PROBES)
        self.web.lookups.clear()
        self.ca(T0 + dt.timedelta(hours=23), c.known).catchalls(["c.ph", "d.com"])
        self.assertEqual(self.web.lookups, [])
        self.ca(T0 + catchall.RECHECK, c.known).catchalls(["c.ph"])
        self.assertEqual(len(self.web.lookups), catchall.PROBES)


# ------------------------------------------- slow pages and failures ---
class SlowServer:
    """A response that hands over one byte per read, each read taking a second."""

    def __init__(self, clock: list[float]) -> None:
        self.clock = clock

    def read1(self, n: int) -> bytes:
        self.clock[0] += 1.0
        return b"x"


class PageDeadlines(unittest.TestCase):
    setUp, tearDown = EarlyWarningTests.setUp, EarlyWarningTests.tearDown
    ew, run_once = EarlyWarningTests.ew, EarlyWarningTests.run_once

    def borderline_pending(self) -> None:
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["facebook-gifts.com"]])

    def state(self) -> dict:
        return json.loads((self.dist / "state" / "early-warning.json").read_text())

    def test_read_stops_at_the_deadline(self) -> None:
        clock = [0.0]
        data = pagecheck.read_until(SlowServer(clock), pagecheck.MAX_PAGE, 25.0, lambda: clock[0])
        self.assertEqual(len(data), 25)                    # what arrived, not 400 KB

    def test_try_is_saved_before_the_page_is_fetched(self) -> None:
        self.borderline_pending()
        seen_tries = []

        def page(host: str) -> pagecheck.Page | None:
            seen_tries.append(self.state()["pending"][host]["tries"])
            return None
        self.web.page = page
        self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertEqual(seen_tries, [1])

    def test_a_page_that_never_answers_does_not_hold_up_the_run(self) -> None:
        import threading
        self.borderline_pending()
        release = threading.Event()
        self.addCleanup(release.set)

        def page(host: str) -> pagecheck.Page | None:
            release.wait(30)
            return None
        self.web.page = page
        with mock.patch.object(early, "PAGE_BUDGET", dt.timedelta(seconds=0.2)):
            r = self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertTrue(any("page checks out of time: 1 abandoned" in n for n in r.notes), r.notes)
        self.assertEqual(self.state()["pending"]["facebook-gifts.com"]["tries"], 1)

    def test_checks_that_never_started_keep_their_try(self) -> None:
        import threading
        self.run_once(T0)
        self.web.size = 3 * ct.TILE
        self.web.tiles[2] = names_tile([["facebook-gifts.com"], ["facebook-shop.com"]])
        release = threading.Event()
        self.addCleanup(release.set)
        started = []

        def page(host: str) -> pagecheck.Page | None:
            started.append(host)
            if len(started) == 1:
                release.wait(30)                    # the only worker is stuck on the first
            return None
        self.web.page = page
        with mock.patch.object(early, "PAGE_BUDGET", dt.timedelta(seconds=0.2)), \
                mock.patch.object(early, "PAGE_WORKERS", 1):
            r = self.run_once(T0 + dt.timedelta(minutes=30))
        self.assertTrue(any("1 abandoned, 1 left for the next run" in n for n in r.notes), r.notes)
        pending = self.state()["pending"]
        self.assertEqual(pending[started[0]]["tries"], 1)
        other = ({"facebook-gifts.com", "facebook-shop.com"} - {started[0]}).pop()
        self.assertEqual(pending[other]["tries"], 0)


class DetectorFailure(unittest.TestCase):
    def setUp(self) -> None:
        from tests.test_pipeline import FakeWeb
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dist, self.cache = self.tmp / "dist", self.tmp / "cache"
        self.ct, self.feeds = FakeCT(), FakeWeb()
        self.broken = False

    def get(self, u: str) -> bytes:
        if u.startswith(LOG_URL) or u in (early.LOG_LIST_URL, PSL_URL, TRANCO_URL):
            if self.broken and u.endswith("/checkpoint"):
                raise RuntimeError("unexpected trouble")
            return self.ct.get(u)
        return self.feeds.get(u)

    def build(self, now: dt.datetime):
        return Builder(repo=ROOT, dist=self.dist, cache=self.cache, get=self.get, now=now, min_entries=1,
                       page_get=self.ct.page, resolve=self.ct.resolve).run(["complement", "early-warning"])

    def test_failure_keeps_previous_hosts_and_the_other_lists(self) -> None:
        self.build(T0)
        self.ct.size = 3 * ct.TILE
        self.ct.tiles[2] = names_tile([["paypal-login-verify.com"]])
        self.build(T0 + dt.timedelta(minutes=30))
        saved = (self.dist / "state" / "early-warning.json").read_text()
        self.broken = True
        rep = self.build(T0 + dt.timedelta(minutes=90))
        self.assertTrue(rep.builds["complement"].published, rep.builds["complement"].failure)
        self.assertTrue(rep.builds["early-warning"].published, rep.builds["early-warning"].failure)
        self.assertIn("\npaypal-login-verify.com\n", (self.dist / "early-warning" / "domains.txt").read_text())
        self.assertEqual(rep.sources["ct-lookalikes"].how, "failed")
        self.assertTrue(any("detector failed" in w and "RuntimeError" in w for w in rep.warnings), rep.warnings)
        self.assertEqual((self.dist / "state" / "early-warning.json").read_text(), saved)

    def test_failure_with_nothing_saved_skips_only_early_warning(self) -> None:
        self.broken = True
        self.ct.get(early.LOG_LIST_URL)
        rep = self.build(T0)
        self.assertTrue(rep.builds["complement"].published, rep.builds["complement"].failure)
        self.assertFalse(rep.builds["early-warning"].published)
        self.assertIn("no usable copy of ct-lookalikes", rep.builds["early-warning"].failure)
        self.assertFalse((self.dist / "early-warning").exists())

    def test_corrupt_tile_only_pauses_that_log(self) -> None:
        self.build(T0)
        self.ct.size = 3 * ct.TILE
        self.ct.tiles[2] = b"\x1f\x8b" + b"not really gzip"
        rep = self.build(T0 + dt.timedelta(minutes=30))
        self.assertTrue(rep.builds["early-warning"].published, rep.builds["early-warning"].failure)
        self.assertEqual(rep.sources["ct-lookalikes"].how, "scanned")
        self.assertTrue(any("will retry" in n for n in rep.sources["ct-lookalikes"].notes))
