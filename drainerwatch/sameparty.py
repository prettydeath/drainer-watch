"""Same-party guard: on-chain activity the operator's own side generated is not evidence of theft from a third party.

Precision audit D (2026-12-12, 100 fresh subjects) found most remaining false Confirmed / Likely subjects in one shape:
the "victim" and the "drainer" are the same party. The policy (policy.py) reads the facts below from the cache table
`party_cache`, filled by a bounded online lookup (`lookup`, run once per finish), and never calls an API itself. A
fact that is not cached is unknown, and unknown never changes a tier (fail open).

* Operator self-test / wash loop (`self_test_capped`): the pulled wallet is the operator's own. Either the side
  created it (its first-ever transfer is native coin / energy straight from the side, before any token reached it)
  at most CREATED_WINDOW before the pull, or no outside money was lost: the side (or a wallet the side paid tokens)
  put in, up to FUND_WINDOW before the first pull or within RETURN_WINDOW after it, at least SAME_SHARE of what was
  pulled, per token. With no pull (approval or gas evidence only), the approving wallet held only the side's tokens:
  emergency-gas kits create and gas new wallets for real victims. The subject's side = the subject,
  its deployer(s) and the deployer's funder, the callers / signers of its pulls, its drain recipients and payout
  wallets; service-labelled addresses are never part of it. A subject all of whose looked-up victims are such is capped
  at T3, kit fingerprint or not; a listed seed, an independent scam attribution (wa_scam) or a public kit contract
  (kit_public / kit_confirmed, shared by many affiliates) is not. Gas the side sends to a wallet that already existed is
  no sign: kits and hijack crews gas real victims too (measured on the old audit set).
* TRON permission hijack crews (policy.perm_crews): a drain leg does not count towards a crew when the permission
  handed to the key allows only resource operations (Delegate / UnDelegate: energy rental), when the key or the
  recipient carries a service label, when the drained TRX is no more than a fee-sized top-up (<= PERM_FEE_MAX_TRX)
  paid into the account just before the permission change (key rotation paid by the operator itself), or when the
  account had already been paying that recipient before the change.
* Emergency gas from a co-approver (`emergency_gas_own`): the gas sender itself approved (or was pulled by) the same
  spender: a victim moving gas to its own second wallet, not the operator.
* NFT operator pull of own assets (`nft_own_pull`): the subject sent the approval tx itself (e.g. deployed the
  "victim" contract whose constructor set the approval) or minted the pulled NFTs to the approver.
* Contract "victims" of a token-shaped spender (`contract_victim_pull`): zaps / rebalancers are contracts; phishing
  victims are accounts (an EIP-7702 delegated account counts as an account).
"""
import json
import logging
import time
from collections import defaultdict

from .constants import BURN_ADDRESSES, MALICIOUS_CATEGORIES, STABLES
from .util import http_json, now_ts, redact

log = logging.getLogger(__name__)

SCHEMA = ("CREATE TABLE IF NOT EXISTS party_cache(kind TEXT NOT NULL, chain TEXT NOT NULL, key TEXT NOT NULL, "
          "value TEXT, checked_at INTEGER, PRIMARY KEY(kind, chain, key))")

FUND_WINDOW = 7 * 86400             # token funding from the subject's side counts this long before the first pull
SAME_SHARE = 0.9                    # ... when it covers this share of what was pulled (or this share came back)
CREATED_WINDOW = 86400              # a wallet the side created (first-ever transfer) and pulled within this long
RETURN_WINDOW = 7 * 86400           # anything from the subject's side after the pull (the money went back)
PERM_FEE_WINDOW = 86400             # fee money paid into a TRON account this long before its permission change ...
PERM_FEE_MAX_TRX = 200              # ... sized to the fee (AccountPermissionUpdate costs 100 TRX), not a deposit
# online lookup scope: only small cases are worth the calls (a wash loop moves little money between few wallets)
SUBJECT_MAX_VICTIMS = 5
SUBJECT_MAX_USD = 5000
SIDE_MAX = 3                        # side addresses whose own history is looked up (deployer, caller, top recipient)
HIST_ROWS = 100                     # transfers per call (TronGrid limit / Etherscan offset)
CALLS_MAX = 150                     # per source (TronGrid / Etherscan / RPC) and run
TIME_BOX = 60                       # seconds per run
RECHECK_SEC = 7 * 86400
NFT_MINT_LOOKBACK = 50_000          # blocks before the approval searched for the mint of a pulled NFT
# external attribution / public kit contracts shared by many affiliates: never capped here
SELF_TEST_KEEP = {"seed", "wa_scam", "kit_public", "kit_confirmed"}
# TRON contract types (protocol ContractType ids) that only manage resources
TRON_RESOURCE_OPS = {54, 55, 56, 57, 58, 59}    # Freeze/UnfreezeV2, WithdrawExpireUnfreeze, (Un)DelegateResource, Cancel
PULL_DETAIL_ROLES = ("caller", "signer", "deployer", "collector")
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
SEL_ALLOWANCE = "dd62ed3e"


def ensure_schema(conn):
    conn.execute(SCHEMA)


# ---------- cached facts ----------
class Data:
    """Everything `lookup` cached, loaded once per roll-up."""

    def __init__(self, conn):
        self.hist, self.allow, self.code, self.txs, self.mint, self.perm = {}, {}, {}, {}, {}, {}
        try:
            rows = conn.execute("SELECT kind,chain,key,value FROM party_cache").fetchall()
        except Exception:  # noqa: BLE001 - table missing (minimal test databases, old snapshots)
            rows = []
        for kind, chain, key, value in rows:
            v = json.loads(value) if value else None
            if kind == "hist" and v is not None:
                self.hist[(chain, key)] = [tuple(x) for x in v]
            elif kind == "allow":
                self.allow[(chain, key)] = v                  # key = owner|spender -> True / False
            elif kind == "code":
                self.code[(chain, key)] = v                   # True = contract (not a 7702 account)
            elif kind == "tx":
                self.txs[(chain, key)] = v                    # dict(frm, created)
            elif kind == "mint":
                self.mint[(chain, key)] = v                   # key = token|owner -> minter (tx.from) or None
            elif kind == "perm":
                self.perm[(chain, key)] = v                   # perm tx -> dict(ops, resource_only)


def _put(conn, kind, chain, key, value, now):
    conn.execute("INSERT OR REPLACE INTO party_cache(kind,chain,key,value,checked_at) VALUES(?,?,?,?,?)",
                 (kind, chain, key, json.dumps(value), now))


# ---------- offline analysis (policy) ----------
def _victims(d):
    v = d.get("victim")
    vs = d.get("victims") if isinstance(d.get("victims"), list) else []
    return [x for x in [v] + vs if x]


def subject_facts(conn, chain, subject, amounts=None):
    """-> (side addresses from the DB, {victim: first pull ts}, {victim: first evidence ts}); amounts (a dict, if
    given) gets {victim: {token: amount pulled}}."""
    side = {subject}
    pulls, seen = {}, {}
    for r in conn.execute("SELECT ts,detail FROM evidence WHERE chain=? AND address=?", (chain, subject)):
        d = json.loads(r[1] or "{}")
        for role in PULL_DETAIL_ROLES:
            if isinstance(d.get(role), str):
                side.add(d[role])
        for v in _victims(d):
            if r[0]:
                seen[v] = min(seen.get(v, r[0]), r[0])
    for r in conn.execute("SELECT ts,victim,recipient,token,amount FROM drains WHERE chain=? AND drainer=?",
                          (chain, subject)):
        if r[1] and r[0]:
            pulls[r[1]] = min(pulls.get(r[1], r[0]), r[0])
            if amounts is not None:
                try:
                    a = amounts.setdefault(r[1], defaultdict(float))
                    a[r[3]] += float(r[4] or 0)
                except (TypeError, ValueError):
                    pass
        if r[2]:
            side.add(r[2])
    for r in conn.execute("SELECT wallet FROM payouts WHERE chain=? AND drainer=?", (chain, subject)):
        side.add(r[0])
    for q in ("SELECT deployer FROM contract_deployer WHERE chain=? AND address=?",
              "SELECT deployer FROM creations WHERE chain=? AND address=?"):
        try:
            for r in conn.execute(q, (chain, subject)):
                if r[0]:
                    side.add(r[0])
        except Exception:  # noqa: BLE001 - table missing in minimal databases
            pass
    try:
        for d in list(side - {subject}):
            for r in conn.execute("SELECT funder FROM deployer_info WHERE chain=? AND address=?", (chain, d)):
                if r[0]:
                    side.add(r[0])
    except Exception:  # noqa: BLE001
        pass
    side.discard(None)
    return side, pulls, seen


def created_by(h, v, side):
    """True when the side created the wallet: its looked-up history is complete (< HIST_ROWS rows) and its first-ever
    transfer is native coin / delegated energy straight from the side, before any token reached it."""
    if not h or len(h) >= HIST_ROWS:
        return False
    born = min((x[0] for x in h if x[0]), default=None)
    first = [x for x in h if x[0] == born]           # same block: activation, energy rental and so on
    return bool(first) and not any(x[3] == "token" and x[2] == v for x in first) and         any(x[2] == v and x[1] in side and x[3] in ("native", "delegate") for x in first)


def victim_inside(h, v, t0, pulled, side, paid):
    """h: the victim's transfers (ts, frm, to, kind, token, amount); t0: its first pull (or approval); pulled:
    {token: amount pulled}. True when the wallet is the operator's own: the side created it at most CREATED_WINDOW
    before the pull, or no outside money was lost - the side (or a wallet the side paid tokens) put in, up to
    FUND_WINDOW before the first pull or within RETURN_WINDOW after it, at least SAME_SHARE of what was pulled, per
    token. With no pull (approval / gas evidence only): the wallet held only the side's tokens."""
    if pulled and created_by(h, v, side):         # only for pulls: gas to new wallets is what emergency-gas kits do
        born = min(x[0] for x in h if x[0])
        if 0 <= t0 - born <= CREATED_WINDOW:
            return True
    put, outside = defaultdict(float), 0.0
    for ts, frm, to, kind, tok, amt in h:
        if to != v or kind != "token" or not frm or frm == v or not ts:
            continue
        if ts <= t0:
            if frm in side or frm in paid:
                if t0 - ts <= FUND_WINDOW:
                    put[tok] += amt or 0
            else:
                outside += amt or 0
        elif frm in side and ts - t0 <= RETURN_WINDOW:
            put[tok] += amt or 0
    if not pulled:
        return bool(put) and outside == 0
    return all(a > 0 and put[t] >= SAME_SHARE * a for t, a in pulled.items())


class Judge:
    """Offline same-party checks over the cached facts (Data), the evidence and the wallet labels."""

    def __init__(self, conn, data=None, legs=None):
        self.conn = conn
        self.data = data or Data(conn)
        self.chains = {c for c, _ in self.data.hist}
        self.legs = legs              # policy.Context.legs (the drains table in memory), or None: read the database
        self._labels = {}             # (chain, address) -> category, filled on demand (the table can hold millions)
        self._changes = None

    def service(self, chain, a):
        """A wallet-attribution label with a non-malicious category (exchange, defi, bridge, entity, ...)."""
        k = (chain, a)
        if k not in self._labels:
            try:
                row = self.conn.execute("SELECT category FROM labels WHERE chain=? AND address=?", k).fetchone()
            except Exception:  # noqa: BLE001 - table missing in minimal databases
                row = None
            self._labels[k] = row[0] if row else None
        cat = self._labels[k]
        return cat is not None and cat not in MALICIOUS_CATEGORIES

    def self_test(self, r):
        """True when every victim of the subject (pulled wallets, else approving wallets; all looked up) is the
        operator's own wallet by the rules in the module doc."""
        lb = set(r["labels"])
        chain, subject = r["chain"], r["address"]
        if lb & SELF_TEST_KEEP or chain not in self.chains:
            return False
        if self.legs is not None:     # pulled wallets decide whenever there are any (vs = pulls or seen): no reads
            pulled = {x[1] for x in self.legs.get((chain, subject), ()) if x[1] and x[0]}
            if pulled and (len(pulled) > SUBJECT_MAX_VICTIMS or any((chain, v) not in self.data.hist for v in pulled)):
                return False
        amounts = {}
        side, pulls, seen = subject_facts(self.conn, chain, subject, amounts)
        vs = pulls or seen
        if not vs or len(vs) > SUBJECT_MAX_VICTIMS or any((chain, v) not in self.data.hist for v in vs):
            return False
        side = {a for a in side if a not in BURN_ADDRESSES and not self.service(chain, a)}
        paid = set()                                  # wallets the side paid tokens (from the side's own histories)
        for a in side:
            for ts, frm, to, kind, tok, amt in self.data.hist.get((chain, a), ()):
                if frm == a and kind == "token" and to and to not in side and not self.service(chain, to):
                    paid.add(to)
        return all(victim_inside(self.data.hist[(chain, v)], v, t0, amounts.get(v) if pulls else None,
                                 side - {v}, paid - {v}) for v, t0 in vs.items())

    def egas_own(self, chain, subject):
        """True when every non-kit emergency_gas hit of the gas sender `subject` names a spender that the sender
        itself approved or was pulled by (victim-side gas to its own second wallet)."""
        hits = [json.loads(x[0] or "{}") for x in self.conn.execute(
            "SELECT detail FROM evidence WHERE chain=? AND address=? AND type='emergency_gas'", (chain, subject))]
        hits = [d for d in hits if not d.get("kit") and not d.get("self_approval")]
        return bool(hits) and all(d.get("spender") and self.approver(chain, subject, d["spender"]) for d in hits)

    def approver(self, chain, owner, spender):
        if self.data.allow.get((chain, f"{owner}|{spender}")):
            return True
        if self.conn.execute("SELECT 1 FROM drains WHERE chain=? AND drainer=? AND victim=? LIMIT 1",
                             (chain, spender, owner)).fetchone():
            return True
        for (d,) in self.conn.execute("SELECT detail FROM evidence WHERE chain=? AND address=? AND detail LIKE ?",
                                      (chain, spender, f"%{owner}%")):
            if owner in _victims(json.loads(d or "{}")):
                return True
        for (d,) in self.conn.execute("SELECT detail FROM evidence WHERE type='emergency_gas' AND chain=? AND detail LIKE ?",
                                      (chain, f"%{owner}%")):
            d = json.loads(d or "{}")
            if d.get("victim") == owner and d.get("spender") == spender:
                return True                           # gassed to approve the same spender itself
        return False

    def nft_own(self, chain, subject):
        """True when every nft_operator_pull of `subject` moved NFTs the subject controlled: it sent the approval tx
        itself (e.g. created the approving contract in it) or a tx it sent minted the pulled NFT to the approver."""
        hits = [json.loads(x[0] or "{}") for x in self.conn.execute(
            "SELECT detail FROM evidence WHERE chain=? AND address=? AND type='nft_operator_pull'", (chain, subject))]
        if not hits:
            return False
        for d in hits:
            m = self.data.txs.get((chain, d.get("approval_tx") or ""))
            if m and m.get("frm") == subject:
                continue
            toks = {n.get("token") for n in d.get("nfts") or [] if n.get("token")}
            if toks and all(self.data.mint.get((chain, f"{t}|{d.get('victim')}")) == subject for t in toks):
                continue
            return False
        return True

    def contract_victims(self, chain, subject):
        """True when every token_spender_pull victim of `subject` is a contract (looked up; 7702 accounts excluded)."""
        vs = {json.loads(x[0] or "{}").get("victim") for x in self.conn.execute(
            "SELECT detail FROM evidence WHERE chain=? AND address=? AND type='token_spender_pull'", (chain, subject))}
        vs.discard(None)
        return bool(vs) and all(self.data.code.get((chain, v)) is True for v in vs)

    def perm_changes(self):
        if self._changes is None:
            self._changes = perm_changes(self.conn)
        return self._changes

    def perm_leg_ok(self, key, leg):
        """One drain leg (ts, victim, recipient, amount, token) of a TRON permission key: does it count towards a
        crew? False for resource-only permissions, service-labelled keys / recipients, fee money and old payees."""
        ts, v, rc, amt, tok = leg
        if self.service("tron", key) or (rc and self.service("tron", rc)):
            return False
        mine = [c for c in self.perm_changes().get(v, ()) if key in c[2]]
        if mine and all((self.data.perm.get(("tron", c[1])) or {}).get("resource_only") for c in mine):
            return False
        before = [c[0] for c in mine if c[0] <= (ts or 0)] or [c[0] for c in self.perm_changes().get(v, ())
                                                                if c[0] <= (ts or 0)]
        h = self.data.hist.get(("tron", v))
        if h is None or not before:
            return True
        t_change = max(before)
        if rc and any(frm == v and to == rc and t < t_change for t, frm, to, _, _, _ in h):
            return False                               # the account already paid this recipient before the change
        if tok in (None, "", "TRX") or tok in BURN_ADDRESSES:
            fee = max((a for t, frm, to, kind, _, a in h if to == v and kind == "native" and frm != v
                       and 0 <= t_change - t <= PERM_FEE_WINDOW and a <= PERM_FEE_MAX_TRX), default=0)
            try:
                if fee and float(amt or 0) <= fee:
                    return False                       # the "drain" is the fee money put in for the change
            except (TypeError, ValueError):
                pass
        return True


def perm_changes(conn):
    """TRON permission changes from the perm_hijack evidence: victim -> [(ts, tx, controllers)]."""
    out = defaultdict(list)
    for r in conn.execute("SELECT address,tx,ts,detail FROM evidence WHERE chain='tron' AND type='perm_hijack'"):
        d = json.loads(r[3] or "{}")
        out[d.get("victim")].append((r[2] or 0, r[1], set(d.get("controllers") or [r[0]])))
    return out


# ---------- online lookups ----------
def _tron_hist(tg, a, max_ts):
    """TronGrid: native transfers / energy delegations and TRC-20 transfers of `a` up to max_ts, newest first."""
    q = dict(only_confirmed="true", limit=HIST_ROWS, order_by="block_timestamp,desc", max_timestamp=int(max_ts) * 1000)
    txs = tg.get(f"/v1/accounts/{a}/transactions", q)
    t20 = tg.get(f"/v1/accounts/{a}/transactions/trc20", q)
    if txs is None or t20 is None:
        return None
    from .tron import to_base58
    out = []
    for t in txs:
        try:
            c = t["raw_data"]["contract"][0]
            v = c["parameter"]["value"]
            ts = (t.get("block_timestamp") or 0) // 1000
            if c["type"] == "TransferContract":
                out.append((ts, to_base58(v.get("owner_address")), to_base58(v.get("to_address")), "native", None,
                            int(v.get("amount") or 0) / 1e6))
            elif c["type"] == "DelegateResourceContract":
                out.append((ts, to_base58(v.get("owner_address")), to_base58(v.get("receiver_address")), "delegate",
                            None, 0))
        except (KeyError, IndexError, TypeError, ValueError):
            continue
    for x in t20:
        if x.get("type", "Transfer") != "Transfer":
            continue
        ti = x.get("token_info") or {}
        try:
            amt = int(x.get("value") or 0) / 10 ** int(ti.get("decimals") or 6)
        except (TypeError, ValueError):
            amt = 0
        if amt > 0:
            out.append(((x.get("block_timestamp") or 0) // 1000, x.get("from"), x.get("to"), "token", ti.get("address"),
                        amt))
    return out


def _evm_hist(es, chain, a, end_block):
    """Etherscan: normal txs (native in / out) and token transfers of `a` up to end_block, newest first."""
    q = dict(module="account", address=a, sort="desc", page=1, offset=HIST_ROWS, startblock=0,
             endblock=end_block or 99999999)
    txl = es.call(chain, dict(q, action="txlist"))
    tok = es.call(chain, dict(q, action="tokentx"))
    if txl is None or tok is None:
        return None
    out = []
    for t in txl:
        try:
            val = int(t.get("value") or 0)
            if val > 0 and t.get("isError", "0") == "0":
                out.append((int(t["timeStamp"]), (t.get("from") or "").lower(), (t.get("to") or "").lower(), "native",
                            None, val / 1e18))
        except (KeyError, TypeError, ValueError):
            continue
    for t in tok:
        try:
            amt = int(t.get("value") or 0) / 10 ** int(t.get("tokenDecimal") or 18)
            if amt > 0:
                out.append((int(t["timeStamp"]), (t.get("from") or "").lower(), (t.get("to") or "").lower(), "token",
                            (t.get("contractAddress") or "").lower(), amt))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _tron_perm(tg, txid):
    """Permission update tx -> dict(ops, resource_only): the operations its active permissions allow."""
    if tg.calls >= tg.cap or tg.limited:
        return None
    try:
        key = tg.pool.next() if len(tg.pool) else None
        tg.calls += 1
        r = http_json("POST", tg.url + "/wallet/gettransactionbyid", json=dict(value=txid),
                      headers={"TRON-PRO-API-KEY": key} if key else {}, interval=0.3 if key else 1.2, retries=2,
                      timeout=30, validate=lambda o: isinstance(o, dict))
    except Exception as e:  # noqa: BLE001 - best effort
        log.debug("trongrid tx: %s", redact(e))
        return None
    try:
        v = r["raw_data"]["contract"][0]["parameter"]["value"]
    except (KeyError, IndexError, TypeError):
        return None
    ops = set()
    for p in v.get("actives") or []:
        raw = bytes.fromhex(p.get("operations") or "")
        ops |= {i * 8 + b for i, byte in enumerate(raw) for b in range(8) if byte >> b & 1}
    owner_foreign = any(k.get("address") != v.get("owner_address") for k in (v.get("owner") or {}).get("keys") or [])
    return dict(ops=sorted(ops), resource_only=bool(ops) and ops <= TRON_RESOURCE_OPS and not owner_foreign)


def _word(a):
    return a[2:].lower().rjust(64, "0")


class _Budget:
    def __init__(self, time_box):
        self.end = time.monotonic() + time_box

    def ok(self):
        return time.monotonic() < self.end


def candidates(conn, rows):
    """-> dict of lookup work: hist {(chain, addr): anchor ts}, perm txs, egas pairs, nft hits, code victims."""
    work = dict(hist={}, perm=set(), allow=set(), nft=[], code=set())
    small = [r for r in rows if r["tier"] in ("T1", "T2") and not set(r["labels"]) & SELF_TEST_KEEP
             and (r.get("victims") or 0) <= SUBJECT_MAX_VICTIMS and (r.get("usd") or 0) <= SUBJECT_MAX_USD]
    small.sort(key=lambda r: (r["tier"], r.get("usd") or 0))
    for r in small:
        ch, a = r["chain"], r["address"]
        if ch not in ("tron", "eth"):
            continue                                 # history sources: TronGrid, Etherscan (free plan: ETH only)
        side, pulls, seen = subject_facts(conn, ch, a)
        vs = pulls or seen
        if not vs or len(vs) > SUBJECT_MAX_VICTIMS:
            continue
        last = max(vs.values())
        for v, t0 in vs.items():
            work["hist"].setdefault((ch, v), t0 + RETURN_WINDOW)
        order = [x for x in side if x != a][:SIDE_MAX] + [a]
        for x in order:
            work["hist"].setdefault((ch, x), last + RETURN_WINDOW)
    keys = [r for r in rows if r["chain"] == "tron" and r["tier"] in ("T1", "T2")
            and set(r["labels"]) & {"perm_hijack", "perm_hijack_drain", "perm_hijack_multi"}]
    if keys:
        changes = perm_changes(conn)
        for r in keys:
            for v, in conn.execute("SELECT DISTINCT victim FROM drains WHERE chain='tron' AND drainer=?", (r["address"],)):
                for ts, tx, _ in changes.get(v, ()):
                    work["perm"].add(tx)
                    work["hist"].setdefault(("tron", v), ts + PERM_FEE_WINDOW)
    for r in rows:
        if r["tier"] not in ("T1", "T2") or r["chain"] == "tron":
            continue
        lb = set(r["labels"])
        if "emergency_gas" in lb:
            for (d,) in conn.execute("SELECT detail FROM evidence WHERE chain=? AND address=? AND type='emergency_gas'",
                                     (r["chain"], r["address"])):
                d = json.loads(d or "{}")
                if d.get("spender"):
                    for tok in {d.get("token")} | STABLES.get(r["chain"], set()):
                        if tok:
                            work["allow"].add((r["chain"], r["address"], d["spender"], tok))
        if "nft_operator_pull" in lb:
            for (d,) in conn.execute("SELECT detail FROM evidence WHERE chain=? AND address=? AND type='nft_operator_pull'",
                                     (r["chain"], r["address"])):
                work["nft"].append((r["chain"], r["address"], json.loads(d or "{}")))
        if lb & {"token_spender_pull", "token_spender_multi"}:
            for (d,) in conn.execute("SELECT detail FROM evidence WHERE chain=? AND address=? AND type='token_spender_pull'",
                                     (r["chain"], r["address"])):
                v = json.loads(d or "{}").get("victim")
                if v:
                    work["code"].add((r["chain"], v))
    return work


def lookup(conn, rows, es=None, rpcs=None, tg=None, time_box=TIME_BOX, now=None, calls=CALLS_MAX):
    """Fill party_cache for the T1/T2 subjects the policy can judge (see candidates). Bounded by `time_box` seconds and
    `calls` per source; cached facts are re-checked after RECHECK_SEC. Returns the number of facts stored."""
    now = now or now_ts()
    ensure_schema(conn)
    have = {(r[0], r[1], r[2]) for r in conn.execute("SELECT kind,chain,key FROM party_cache WHERE checked_at>=?",
                                                    (now - RECHECK_SEC,))}
    work = candidates(conn, rows)
    budget = _Budget(time_box)
    rpcs = rpcs or {}
    n = 0
    if tg is None and (any(c == "tron" for c, _ in work["hist"]) or work["perm"]):
        from .fpguard import TronGrid
        tg = TronGrid(cap=calls)
    if tg is not None:
        tg.deadline = budget.end
    for (ch, a), anchor in work["hist"].items():
        if not budget.ok():
            break
        if ("hist", ch, a) in have:
            continue
        if ch == "tron":
            h = _tron_hist(tg, a, anchor)
        elif es is not None and es.enabled and ch not in es.unsupported:
            end = None
            r = conn.execute("SELECT MAX(block) FROM evidence WHERE chain=? AND ts<=?", (ch, anchor)).fetchone()
            end = r[0] if r and r[0] else None
            h = _evm_hist(es, ch, a, end)
        else:
            continue
        if h is None:
            continue
        _put(conn, "hist", ch, a, h, now)
        n += 1
    for tx in sorted(work["perm"]):
        if not budget.ok() or tg is None:
            break
        if ("perm", "tron", tx) in have:
            continue
        p = _tron_perm(tg, tx)
        if p is not None:
            _put(conn, "perm", "tron", tx, p, now)
            n += 1
    n += _rpc_facts(conn, work, rpcs, have, budget, now, calls)
    conn.commit()
    return n


def _rpc_facts(conn, work, rpcs, have, budget, now, calls):
    n = 0
    by = defaultdict(list)
    for ch, owner, spender, tok in sorted(work["allow"]):
        by[ch].append((owner, spender, tok))
    for ch, items in by.items():
        rpc = rpcs.get(ch)
        if rpc is None or not budget.ok():
            continue
        items = [x for x in items if ("allow", ch, f"{x[0]}|{x[1]}") not in have][:calls]
        if not items:
            continue
        try:
            res = rpc.eth_call_many([(tok, "0x" + SEL_ALLOWANCE + _word(o) + _word(s)) for o, s, tok in items])
        except Exception as e:  # noqa: BLE001
            log.info("sameparty %s allowance: %s", ch, redact(e))
            continue
        got = defaultdict(lambda: None)
        for (o, s, _), x in zip(items, res):
            if x is None:
                continue
            try:
                al = int(x, 16) if x not in ("0x", "") else 0
            except ValueError:
                continue
            got[(o, s)] = bool(got[(o, s)]) or al > 0
        for (o, s), v in got.items():
            if v is not None:
                _put(conn, "allow", ch, f"{o}|{s}", v, now)
                n += 1
    by = defaultdict(list)
    for ch, v in sorted(work["code"]):
        if ("code", ch, v) not in have:
            by[ch].append(v)
    for ch, vs in by.items():
        rpc = rpcs.get(ch)
        if rpc is None or not budget.ok():
            continue
        try:
            codes = rpc.get_code_many(vs[:calls])
        except Exception as e:  # noqa: BLE001
            log.info("sameparty %s code: %s", ch, redact(e))
            continue
        for v, code in codes.items():
            if code is None:
                continue
            c = (code or "0x").lower()
            _put(conn, "code", ch, v, len(c) > 2 and not c.startswith("0xef0100"), now)
            n += 1
    for ch, subject, d in work["nft"][:calls]:
        rpc = rpcs.get(ch)
        if rpc is None or not budget.ok():
            continue
        tx = d.get("approval_tx")
        try:
            if tx and ("tx", ch, tx) not in have:
                t = rpc.txs_by_hash([tx]).get(tx)
                if t:
                    _put(conn, "tx", ch, tx, dict(frm=(t.get("from") or "").lower(), block=int(t["blockNumber"], 16)),
                         now)
                    n += 1
                    have.add(("tx", ch, tx))
                    blk = int(t["blockNumber"], 16)
                else:
                    blk = None
            else:
                blk = None
            v = d.get("victim")
            for nft in d.get("nfts") or []:
                tok = nft.get("token")
                key = f"{tok}|{v}"
                if not tok or not v or ("mint", ch, key) in have or blk is None:
                    continue
                logs = rpc.call("eth_getLogs", [{"address": tok, "fromBlock": hex(max(0, blk - NFT_MINT_LOOKBACK)),
                                                 "toBlock": hex(blk), "topics": [TRANSFER_TOPIC, "0x" + "0" * 64,
                                                                                 "0x" + _word(v)]}])
                minter = None
                if logs:
                    m = rpc.txs_by_hash([logs[0]["transactionHash"]]).get(logs[0]["transactionHash"])
                    minter = (m.get("from") or "").lower() if m else None
                _put(conn, "mint", ch, key, minter, now)
                have.add(("mint", ch, key))
                n += 1
        except Exception as e:  # noqa: BLE001
            log.info("sameparty %s nft: %s", ch, redact(e))
    return n
