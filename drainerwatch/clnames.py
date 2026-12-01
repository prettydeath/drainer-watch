"""Readable names for domain clusters (pivot.clusters): `<Theme>_<hash10>`, e.g. `Fake_airdrop/refund_04c7924891`.

The theme comes from keyword votes over the cluster's domain labels and urlscan page titles; the internal id (`k_` / `p_` + 10 hex)
is never changed - the name is only added next to it. drainerwatch/data/cluster_names.json ({"k_04c7924891": {"en": ..., "uk": ...}})
overrides the computed name by hand (empty in the repo)."""
import json
import re
from pathlib import Path

OVERRIDE_FILE = Path(__file__).with_name("data") / "cluster_names.json"
MIN_SHARE = 0.25            # a theme needs this share of the cluster's domains, else the cluster is `other`
LEAD = 1.3                  # ... and this lead over the runner-up
BRAND_SHARE = 0.30          # a brand is appended when this share of the domains mentions it
MAX_LABEL = 46              # theme + brand + `_` + hash10 must fit this in both languages, else the brand is left out
DOMAIN_W, TITLE_W = 2, 3      # the page title says what the page is; a domain label is only what the operator typed
THEME_W = {"verify": 0.5}      # generic words (secure, wallet, connect) show up in random names: they count half

# key: (en, uk, keywords). Dict order = tie-break when a domain matches several themes equally (specific before generic).
THEMES = {
    "airdrop": ("Fake_airdrop/refund", "Фейкові_airdrop/refund",
                ("airdrop", "claim", "reward", "refund", "drop", "bonus", "giveaway", "gift")),
    "vote": ("Fake_votes", "Фейкові_голосування", ("vote", "voting", "governance", "gov", "proposal", "dao", "snapshot")),
    "allocation": ("Fake_allocations", "Фейкові_алокації", ("allocation", "allocations", "eligibility", "eligible", "checker", "points")),
    "listing": ("Fake_listings", "Фейкові_лістинги", ("listing", "listings", "launch", "launchpad")),
    "presale": ("Fake_presales", "Фейкові_пресейли", ("presale", "sale", "ido", "ico", "tokensale", "whitelist")),
    "nft": ("Fake_NFT_mints", "Фейкові_NFT_мінти", ("mint", "minting", "nft", "collection", "opensea")),
    "staking": ("Fake_staking/yield", "Фейковий_стейкінг", ("stake", "staking", "restake", "yield", "earn", "vault")),
    "swap": ("Fake_exchanges/swaps", "Фейкові_обмінники", ("swap", "exchange", "exch", "bridge", "dex", "trade")),
    "verify": ("Fake_wallet_checks", "Фейкові_перевірки_гаманця",
               ("verify", "verification", "validate", "aml", "check", "secure", "security", "sync", "rectify", "restore",
                "connect", "dapp", "wallet")),
}
OTHER = ("Phishing_kit", "Фішинговий_набір")
BRANDS = {"coinbase": "Coinbase", "metamask": "MetaMask", "trust": "Trust", "ledger": "Ledger", "uniswap": "Uniswap",
          "etherfi": "EtherFi", "layerzero": "LayerZero", "eigenlayer": "EigenLayer", "pancakeswap": "PancakeSwap",
          "opensea": "OpenSea", "phantom": "Phantom", "base": "Base", "arbitrum": "Arbitrum", "optimism": "Optimism",
          "zksync": "ZkSync", "binance": "Binance", "okx": "OKX", "bybit": "Bybit"}
SHORT = 4                   # keywords / brands shorter than this match a whole token only; longer ones also inside a token
_EXACT_ONLY = {"drop", "sale", "earn", "gov", "dao", "ido", "ico", "dex", "aml", "mint", "nft", "base", "okx"}
_WORDS = re.compile(r"[a-z0-9]+")


def _tokens(text):
    return _WORDS.findall(text.lower().replace("ether.fi", "etherfi"))


def _hit(kw, tokens, compact):
    if kw in tokens:
        return True
    return kw not in _EXACT_ONLY and len(kw) >= SHORT and kw in compact


def _domain_text(domain):
    """(tokens, compact) of the domain without its TLD."""
    d = domain.lower()
    labels = d.split(".")
    core = ".".join(labels[:-1]) if len(labels) > 1 else d
    toks = _tokens(core)
    return toks, "".join(toks)


def classify(domains, titles=None):
    """Theme of a cluster. `domains` = its domain names, `titles` = {domain: urlscan page title} (optional).
    -> dict(theme=<key of THEMES or 'other'>, brand=<display name or None>, votes={theme: domains}, brands={brand: domains}, n=domains)."""
    titles = titles or {}
    votes, brands = {}, {}
    n = len(domains)
    for d in domains:
        dt, dc = _domain_text(d)
        tt = _tokens(titles.get(d) or "")
        tc = "".join(tt)
        best, top = None, 0
        for key, (_, _, kws) in THEMES.items():
            s = (sum(DOMAIN_W for k in kws if _hit(k, dt, dc)) + sum(TITLE_W for k in kws if _hit(k, tt, tc))) * THEME_W.get(key, 1)
            if s > top:
                best, top = key, s
        if best:
            votes[best] = votes.get(best, 0) + 1
        for b, nice in BRANDS.items():
            if _hit(b, dt, dc) or _hit(b, tt, tc):
                brands[nice] = brands.get(nice, 0) + 1
    ranked = sorted(votes.items(), key=lambda kv: (-kv[1], list(THEMES).index(kv[0])))
    theme = "other"
    if ranked and n and ranked[0][1] / n >= MIN_SHARE and (len(ranked) == 1 or ranked[0][1] >= LEAD * ranked[1][1]):
        theme = ranked[0][0]
    brand = None
    if theme != "other" and brands:
        b, c = sorted(brands.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        if c / n >= BRAND_SHARE:
            brand = b
    return dict(theme=theme, brand=brand, votes=dict(ranked), brands=brands, n=n)


def cluster_theme(domains, titles=None):
    """Theme key (see THEMES) or 'other'."""
    return classify(domains, titles)["theme"]


def theme_names(theme):
    return dict(zip(("en", "uk"), THEMES[theme][:2] if theme in THEMES else OTHER))


def _overrides():
    try:
        raw = json.loads(OVERRIDE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def override_signature():
    """Text of the override file (goes into the domains-index change signature)."""
    try:
        return OVERRIDE_FILE.read_text(encoding="utf-8")
    except OSError:
        return ""


def cluster_name(cid, domains, titles=None, overrides=None):
    """{en, uk} name of the cluster `cid` (without the hash). A manual override wins; a missing language of it is filled from
    the computed name."""
    c = classify(domains, titles)
    base = theme_names(c["theme"])
    if c["brand"]:
        with_brand = {k: v + "_" + c["brand"] for k, v in base.items()}
        if all(len(v) + 1 + 10 <= MAX_LABEL for v in with_brand.values()):
            base = with_brand
    ov = (_overrides() if overrides is None else overrides).get(cid)
    if isinstance(ov, dict):
        base = {k: str(ov[k]).strip() if isinstance(ov.get(k), str) and ov[k].strip() else base[k] for k in base}
    return base


def hash10(cid):
    """The 10 hex of a cluster id (`k_04c7924891` -> `04c7924891`)."""
    return cid.split("_", 1)[1] if "_" in cid else cid


def cluster_label(cid, name):
    """{en, uk} label = name + `_` + hash10."""
    return {k: f"{v}_{hash10(cid)}" for k, v in name.items()}
