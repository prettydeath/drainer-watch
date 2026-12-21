"""G14 EIP-7702 sweeper shape (devx-agent/7702-sweeper-check "high" rule): the bytecode test on synthetic code, the D6
evidence on signed authorisations, and the tier: T3 from the shape, T2 with 3+ delegators and an outflow to the sink,
never T1; known wallet delegates and allowlisted addresses are never flagged."""
from drainerwatch import auth7702, bytecode, codeclass, detectors, policy, scan
from drainerwatch.constants import ERC4337_ENTRYPOINTS, LEGIT_7702_DELEGATES
from tests.helpers import a, transfer_log, tx_hash
from tests.test_grules import run_bp
from tests.test_kits_k import tx
from tests.test_wrules import USDT

SINK = a(0x5151)


def sweeper_code(addr=SINK, pad=0):
    """receive(): CALLVALUE PUSH20 <addr> GAS CALL STOP (+ padding)."""
    return "0x" + (bytes([0x34, 0x73]) + bytes.fromhex(addr[2:]) + bytes([0x5A, 0xF1, 0x00]) + b"\x00" * pad).hex()


def test_sinks_positive_and_negatives():
    assert bytecode.sweeper_7702_sinks(sweeper_code()) == [SINK]
    # SLOAD is allowed (unlike the older D6 heuristic): the devx rule only needs CALL + a hard-coded address
    assert bytecode.sweeper_7702_sinks(sweeper_code() + "54") == [SINK]
    assert bytecode.sweeper_7702_sinks(sweeper_code(pad=1200)) == []                      # >= 1,200 bytes
    assert bytecode.sweeper_7702_sinks(sweeper_code(pad=1170)) == [SINK]                  # 1,195 bytes: still small
    no_call = "0x" + (bytes([0x73]) + bytes.fromhex(SINK[2:]) + bytes([0x00])).hex()
    assert bytecode.sweeper_7702_sinks(no_call) == []
    assert bytecode.sweeper_7702_sinks(sweeper_code("0x" + "ff" * 20)) == []             # address mask, not an address
    assert bytecode.sweeper_7702_sinks(sweeper_code("0x" + "00" * 20)) == []
    assert bytecode.sweeper_7702_sinks(sweeper_code(), exclude=[SINK.upper().replace("0X", "0x")]) == []  # the owner
    ep = next(iter(ERC4337_ENTRYPOINTS))
    assert bytecode.sweeper_7702_sinks(sweeper_code() + "73" + ep[2:]) == []               # smart-account shape
    assert bytecode.sweeper_7702_sinks("0xef0100" + SINK[2:]) == []                       # a designator, not code
    assert bytecode.sweeper_7702_sinks("0x") == [] and bytecode.sweeper_7702_sinks(None) == []


def test_crime_names_are_drainer_code_not_a_multicall_utility():
    for n in ("CrimeMulticall", "CrimeEnjoyor", "AdvancedCrimeEnjoyor2", "Porwarder", "CrimeExecutoor"):
        assert codeclass.classify(300, ["12345678"], [n]) == "drainer_code", n
    assert codeclass.classify(300, ["12345678"], ["Multicall3"]) == "legit_code"


def _signed_auths(delegate, keys):
    out, who = [], []
    for k in keys:
        r, s, rec = auth7702.sign(auth7702.auth_digest(1, delegate, 0), k, k + 7)
        out.append({"chainId": "0x1", "address": delegate, "nonce": "0x0", "yParity": hex(rec), "r": hex(r), "s": hex(s)})
        who.append(auth7702.pub_to_address(auth7702._mul(k, auth7702.G)))
    return out, who


def _run(delegate, n_victims, outflow=True, code=None):
    auths, victims = _signed_auths(delegate, range(11, 11 + n_victims))
    txs = [dict(tx(tx_hash(700 + i), a(0xA7), a(0xA7)), type="0x4", authorizationList=[au]) for i, au in enumerate(auths)]
    logs = [transfer_log(tx_hash(700), USDT, victims[0], SINK, 5_000_000, li=0)] if outflow else []
    ctx, rows = run_bp({100: txs}, logs=logs, codes={delegate: code or sweeper_code()})
    return ctx, rows, victims


def test_three_victims_with_outflow_is_likely_never_confirmed():
    d = a(0xD7D7)
    ctx, rows, victims = _run(d, 3)
    ev = ctx.conn.execute("SELECT address, detail FROM evidence WHERE type='sweeper_7702'").fetchall()
    assert len(ev) == 1 and ev[0]["address"] == d
    assert {"sweeper_7702", "sweeper_7702_multi"} <= set(rows[d]["labels"])
    assert rows[d]["tier"] == "T2"
    assert detectors.assign_tier({"sweeper_7702", "sweeper_7702_multi"}, 50, True) == "T2"
    assert not {"sweeper_7702", "sweeper_7702_multi"} & (policy.STRONG | policy.WEAK)


def test_shape_alone_is_suspicious():
    d = a(0xD8D8)
    _, rows, _ = _run(d, 3, outflow=False)                  # victims, but no outflow and no mass delegation
    assert "sweeper_7702" in rows[d]["labels"] and "sweeper_7702_multi" not in rows[d]["labels"]
    assert rows[d]["tier"] == "T3"
    _, rows, _ = _run(d, 2)                                 # an outflow, but only two delegators
    assert "sweeper_7702_multi" not in rows[d]["labels"] and rows[d]["tier"] == "T3"


def test_known_wallet_delegate_and_allowlist_never_flagged(monkeypatch):
    mm = next(iter(LEGIT_7702_DELEGATES))
    ctx, _, _ = _run(mm, 3)
    assert not ctx.conn.execute("SELECT 1 FROM evidence WHERE type='sweeper_7702'").fetchone()
    d = a(0xD9D9)
    monkeypatch.setattr(scan, "load_allowlist", lambda chain, *x, **k: {d})
    ctx, _, _ = _run(d, 3)
    assert not ctx.conn.execute("SELECT 1 FROM evidence WHERE type='sweeper_7702'").fetchone()
