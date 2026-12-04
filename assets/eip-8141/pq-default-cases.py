#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["pycryptodome==3.23.0"]
# ///
# SPDX-License-Identifier: CC0-1.0
"""Default-account handler vectors. Run: uv run --script pq-default-cases.py

Inputs start after frame entry, with resolved targets and verified claims. A failed
VERIFY or PROOF invalidates the transaction; a failed SENDER is a body-frame
failure. These tests observe the handler, not signatures, fees, or an EVM.
"""

import re
import unittest
from pathlib import Path

from Crypto.Hash import keccak


SPEC = Path(__file__).resolve().parents[2] / "EIPS/eip-8141.md"
(BLOCK,) = (block for block in re.findall(r"^```python\n(.*?)^```$", SPEC.read_text(), re.M | re.S)
            if "def is_pq_default(" in block)
HANDLER = compile(BLOCK, str(SPEC) + " (default account)", "exec")

A, B = b"\x11" * 20, b"\x22" * 20
SECP, PQ = b"\xcc" * 20, b"\xaa" * 20  # Fixture-local verifier addresses, not allocations.
S = b"\x55" * 32  # Opaque compute_sig_hash(tx) input at the handler boundary.
P, Q, R = (bytes(range(i, i + 32)) for i in (0, 32, 64))
HP, HQ, HR = map(bytes.fromhex, (
    "8ae1aa597fa146ebd3aa2ceddf360668dea5e526567e92b0321816a4e895bd2d",
    "abcc8a007fde31ed9cc2c88f02ae213d1db9c7796cd6d23cf63ab2f10ceef62c",
    "a30deb53092e526e575698e9f7b2efd08a80c33e563f098e48bfe43369f26951",
))
PREFIX = bytes.fromhex("ef0301")
INSTALL, ROTATE, THIRD = (b"\x02" + h + pk for h, pk in ((HP, P), (HQ, Q), (HR, R)))
OLD = (SECP, A.rjust(32, b"\0"), S)
CP, CQ, CR = ((PQ, pk, S) for pk in (P, Q, R))
DEFAULT, VERIFY, SENDER, PROOF = 0, 1, 2, 4
OK, REVERT, X_OOG, S_OOG = "success", "revert", "execution OOG", "state OOG"


class Halt(Exception):
    pass


def revert():
    raise Halt(REVERT)


class Cases(unittest.TestCase):
    def setUp(self):
        self.code = {}
        ns = dict(PQ_DEFAULT_PREFIX=PREFIX, SET_PQ_KEY=b"\x02", DEFAULT=DEFAULT, VERIFY=VERIFY,
                  PROOF=PROOF, SENDER=SENDER, APPROVE_SCOPE_MASK=3, APPROVE_SCOPE_NONE=0,
                  SECP256K1_VERIFIER=SECP, LEANSPHINCS_VERIFIER=PQ, ACCOUNT_WRITE=9000, CPSB=1530,
                  charge_execution=lambda n: self.charge(0, n), charge_state=lambda n: self.charge(1, n),
                  set_code=lambda address, code: self.code.__setitem__(address, code),
                  has_claim=self.has_claim, keccak=self.hash, approve=lambda scope: self.scopes.append(scope),
                  revert=revert)
        exec(HANDLER, ns)
        self.marked, self.handler = ns["is_pq_default"], ns["default_account"]

    def charge(self, pool, n):
        if self.used[pool] + n > self.limits[pool]:
            raise Halt((X_OOG, S_OOG)[pool])
        self.used[pool] += n

    def hash(self, data):
        self.work.append(("hash", self.used[0]))
        return keccak.new(digest_bits=256, data=data).digest()

    def has_claim(self, verifier, key, msg):
        self.work.append(("lookup", self.used[0]))
        return (verifier, key, msg) in self.claims

    def frame(self, mode, data, claims=(), *, sender=A, target=None, flags=0, value=0, payer=None,
              sig_hash=S, limits=(10000, 60000)):
        target = sender if target is None else target
        code = self.code.get(target, b"")
        self.assertTrue(not code or self.marked(code), "not a default account")
        self.claims, self.limits = claims, limits
        self.used, self.scopes, self.work = [0, 0], [], []
        try:
            self.handler(mode, flags, target, sender, value, data, code, sig_hash, payer)
            result = tuple(self.scopes) or OK
        except Halt as exc:
            self.assertFalse(self.scopes)
            result = exc.args[0]
        # Completed charges *inside the handler*, not receipt gas (notably on OOG).
        return result, *self.used

    def verify(self, data, claims=(), *, flags=3, **kw):
        return self.frame(VERIFY, data, claims, flags=flags, **kw)

    def setter(self, data, claims=(), *, payer=A, **kw):
        return self.frame(SENDER, data, claims, payer=payer, **kw)

    def test_exact_marker(self):
        for h in (HP, bytes(32), b"\xff" * 32):
            self.assertTrue(self.marked(PREFIX + h))
        for raw in (b"", PREFIX, PREFIX + HP[:-1], PREFIX + HP + b"\0", b"\xef\x03\x02" + HP,
                    b"\xef\x01\x00" + B, b"\xef\x01\x00" + HP):
            self.assertFalse(self.marked(raw), raw.hex())

    def test_enroll_spend_rotate(self):
        self.assertEqual(self.verify(b"", (OLD,)), ((3,), 0, 0))
        self.assertEqual(self.verify(P, (CP,)), (REVERT, 0, 0))
        self.assertEqual(self.setter(INSTALL, (OLD, CP), target=A), (OK, 9054, 53550))
        self.assertEqual(self.code, {A: PREFIX + HP})
        self.assertEqual(self.verify(b"", (OLD,)), (REVERT, 0, 0))
        self.assertEqual(self.verify(P, (OLD,)), (REVERT, 39, 0))
        self.assertEqual(self.verify(P, (CP,)), ((3,), 39, 0))
        self.assertEqual(self.setter(ROTATE, (CP, CQ)), (OK, 9051, 53550))
        self.assertEqual(self.code, {A: PREFIX + HQ})
        self.assertEqual(self.verify(P, (CP, CQ)), (REVERT, 39, 0))
        self.assertEqual(self.verify(Q, (CQ,)), ((3,), 39, 0))

    def test_verify_rejections(self):
        self.code[A] = PREFIX + HP
        for data, claims, scope, gas in (
            (P, (CP,), 0, 0), (P[:-1], (CP,), 3, 0), (P + b"\0", (CP,), 3, 0),
            (b"", (OLD,), 3, 0), (P, ((b"\xdd" * 20, P, S),), 3, 39),  # Another verifier.
            (P, ((PQ, HP, S),), 3, 39), (P, (CQ,), 3, 39), (Q, (CQ,), 3, 39),
            (P, ((PQ, P, b"\x77" * 32),), 3, 39),
        ):
            with self.subTest(data=data.hex(), claims=claims, scope=scope):
                self.assertEqual(self.verify(data, claims, flags=scope), (REVERT, gas, 0))
                if not gas:
                    self.assertEqual(self.work, [])

    def test_setter_rejections(self):
        for code, cand, claims, gas in (
            (b"", INSTALL, (CP,), 3),  # Existing approvals do not prove old-key control.
            (b"", INSTALL, ((SECP, B.rjust(32, b"\0"), S), CP), 3),
            (b"", INSTALL, (OLD,), 42), (b"", INSTALL, (OLD, (PQ, HP, S)), 42),
            (b"", b"\x02" + HQ + P, (OLD, CP), 42),
            (PREFIX + HP, ROTATE, (CP,), 39), (PREFIX + HP, INSTALL, (CP,), 0),
            (PREFIX + HP, b"\x02" + HP + Q, (CQ,), 0),  # Same commitment, wrong candidate.
            (PREFIX + HP, b"\x02" + bytes(32) + Q, (CQ,), 39),
            (PREFIX + HP, b"\x02" + bytes(64), (), 39),
        ):
            with self.subTest(code=code.hex(), candidate=cand.hex(), claims=claims):
                self.code = {A: code}
                self.assertEqual(self.setter(cand, claims), (REVERT, gas, 0))
                self.assertEqual(self.code, {A: code})
                if not gas:
                    self.assertEqual(self.work, [])

        for code in (b"", PREFIX + HQ):
            self.code = {A: code}
            for data, kw in ((b"\x02", {}), (INSTALL[:-1], {}), (INSTALL + b"\0", {}),
                             (INSTALL, {"payer": None}), (INSTALL, {"value": 1})):
                with self.subTest(code=code.hex(), data=data.hex(), kw=kw):
                    self.assertEqual(self.setter(data, (OLD, CP), **kw), (REVERT, 0, 0))
                    self.assertEqual(self.work, [])
                    self.assertEqual(self.code, {A: code})

    def test_management_dispatch(self):
        claims = (OLD, CP, CQ)
        for code in (b"", PREFIX + HQ):
            self.code = {A: code, B: code}
            self.assertEqual(self.setter(INSTALL, claims, target=B), (OK, 0, 0))
            self.assertEqual(self.frame(DEFAULT, INSTALL, claims, payer=A), (OK, 0, 0))
            self.assertEqual(self.frame(PROOF, INSTALL, claims), (REVERT, 0, 0))
            self.assertEqual(self.verify(INSTALL, claims), (REVERT, 0, 0))
            for data in (b"", b"\0" + INSTALL[1:]):  # No selector to clear or reset the account.
                self.assertEqual(self.setter(data, claims), (OK, 0, 0))
            self.assertEqual(self.code, {A: code, B: code})

    def test_gas_boundaries(self):
        self.code = {A: PREFIX + HP}
        self.assertEqual(self.verify(P, (CP,), limits=(38, 0)), (X_OOG, 0, 0))
        self.assertEqual(self.work, [])
        self.assertEqual(self.verify(P, (CP,), limits=(39, 0)), ((3,), 39, 0))
        self.assertEqual(self.work, [("hash", 39), ("lookup", 39)])
        for code, data, claims, limit, result, charged in (
            (b"", INSTALL, (), 2, X_OOG, 0), (b"", INSTALL, (), 3, REVERT, 3),
            (b"", INSTALL, (OLD,), 41, X_OOG, 3), (b"", INSTALL, (OLD,), 42, REVERT, 42),
            (PREFIX + HP, ROTATE, (), 38, X_OOG, 0), (PREFIX + HP, ROTATE, (), 39, REVERT, 39),
        ):
            with self.subTest(code=code.hex(), limit=limit):
                self.code = {A: code}
                self.assertEqual(self.setter(data, claims, limits=(limit, 0)), (result, charged, 0))
                self.assertEqual(self.code, {A: code})
                if not charged:
                    self.assertEqual(self.work, [])
                elif charged == 3:
                    self.assertEqual(self.work, [("lookup", 3)])
        for code, data, total, before_write in ((b"", INSTALL, 9054, 42), (PREFIX + HP, ROTATE, 9051, 39)):
            for x, s, expected in ((total - 1, 53550, (X_OOG, before_write, 0)),
                                   (total, 53549, (S_OOG, total, 0)), (total, 53550, (OK, total, 53550))):
                with self.subTest(code=code.hex(), limits=(x, s)):
                    self.code = {A: code}
                    self.assertEqual(self.setter(data, (OLD, CP, CQ), limits=(x, s)), expected)
                    self.assertEqual(self.code, {A: (PREFIX + data[1:33]) if expected[0] == OK else code})

    def test_replay(self):
        # Fixed compute_sig_hash values for (chain, nonce) = (1,7), (1,8), (2,7).
        # Sender A, fees [10,1], no blobs. Elided frames [mode,flags,target,limits,value,data]:
        # [4,0,PQ,[20000,0],0,[P || zero32,7740]], [1,3,null,[1000,0],0,P], [2,0,B,[3000,0],1,empty].
        s, nonce, chain = map(bytes.fromhex, (
            "23bf056bf59616f218530b3d1f9a8a5f1f99d35043728c6286387c3a48d78401",
            "1a4596ddd9692825e15d015a92a4973fd0463d2e6ad9775279caf0299edf06a5",
            "1d2949ae2b6449bf07f4c8b778d6f1c9e99dccf5159e3e9988cee55f97eac6e0",
        ))
        self.code[A] = PREFIX + HP
        claims = ((PQ, P, s),)
        self.assertEqual(self.verify(P, claims, sig_hash=s), ((3,), 39, 0))
        for changed in (nonce, chain):
            self.assertEqual(self.verify(P, claims, sig_hash=changed), (REVERT, 39, 0))

    def test_sponsored_dependencies(self):
        # B sponsors A's enrollment; B's PQ claim cannot stand in for A's old claim.
        self.code = {B: PREFIX + HP}
        self.assertEqual(self.verify(b"", (OLD, CP), flags=2), ((2,), 0, 0))
        self.assertEqual(self.verify(b"", (OLD,), target=B, flags=1), (REVERT, 0, 0))
        self.assertEqual(self.verify(P, (OLD, CP), target=B, flags=1), ((1,), 39, 0))
        self.assertEqual(self.setter(INSTALL, (CP,), payer=B), (REVERT, 3, 0))
        self.assertEqual(self.setter(INSTALL, (OLD, CP), payer=B), (OK, 9054, 53550))
        self.assertEqual(self.code, {B: PREFIX + HP, A: PREFIX + HP})

        def pending():  # Re-evaluate the same signed prefix; one PQ claim shared by both accounts.
            return (self.verify(P, (CP,), flags=2)[0], self.verify(P, (CP,), target=B, flags=1)[0])

        self.assertEqual(pending(), ((2,), (1,)))
        before = self.code.copy()
        for owner, expected in ((B, ((2,), REVERT)), (A, (REVERT, (1,)))):
            self.assertEqual(self.setter(ROTATE, (CP, CQ), sender=owner, payer=owner), (OK, 9051, 53550))
            self.assertEqual(pending(), expected)
            self.code = before.copy()  # Reorg to pre-rotation state; same pending claims work again.
            self.assertEqual(pending(), ((2,), (1,)))

    def test_atomic_rotations(self):
        # Minimal batch checkpoint around real setter effects. Project only the net
        # code-change field of a BAL, not access touches or complete frame receipts.
        write = (OK, 9051, 53550)
        for claims, batch, expected, delta in (
            ((CP, CQ), (ROTATE, THIRD), (write, (REVERT, 39, 0)), {}),
            ((CP, CQ, CR), (ROTATE, THIRD), (write, write), {A: PREFIX + HR}),
            ((CP, CQ, CR), (ROTATE, THIRD, THIRD), (write, write, (REVERT, 0, 0)), {}),
            ((CP, CQ), (ROTATE, INSTALL), (write, write), {}),  # Round trip: both writes charged.
        ):
            with self.subTest(batch=batch, claims=claims):
                self.code = {A: PREFIX + HP}
                self.assertEqual(self.verify(P, claims), ((3,), 39, 0))
                before = self.code.copy()
                results = []
                for i, data in enumerate(batch):
                    result = self.setter(data, claims, flags=4 if i + 1 < len(batch) else 0)
                    results.append(result)
                    if result[0] != OK:
                        self.code = before
                        break
                    self.assertEqual(self.code[A], PREFIX + data[1:33])
                self.assertEqual(tuple(results), expected)
                self.assertEqual({a: c for a, c in self.code.items() if c != before.get(a)}, delta)
                active = R if delta else P
                self.assertEqual(self.verify(active, claims), ((3,), 39, 0))


if __name__ == "__main__":
    unittest.main()
