# Evidence-graded settlement: a guide for a technical reviewer

This package holds a draft soft-fork design for Bitcoin coins whose elliptic-curve keys may be
broken by a quantum computer, a byte-level specification of it, an executable prototype, test
vectors, and a second implementation written from the specification alone. It is a strawman for
review, not a proposal ready for deployment.

## What to read, in order

1. `SPEC_ES.md`: the settlement rules (classes E0 to E5, the trigger, escrow and challenge) and
   why they are shaped this way. About 20 minutes.
2. `docs/THREAT_MODEL.md`: what the rules are designed to handle and what remains.
3. `ES8.md`: the byte-level rules (revision 8.5.2 with the 8.6, 8.7 and 8.8 drafts). §2 explains why all evidence sits in a
   separate post-quantum "carrier" input, and §1 defines that carrier on Hashstone (8.8); §3 and §9 cover the commitment leaf and output
   matching, which is where the attacks found so far lived.
4. `VECTORS.md`: what a second implementation must reproduce.

## How to check the claims

    pip install pytest                  # coincurve optional; a pure-Python fallback is included
    python3 -m pytest -q test_model_es.py test_es8.py test_es88.py   # 453 passed
    python3 mutate_es.py                                   # 33/33 rule mutations caught
    python3 mutate_es8.py                                  # 123/123 rule mutations caught
    python3 replay_vectors.py                              # 143 scenarios, 263 attempts, 0 mismatches
    md5sum es8_vectors.json                                # f499bc8466f5dd75cbbb5d2514cb8c55
    python3 realnode_check.py /path/to/unmodified/bitcoind # Bitcoin Core regtest, steps through revision 8.6, carriers as in 8.8

    cd independent_go && go test ./... && go run . .      # second implementation, revision 8.7: 1,220 checks on the 8.7 vectors; not yet updated for 8.8
    ./diff_round.sh && ./diff_p2wsh.sh                     # differential rounds 6 and 5 (DIFFERENTIAL.md; round 4 used the same script)

## What has been shown

- **Revision 8.5 (9 December 2026).** The checks above for the tests, the vector replay and
  the vector file were reproduced by an outside reviewer on the 8.5 package. The mutation runs
  have not been reproduced for 8.5 by the reviewer. The Go implementation has been updated for
  8.5.2 on the branch `draft/per-pair-e1` (below), and the copy here has since been updated for 8.6. The real-node
  check was repeated for 8.5.2 on 17 December 2026 on a fresh Google Cloud VM (e2-standard-2,
  Ubuntu 24.04, Python 3), and for 8.6, with five Taproot script-path steps, on 31 December 2026
  on a Google Cloud VM (n2d-standard-8, Ubuntu 24.04.5, Python 3.12.3), each time against the
  official Bitcoin Core v32.1.0 tarball checked against its `SHA256SUMS` (`realnode_results.json`,
  `docs/verification/2026-12-31-realnode/`).

- For revision 8.4, every check above was reproduced on 6 December 2026 on a second machine (Google Cloud
  e2-standard-4, Ubuntu 24.04, Python 3.12.3, pytest 7.4.4, Go 1.22.2, the pure-Python secp256k1
  fallback), against the official Bitcoin Core v32.1.0 tarball verified with its `SHA256SUMS`:
  187 tests, 27/27 and 51/51 mutations, 0 replay mismatches (revision 8.4.5 numbers), every real-node step identical, and
  the Go output byte-identical.

- Every transaction the tests accept is also valid under today's consensus rules as the
  prototype models them, for every vector; selected transaction types were also run on an
  unmodified Bitcoin Core v32.1 node on regtest (`realnode_results.json`). The new rules only
  tighten.
- The prototype reproduces the official BIP143 vector, all seven BIP341 key-path vectors and all
  500 legacy sighash vectors in Bitcoin Core's `sighash.json`, and, for revision 8.6, every Taproot
  case in Core's `script_assets_test.json` and, for revision 8.8, all 200 of Hashstone's leaf
  version 0xc2 vectors (revisions 8.6 and 8.7 were checked against the `OP_CHECKSHRINCS`
  reference vectors instead).
- Two attacks found during review are closed and pinned by vectors (`must_reproduce`): a forged
  carrier prevout that turned an owner's destination into fee (revision 7), and an ambiguity over
  where an escrow-shaped output may be created (revision 8.3). A third flaw, a spender challenging
  his own escrow to settle at once (revision 8.4.5), is closed in 8.5 and pinned by the scenarios
  whose names begin `8.5`.
- A second implementation in Go, written from `ES8.md` and `VECTORS.md` alone, reproduced every
  revision 8.4 vector. Updated from the 8.5.2 text, it reproduces every 8.5.2 vector, with no
  verdict or fee disagreement on 47,061 mutated rows (round 3); that version, and the record of
  its author's later exposure to prototype code, are on `draft/per-pair-e1`. On about 56,000 mutated transactions over rounds 1 and 2, the two implementations agreed on
  every valid/invalid outcome and every fee. For revision 8.6 the Go implementation was updated again,
  in a new session that never saw the prototype. It reproduces all 172
  attempts, agrees on every outcome and fee in 96,390 mutated rows before the d ≥ 1 change of
  31 December 2026 (round 4) and 97,524 after it (round 6), and its P2WSH differential found one
  prototype bug, now fixed (round 5; `DIFFERENTIAL.md`). On 1 January 2027, with the reason-coverage
  vectors and then revision 8.7, it was updated twice more in new sessions and reproduces all 261
  attempts, with no outcome or fee disagreement in 142,884 and 147,987 mutated rows (rounds 7 and 8).
  It has not yet been updated for revision 8.8, whose carrier changes every scenario's bytes.

## What has not been shown

- **No Bitcoin Core implementation.** Both implementations are models outside Core.
- **No person has reviewed the second implementation.** It was written by a separate AI model
  working only from the specification; its value is that it did not see the prototype.
- **Not covered:** segwit v0 sighash modes other than SIGHASH_ALL, the E2 (PACT) class, Hashstone's vectors run against its Core branch (the
  prototype's carrier now follows Hashstone, but only the prototype implements it), relay policy and package relay for carriers, and
  miner incentives.
- **Deployment gate:** the design needs the future post-quantum output type to provide an
  unsigned witness slot for the carrier (`ES8.md` §14). That is a dependency on other work.
  Waystone's draft BIPs of 30 December 2026 appear to allow one through a carrier leaf that drops
  the bundle, but the carrier interface is not resolved (`docs/WAYSCRIPT_CARRIER.md`).

## Questions most worth a reviewer's time

1. Is the carrier layout (§2) really invisible to unmodified nodes in every case, beyond the
   transaction kinds tested?
2. Can a third party alter, replay or reattribute committed evidence in a way the leaf (§3) does
   not bind?
3. Is output matching (§9) free of any allocation a presenter can choose to their advantage?
4. Are the trigger and depth rules (§7) safe under reorgs deeper than the vectors model?
5. Do the economics hold: can miners profit from censoring challenges for W blocks, or from
   ordering competing challenges, and is W long enough given realistic fee markets? The design
   bounds censorship by W but does not prevent it (`SPEC_ES.md`, "Censorship").
