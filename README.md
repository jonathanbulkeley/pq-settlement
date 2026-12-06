# Evidence-graded settlement: no-freeze handling of quantum-vulnerable Bitcoin coins

A draft soft fork for what happens to coins whose elliptic-curve keys a quantum computer may
break, written as a strawman for review. It does not freeze coins in any form. After an
on-chain trigger, a spend that relies on an elliptic-curve signature either carries evidence
that predates the attacker's knowledge and settles immediately, or goes into a short escrow
that settles to the spender unless older, mechanically checkable evidence challenges it.
Nodes need nothing beyond the UTXO set and block headers; no registry, no committee, no
judgement of ownership.

It addresses a different question from post-quantum signature proposals: not which new
signature scheme to add, but what consensus does with coins whose owners never move them.
It needs a post-quantum output type to exist (for example BIP-360) and is compatible with
the hash-based signature work under way.

## Read in this order

1. `docs/STRAWMAN.md`: the whole migration (four phases, three gates) and why no freeze.
2. `SPEC_ES.md`: the settlement rules for Phase 4 (classes E0 to E5).
3. `ES8.md`: byte-level rules, revision 8.4.4, frozen; one independent implementation has passed.
4. `REVIEWER.md`: how to check every claim, what is and is not shown, and the questions most
   worth a reviewer's time.

`docs/FEASIBILITY.md` and `baseline_core/` describe and implement an earlier design of Phase 4
in a patched Bitcoin Core v32.1. Evidence-graded settlement replaced it; the strawman's appendix
says why. They are kept as a record and are not evidence about the current design.

## Check it in ten minutes

    pip install pytest
    python3 -m pytest -q test_model_es.py test_es8.py      # 187 passed
    python3 replay_vectors.py                              # 26 scenarios, 59 attempts, 0 mismatches
    python3 realnode_check.py /path/to/unmodified/bitcoind # unmodified Core v32.1, regtest
    cd independent_go && go run . .                       # second implementation: 681 PASS

## Release status

| Item | Authoritative version |
|---|---|
| Settlement rules | `SPEC_ES.md`, revision 8.4.4 (rules of 8.4) |
| Byte-level rules | `ES8.md`, revision 8.4.4 (rules of 8.4; 8.4.1 to 8.4.4 change text only) |
| Vectors (labelled 8.4 inside) | `es8_vectors.json`, md5 `b1d5ba385b671f9f9f9bff1ebab3081e` (26 scenarios, 59 attempts) |
| Prototype | `es8.py` and `model_es.py`: 187 tests, 51 and 27 rule mutations caught |
| Second implementation | `independent_go/`: 681/681 against the vectors above; 33,453 mutated attempts with no outcome or fee disagreement |
| Historical, superseded | `docs/FEASIBILITY.md`, `docs/history/SETTLEMENT_DRAFT.md`, `baseline_core/` |

The tests cover the classes E1, E3 and E5 on P2WPKH, P2WSH, Taproot key-path and legacy P2PKH
coins. They are not a full consensus validation: E2 is specified only at the rule level, and the
pre-fork checks run Bitcoin Core itself only for the transaction kinds in `realnode_check.py`;
elsewhere they use the prototype's model of today's script rules.

## Status, stated plainly

- Two implementations, the Python prototype and an independent Go implementation written
  from `ES8.md` alone, agree on every vector and on every outcome and fee across about 56,000
  mutated transactions (`DIFFERENTIAL.md`).
- Every vector is checked against the prototype's model of today's script rules, and selected
  transaction types (an E3 spend and challenge, an E5 theft of a legacy coin and its settlement,
  an E1 rescue, commitment transactions, and an unnamed escrow output) were also run on an
  unmodified Bitcoin Core v32.1 node on regtest. In every case the new rules only tighten.
- Not done: an implementation of Phase 4 in Bitcoin Core, Taproot script-path spends,
  the E2 (PACT) class, relay and package-relay policy, and review by people. That last one is
  the point of publishing.

## Who and how

By Jonathan Bulkeley ([@jbulkeley](https://x.com/jbulkeley)), Mycelia Signal. The documents, the prototype and the vectors were written with an AI assistant (Claude),
directed by the author and revised through repeated adversarial review rounds by other AI
models. The Go implementation was written by a different AI model that saw only the
specification (`independent_go/PROVENANCE.md`). Treat everything here as unreviewed until
people have reviewed it.

## License

MIT (see `LICENSE`).
