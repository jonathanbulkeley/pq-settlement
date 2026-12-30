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

## Revision 8.5 (draft, 9 December 2026)

Revision 8.5 fixes a flaw found on 8 December 2026: under 8.4.5 a spender could challenge his own escrow with his own post-trigger commitment and settle in the next block, which defeated pre-trigger evidence and lower declared bounds. In 8.5 such a challenge moves the coins into a new escrow that ends at the same height (`ES8.md` §8–§9). The Python model and prototype implement 8.5: 240 tests, every rule mutation caught (33 and 63), 29 vector scenarios replayed with no mismatches; an outside reviewer reproduced the tests and vectors. An independent Go implementation, written from the specification alone, now reproduces revision 8.5.2. It is on the branch `draft/per-pair-e1` (commit `fc36759`), in `independent_go/`, because it also implements the per-pair draft (§19); the copy in this branch's `independent_go/` is still the revision 8.4 one and will be replaced when §19 is merged. The real-node check against an unmodified Bitcoin Core v32.1 node was repeated for 8.5.2 on 17 December 2026 (`realnode_results.json`, `ES8.md` §13): every transaction the new rules accept, the 8.5 re-escrow and its settlement included, was mined, and the steps the new rules refuse were accepted by the node, so the rules only tighten. Both of 8.5's freeze conditions are now met; it stays a draft until it is frozen.

## Read in this order

1. `docs/STRAWMAN.md`: the whole migration (four phases, three gates) and why no freeze.
2. `SPEC_ES.md`: the settlement rules for Phase 4 (classes E0 to E5).
3. `ES8.md`: byte-level rules, revision 8.5 (draft); one independent implementation passed revision 8.4.
4. `REVIEWER.md`: how to check every claim, what is and is not shown, and the questions most
   worth a reviewer's time.

`docs/FEASIBILITY.md` and `baseline_core/` describe and implement an earlier design of Phase 4
in a patched Bitcoin Core v32.1. Evidence-graded settlement replaced it; the strawman's appendix
says why. They are kept as a record and are not evidence about the current design.

## Check it in ten minutes

    pip install pytest
    python3 -m pytest -q test_model_es.py test_es8.py      # 328 passed
    python3 replay_vectors.py                              # 58 scenarios, 170 attempts, 0 mismatches
    python3 realnode_check.py /path/to/unmodified/bitcoind # unmodified Core v32.1, regtest (revision 8.5.2)
    cd independent_go && go run . .                       # second implementation (revision 8.4 here; 8.5.2 on draft/per-pair-e1)
    ./run_all.sh                                           # tests, replay, vector regeneration and both mutation runs

## Release status

| Item | Authoritative version |
|---|---|
| Settlement rules | `SPEC_ES.md`, revision 8.5 (draft) |
| Byte-level rules | `ES8.md`, revision 8.5 (draft; both freeze conditions met on 17 December 2026), with revision 8.6 (draft, 30 December 2026: the Taproot script path and the SHRINCS predicate), which the second implementation does not yet cover |
| Vectors | `es8_vectors.json`, labelled 8.6 (draft), md5 `c603f53f96f169d82ea15b472652cedb` (58 scenarios, 170 attempts; the 43 of md5 `1db79458724a1ca11e62a996bd886ce5` unchanged, 15 Taproot script-path scenarios added) |
| Prototype | `es8.py` and `model_es.py`: 328 tests, 88 and 33 rule mutations caught |
| Second implementation | `independent_go/`: revision 8.4 only: 681/681 against the 8.4 vectors (md5 `b1d5ba385b671f9f9f9bff1ebab3081e`, tag `v8.4.5`); 33,453 mutated attempts with no outcome or fee disagreement. Revision 8.5.2: the updated implementation on `draft/per-pair-e1` (commit `fc36759`): 83/83 scenario attempts (739 checks, 0 failures) and 47,061 mutated rows of the 8.5.2 vectors with no verdict or fee disagreement (`DIFFERENTIAL.md` there, round 3) |
| Historical, superseded | `docs/FEASIBILITY.md`, `docs/history/SETTLEMENT_DRAFT.md`, `baseline_core/` |

The tests cover the classes E1, E3 and E5 on P2WPKH, P2WSH, Taproot key-path, legacy P2PKH and
bare P2PK coins. They are not a full consensus validation: E2 is specified only at the rule level, and the
pre-fork checks run Bitcoin Core itself only for the transaction kinds in `realnode_check.py`;
elsewhere they use the prototype's model of today's script rules.

## Status, stated plainly

- For revision 8.4, two implementations, the Python prototype and an independent Go
  implementation written from `ES8.md` alone, agreed on every vector and on every outcome and
  fee across about 56,000 mutated transactions (`DIFFERENTIAL.md`). That agreement did not
  reveal the self-challenge flaw, because both followed the same flawed text; 8.5 fixes it. The
  Go implementation was then updated from the 8.5.2 text (on `draft/per-pair-e1`), and the two
  agree again on every 8.5.2 vector and on every outcome and fee in round 3.
- For revision 8.5, the Python model and prototype pass 258 tests (230 when reviewed; ten bare
  P2PK test cases and six canary-reorg tests three 8.5.1 tests and nine 8.5.2 tests were added after); an outside reviewer
  reproduced the tests, the vector replay and the vector file.
- Every vector is checked against the prototype's model of today's script rules, and selected
  transaction types (an E3 spend and challenge, an E5 theft of a legacy coin and its settlement,
  an E1 rescue, commitment transactions, and an unnamed escrow output) were also run on an
  unmodified Bitcoin Core v32.1 node on regtest (revision 8.5.2, repeated on 17 December 2026). In every
  case the new rules only tighten.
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
