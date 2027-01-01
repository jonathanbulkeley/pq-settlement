# Differential test: prototype against the independent Go implementation

**Rounds 1 and 2 are for revisions 8.3 and 8.4. Round 3, for revision 8.5.2, ran on the implementation updated from the 8.5.2 text, which is on the branch `draft/per-pair-e1` together with its results (47,061 mutated rows, no verdict or fee disagreement) and the `diff_round.sh` of that time. Rounds 4 to 6 are for revision 8.6; round 6 uses the implementation now in `independent_go/`.**

`diff_fuzz.py` mutates every attempt in `es8_vectors.json` (bit and byte flips inside evidence,
truncated and extended evidence, changed output values, dropped, duplicated or swapped outputs,
removed or added witness items), has `es8.py` judge each mutant, and writes a vectors file in the
same format. The Go implementation in `independent_go/` then replays that file.

| Round | Spec | Mutated rows | Outcome disagreements | Fee disagreements |
|---|---|---|---|---|
| 1 | 8.3 | about 23,000 (7 seeds) | 1 family: an escrow-form output that no entry names, outside a direct post-trigger spend of U | 0 |
| 2 | 8.4 | 33,453 (7 seeds), 534 valid | 0 | 0 |
| 4 | 8.6 | 96,390 (7 seeds, originals included), 1,462 valid | 0 | 0 |
| 5 | 8.6, P2WSH only | 49,750 random scripts and witnesses (2 seeds) | 1 family before the fix, 0 after | not applicable |
| 6 | 8.6 with d ≥ 1 for a canary-derived trigger | 97,524 (7 seeds, originals included), 1,481 valid | 0 | 0 |

The round-1 disagreement was an ambiguity in revision 8.3, not a bug in either implementation:
both readings fitted the text, and the Go author confirmed this independently when asked to cite
the text it relied on. Revision 8.4 settled it (`ES8.md` §4) and added vectors for it; the Go
code was then updated from the new text before being run on the new vectors.

Reason identifiers differ on mutants that break several rules at once, because the two
implementations check rules in different orders. The specification makes check order
non-normative and fixes reasons only for single-violation vectors, where both agree.

What this does not show: mutations reach only what they can reach. Neither implementation is
Bitcoin Core, and agreement between two implementations is evidence of a clear specification,
not proof that the design is secure.

Reproduce round 2 with the 8.4 implementation at tag `v8.4.5`:

    python3 diff_fuzz.py 11 80 independent_go/es8_vectors.json
    cd independent_go && go run . . | grep -c FAIL     # failures are reason-only; see above
    cp es8_vectors.json independent_go/                # restore the real vectors

**Revision 8.6 (30 December 2026).** The Go implementation was updated from the 8.6 text in seven
steps, in a new session that was never shown the prototype (`independent_go/PROVENANCE.md`), and
was then run against the prototype twice.

Round 4 is the same mutation round as before, on the 8.6 vectors: seeds 11 to 17, 80 mutants per
attempt, 13,770 rows per seed. Every outcome and fee agrees. About 100 rows per seed differ in
reason only, all on mutants that break more than one rule, for example a flipped byte in an
anchor proof that both breaks the merkle path and leaves the anchor at the wrong height. On three
rows the Go implementation gives the message "anchor path too long" rather than a reason ID: it
refuses an anchor path declaring more than 100,000 siblings before reading them, where the
prototype reports the proof as truncated. ES8 §5 sets no such limit; the rows are invalid either
way. The Go code has not been changed for it.

Round 5 tests P2WSH, where the prototype's own reviews had found the most bugs, with random
scripts and witnesses built from the prototype's P2WSH subset. Before the fix, the two
implementations disagreed on 182 of 19,886 cases, all one family: the prototype accepted a final
stack item of `0x80` (negative zero) or of several zero bytes as true, where Bitcoin casts it to a
boolean and the Go implementation rejects it. The bug was the prototype's; it was fixed in
`7b5fcee` with ten tests and a mutant, and the vectors were unchanged. After the fix, both seeds
agree on every verdict. Reasons agree on the single-violation scripts checked; the remaining
reason differences are on scripts that break several rules.

Round 6 repeats round 4 on the vectors after the canary offset change of 31 December 2026 (59 scenarios, 172 attempts, 13,932 rows per seed), with the Go implementation updated for that change in a new session that was not shown the prototype. Every outcome and fee agrees. Reason-only differences are as in round 4, and two rows give "anchor path too long" (`docs/verification/2026-12-31-go-d1/`).

Round 7 repeats round 4 on the vectors with the reason-coverage scenarios of 1 January 2027 (139 scenarios, 252 attempts, 20,412 rows per seed, 142,884 rows in all), with the Go implementation updated for them in a new session that was not shown the prototype. Every outcome and fee agrees. Reason-only differences are 138 to 162 per seed, all on mutants that break more than one rule, and two rows give "anchor path too long". Round 5's P2WSH differential was also repeated against the updated code, with no verdict disagreement (`docs/verification/2027-01-01-reason-coverage/`).

Round 8 repeats round 4 on the revision 8.7 vectors (141 scenarios, 261 attempts, 21,141 rows per seed, 147,987 rows in all), with the Go implementation updated for the bundle size limit in a new session that was not shown the prototype. Every outcome and fee agrees, reason-only differences are as in round 7, and the P2WSH differential again shows no verdict disagreement (`docs/verification/2027-01-01-bundle-size/`).

Reproduce rounds 4 to 8 (each works in a scratch copy and fails closed; `diff_round.sh` on the current vectors is round 8):

    ./diff_round.sh      # round 4: 7 seeds, verdict and fee must agree
    ./diff_p2wsh.sh      # round 5: 2 seeds, verdicts must agree
