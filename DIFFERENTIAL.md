# Differential test: prototype against the independent Go implementation

Rounds 1 and 2 were for revisions 8.3 and 8.4. Round 3 is for revision 8.5.2 and the per-pair draft (§19 v2.5), after the Go implementation was updated from their text in stages, with each stage reviewed before the next.

`diff_fuzz.py` mutates every attempt in `es8_vectors.json` (bit and byte flips inside evidence,
truncated and extended evidence, changed output values, dropped, duplicated or swapped outputs,
removed or added witness items), has `es8.py` judge each mutant, and writes a vectors file in the
same format. The Go implementation in `independent_go/` then replays that file.

| Round | Spec | Mutated rows | Outcome disagreements | Fee disagreements |
|---|---|---|---|---|
| 1 | 8.3 | about 23,000 (7 seeds) | 1 family: an escrow-form output that no entry names, outside a direct post-trigger spend of U | 0 |
| 2 | 8.4 | 33,453 (7 seeds), 534 valid | 0 | 0 |
| 3 | 8.5.2 | 47,061 (7 seeds), 736 valid | 0 | 0 |
| 3 | §19 v2.5 | 19,845 (7 seeds), 108 valid | 0 | 0 |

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

Round 3 counts scenario attempts, the 83 or 35 originals included, over seeds 11 to 17 at 80
mutants an attempt. Every Go failure in it is a reason difference on a mutant both reject.

Reproduce round 3 on a scratch copy, since it overwrites the vectors in `independent_go/`:

    python3 diff_fuzz.py 11 80 independent_go/es8_vectors.json
    cd independent_go && go run . . | grep ATTEMPT_RESULT   # compare expected= with actual=, and the fees

For the pair vectors, copy `es8_vectors_pair_draft.json` over `es8_vectors.json` in the scratch
copy (`diff_fuzz.py` reads that name), write the mutants to `es8_vectors_pair_draft.json`, and run
`go test -v -run TestStageBStep3PairVectorAttempts` in `independent_go/`.

Reproduce round 2:

    python3 diff_fuzz.py 11 80 independent_go/es8_vectors.json
    cd independent_go && go run . . | grep -c FAIL     # failures are reason-only; see above
    cp es8_vectors.json independent_go/                # restore the real vectors
