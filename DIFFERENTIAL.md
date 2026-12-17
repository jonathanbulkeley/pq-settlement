# Differential test: prototype against the independent Go implementation

Rounds 1 and 2 were for revisions 8.3 and 8.4. Round 3 is for revision 8.5.2 and the per-pair draft (§19 v2.5, then v2.5.1), after the Go implementation was updated from their text in stages, with each stage reviewed before the next.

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
| 3 | §19 v2.5.1 | 20,979 (7 seeds), 122 valid | 0 | 0 |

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

Round 3 counts replayed rows, the originals included (83, 35 or 37 attempts, each with 80
mutants), over seeds 11 to 17. The v2.5 row uses the pair vectors as they were at commit
`758ba6b`, before v2.5.1 changed one attempt and added two; the v2.5.1 row uses the current file.
The v2.5.1 row was added after the review of v2.5.1; the Go code is the same in all three rows.

Until v2.5.1, `diff_fuzz.py` marked every mutant `single_violation`, so the Go runner reported
reason differences on mutants that break several rules as failures (about 250 a seed in the
first run of round 3, each checked to be a reason difference only). Mutants are now unmarked: the
replay compares the verdict and, when valid, the fee, and the rerun of round 3 has no Go failure
lines at all. The counts above are from that rerun and equal the first run's.

The per-seed output is in `differential_round3.txt`. `diff_round.sh` works in a scratch copy and
prints, per seed, the rows, the valid rows, the verdict and fee disagreements, and the Go
runner's failure lines. It fails closed: it stops with exit 1 if a seed replays other than 81
rows per attempt, if any verdict or fee disagreement or Go failure line appears, or if the Go
command exits non-zero. Reproduce round 3 (each row takes a few minutes):

    ./diff_round.sh main
    git show 758ba6b:es8_vectors_pair_draft.json > /tmp/pair_v2_5.json
    ./diff_round.sh pair /tmp/pair_v2_5.json
    ./diff_round.sh pair es8_vectors_pair_draft.json

Rounds 1 and 2 used the revision 8.4 Go implementation, which this tree no longer holds; to
rerun them, check out tag `v8.4.5`, where these instructions applied:

    python3 diff_fuzz.py 11 80 independent_go/es8_vectors.json
    cd independent_go && go run . . | grep -c FAIL     # failures are reason-only; see above
    cp es8_vectors.json independent_go/                # restore the real vectors
