# Earlier Phase 4 design in Bitcoin Core v32.1 (historical, regtest only)

These patches implement the earlier design of the strawman's Phase 4 (PACT-ranked claims, rule
state in LevelDB), described in `../docs/FEASIBILITY.md`. They back the measurements the strawman
cites for that design, and are not an implementation of the current Phase 4 in `../SPEC_ES.md` and
`../ES8.md`. Regtest only; not for any real network.

- `core_v32.1_pqrules.patch`: the full earlier design. Applies alone to the v32.1 tag.
- `core_v32.1_classifier.patch`: the earlier input-classification stage only. Also applies to
  v32.1; it is a subset of the changes above.

    git clone https://github.com/bitcoin/bitcoin && cd bitcoin && git checkout v32.1
    git apply ../core_v32.1_pqrules.patch
    cmake -B build && cmake --build build -j"$(nproc)"
