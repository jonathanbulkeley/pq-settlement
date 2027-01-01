# ES8 revision 8.7 implementation note

## Change

Updated `independent_go/stage4.go`, in `CheckBundlePlacement`.

When a carrier input presents a second witness item (the bundle item), the validator now checks `len(w[1]) > 6000` and returns `EV.BUNDLE_SIZE` before parsing the bundle tag or its fields. The check is applied to any carrier presenting a bundle item, not only the lowest-index carrier.

## Specification basis

ES8.md §6, “Bundle size (revision 8.7)”:

> A bundle is at most 6,000 bytes, counted as the length of the witness item itself, from the tag to the last byte of the last entry, without the item's length prefix in the witness serialization.

And:

> Implementations should check the size once the bundle item is identified, before reading its tag, so an oversized item is never parsed

The new check measures the raw witness item (`w[1]`), so it excludes the witness serialization length prefix and includes the tag and all entry bytes. It runs before `ParseEvidenceBundle`, satisfying the specified early-check behavior.

## Validation

Before the source change:
- `go vet ./...`: passed.
- `go test -count=1 ./...`: passed.
- `go run . .`: 1,216 PASS, 4 FAIL; two distinct 8.7 attempts failed.

After the source change:
- `go vet ./...`: passed.
- `go test -count=1 ./...`: passed.
- `go run . .`: 1,220 PASS, 0 FAIL; all 261 scenario attempts passed.

The 5,778-, 5,779- and 6,000-byte bundles remain valid. The 6,001-byte bundle and oversized direct E1 evidence now fail with `EV.BUNDLE_SIZE`. The malformed-tag oversized bundle also fails with `EV.BUNDLE_SIZE`, consistent with §6's instruction to check size before reading the tag. The 6,000-byte unknown-kind case continues to fail with `EV.KIND`. The oversized evidence remains usable through the self-escrow challenge scenario, as specified.

## Specification/vector discrepancies

I found no disagreement or ambiguity between ES8.md §6 and the revision 8.7 scenarios in VECTORS.md. No vector was changed or worked around.
