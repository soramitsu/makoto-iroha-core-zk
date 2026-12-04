# Iroha confidential verification components for Makoto

The Kamotsu module `confidential_tree` implements the depth-16 V3 commitment tree used by the Rust confidential ledger. It hashes leaves and parents in different RP57 Poseidon domains over Pasta Fp and includes the arity in each hash. Appending requires a canonical nonzero commitment and updates the root and occupied frontier slots in one step.

A persisted frontier carries the commitment count, slot mask, populated canonical nodes and the separately authenticated root. Recovery reconstructs the root for every nonfull tree. A full tree has consumed all 16 slots, so the caller must authenticate its saved root from ledger history or a rebuilt projection. The package also verifies fixed-depth membership paths from an original commitment and leaf index.

The conformance runner obtains prefix roots, all 16 frontier slots, malformed restoration decisions and authentication paths from the production Rust implementation. Run it against a matching build of Iroha.

`confidential_envelope` opens the bounded canonical Norito frames used for transfer, full unshield and unshield with change. The caller supplies the independently selected backend, relation, verifier-key hash, proof length and size limits. The module checks both frame checksums and schema identifiers, the relation metadata, the key binding and every public Pasta field element. Its result contains the original proof byte range and the public column in ledger order. The `admit` entry point also checks the independently supplied key and proof backend labels and the digest of the complete compiled verifier key for the selected relation. It opens the key frame and returns the original descriptor and processed VK ranges alongside the proof projection.

```sh
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU" --iroha-core-zk-rlib "$IROHA_CORE_ZK_RLIB"
python3 conformance/envelope/compare.py --kamotsu "$KAMOTSU" --iroha-core-zk-rlib "$IROHA_CORE_ZK_RLIB"
```

The envelope suite matched 186 Rust cases, including 30 structurally accepted envelopes and nine registered-key admissions. It uses the included public Rust proofs and verification keys for all three relations. It compares valid and altered metadata, field encodings, key substitutions, size limits and the exact original proof and key spans. Three altered proof bodies retain valid envelope structure and Rust rejects each cryptographically. Use the admitted bytes with the PLONK constraint and IPA opening verifier to decide proof validity. Optional `--stock-dir` accepts another set of `{transfer,full,change}.{carrier,envelope,proof,inputs}` exports.

Licensed under Apache-2.0.
