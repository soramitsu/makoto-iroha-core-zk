# Iroha confidential verification components for Makoto

The Kamotsu module `confidential_tree` implements the depth-16 V3 commitment tree used by the Rust confidential ledger. It hashes leaves and parents in different RP57 Poseidon domains over Pasta Fp and includes the arity in each hash. Appending requires a canonical nonzero commitment and updates the root and occupied frontier slots in one step.

A persisted frontier carries the commitment count, slot mask, populated canonical nodes and the separately authenticated root. Recovery reconstructs the root for every nonfull tree. A full tree has consumed all 16 slots, so the caller must authenticate its saved root from ledger history or a rebuilt projection. The package also verifies fixed-depth membership paths from an original commitment and leaf index.

The conformance runner obtains prefix roots, all 16 frontier slots, malformed restoration decisions and authentication paths from the production Rust implementation. Run it against a matching build of Iroha.

`confidential_envelope` opens the bounded canonical Norito frames used for transfer, full unshield, unshield with change, Kaigi authorization and Kaigi usage. The caller supplies the independently selected backend, relation, verifier-key hash, proof length and size limits. The module checks both frame checksums and schema identifiers, the relation metadata, the key binding and every public Pasta field element. Its result contains the original proof byte range and the public column in ledger order. The `admit` entry point also checks the independently supplied key and proof backend labels and the digest of the complete compiled verifier key for the selected relation. It opens the key frame and returns the original descriptor and processed VK ranges alongside the proof projection.

```sh
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU" --iroha-core-zk-rlib "$IROHA_CORE_ZK_RLIB"
python3 conformance/envelope/compare.py --kamotsu "$KAMOTSU" --iroha-core-zk-rlib "$IROHA_CORE_ZK_RLIB"
```

The envelope suite matched 310 Rust cases, including 50 structurally accepted envelopes and 15 registered-key admissions. It uses the included public Rust proofs and verification keys for all five relations. It compares valid and altered metadata, field encodings, key substitutions, size limits and the exact original proof and key spans. Five altered proof bodies retain valid envelope structure and Rust rejects each cryptographically. Use the admitted bytes with the PLONK constraint and IPA opening verifier to decide proof validity. Optional `--stock-dir` accepts another set of `{transfer,full,change,authorization,usage}.{carrier,envelope,proof,inputs}` exports.

`confidential_verify::verify` authenticates the complete key and envelope, compares the public column byte for byte with the caller's expected statement, and verifies the original proof using the pinned Vesta degree-13 setup for the three monetary relations or the degree-12 setup for Kaigi. The caller supplies the selected relation and original key and proof backend labels independently. Decisions distinguish verified proofs, envelope or registry errors, statement mismatches, invalid parameters and proof rejection. The three retained monetary relations admit proof evidence. Monetary settlement requires its own authorized ledger instruction and policy.

`confidential_statement` constructs the ledger-order public column for retained transfer, full-unshield and change-unshield proofs. It derives asset and genesis-bound network tags, encodes absent input/output slots and preserves the complete 128-bit amount. The source comparison includes the original three stock columns and 150 additional Rust cases. [Statement interface and conformance](conformance/statement/README.md)

Licensed under Apache-2.0.

For generic `VerifyProof`, select the circuit with `confidential_envelope::relation_for` using the exact registered circuit ID. Pass the authenticated key and public-schema commitment to `confidential_verify::verify_registered`. It checks the marked schema digest and verifies the original public column embedded in the proof envelope. The caller authenticates the predecessor registry and successor receipt. The [registered-key comparison](conformance/registered/compare.py) exercises all five Rust relations, cryptographic refusals and incorrect registry metadata.
