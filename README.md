# Iroha confidential verification components for Makoto

The Kamotsu module `confidential_tree` implements the depth-16 V3 commitment tree used by the Rust confidential ledger. It hashes leaves and parents in different RP57 Poseidon domains over Pasta Fp and includes the arity in each hash. Appending requires a canonical nonzero commitment and updates the root and occupied frontier slots in one step.

A persisted frontier carries the commitment count, slot mask, populated canonical nodes and the separately authenticated root. Recovery reconstructs the root for every nonfull tree. A full tree has consumed all 16 slots, so the caller must authenticate its saved root from ledger history or a rebuilt projection. The package also verifies fixed-depth membership paths from an original commitment and leaf index.

The conformance runner obtains prefix roots, all 16 frontier slots, malformed restoration decisions and authentication paths from the production Rust implementation. Run it against a matching build of Iroha.

```sh
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU" --iroha-core-zk-rlib "$IROHA_CORE_ZK_RLIB"
```

The complete confidential transaction verifier additionally requires proof envelope admission, descriptor and key authentication, PLONK constraint evaluation and the IPA opening decision.

Licensed under Apache-2.0.
