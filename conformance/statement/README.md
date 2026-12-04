# Confidential relation public statements

`confidential_statement::column` takes independently obtained public commitments, nullifiers, root, atomic public amount, asset label and 32-byte network identity. It serializes exactly eight or nine canonical Vesta scalars in the order of the selected Rust relation. The amount is a 16-byte little-endian integer before scalar encoding. An absent second note uses zero in both the commitment and nullifier slots. Full redemption has no private output. A change redemption may have zero or one private output.

The asset and network field tags use Rust's domain-separated BLAKE3 rejection sampling followed by the arity-one RP57 Poseidon hash. Asset identifiers are original UTF-8 strings without leading or trailing Unicode whitespace. This bounded interface accepts up to 1,024 bytes and 1,024 hash candidates. A caller using a canonical `AssetDefinitionId` passes its original display literal. The network input is the exact genesis consensus-header hash.

The output is suitable for comparison with independently verified proof public inputs. Wallet witness validation, authentication of the caller's ledger State, private-pool authorization and settlement each have their own protocol owner. Rust removes generic Shield, ZkTransfer and Unshield instruction wires from its first-release registry.

Run the corpus against a Rust Core ZK library built from the Iroha checkout. Each original envelope and public input is a public fixture in the adjacent envelope conformance directory.

```sh
python3 conformance/statement/compare.py \
  --kamotsu "$(command -v kamotsu)" \
  --iroha-core-zk-rlib /path/to/iroha/target/debug/deps/libiroha_core_zk-HASH.rlib
```
