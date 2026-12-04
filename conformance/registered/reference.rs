//! Derive registry schema hashes and proof decisions with the production Rust verifier.
use iroha_core_zk::{
    native_pipa_r::{BACKEND, public_schema, relation},
    verify_backend,
};
use iroha_crypto::Hash;
use iroha_data_model::{
    proof::{ProofBox, VerifyingKeyBox},
    zk::{NativePipaRProofV1, OpenVerifyEnvelope},
};
use std::{fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [fixtures, out] = &args[..] else {
        return Err("expected fixtures and output".into());
    };
    for name in ["transfer", "full", "change", "authorization", "usage"] {
        let key = VerifyingKeyBox::new(
            BACKEND.into(),
            fs::read(fixtures.join(format!("{name}.carrier")))?,
        );
        let original = fs::read(fixtures.join(format!("{name}.envelope")))?;
        let proof = ProofBox::new(BACKEND.into(), original.clone());
        assert!(verify_backend(BACKEND, &proof, Some(&key))?);
        let mut env: OpenVerifyEnvelope = norito::decode_canonical(&original)?;
        let canonical = public_schema(relation(BACKEND, &env.circuit_id).ok_or("unknown circuit")?);
        assert_eq!(env.public_inputs, canonical);
        fs::write(
            out.join(format!("{name}.schema")),
            Hash::new(canonical).as_ref(),
        )?;
        fs::write(out.join(format!("{name}.circuit")), &env.circuit_id)?;
        let mut body: NativePipaRProofV1 = norito::decode_canonical(&env.proof_bytes)?;
        *body.proof.last_mut().ok_or("empty stock proof")? ^= 1;
        env.proof_bytes = norito::encode_canonical(&body)?;
        let bad = ProofBox::new(BACKEND.into(), norito::encode_canonical(&env)?);
        assert!(!verify_backend(BACKEND, &bad, Some(&key))?);
        fs::write(out.join(format!("{name}.changed")), bad.bytes)?;
    }
    Ok(())
}
