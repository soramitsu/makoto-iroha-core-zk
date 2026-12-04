//! Generate public Norito envelope projection cases with the Rust model and native relation registry.
use iroha_core_zk::{
    confidential_v2::{
        CONFIDENTIAL_TRANSFER_V2_CIRCUIT_ID, CONFIDENTIAL_UNSHIELD_V2_CIRCUIT_ID,
        CONFIDENTIAL_UNSHIELD_V3_CIRCUIT_ID, confidential_tree_node_is_canonical_v2,
    },
    hash_vk_bytes,
    native_pipa_r::{
        BACKEND, CompiledVerifyingKeyV1, MAX_PROOF_BYTES, public_schema, relation, validate_key,
        validate_metadata,
    },
};
use iroha_data_model::proof::{ProofBox, VerifyingKeyBox};
use iroha_data_model::zk::{
    BackendTag, NativePipaRProofV1, OpenVerifyEnvelope, OpenVerifyEnvelopeBounds,
};
use std::io::{self, Write};

fn u32_word(out: &mut impl Write, n: usize) -> io::Result<()> {
    out.write_all(&u32::try_from(n).unwrap().to_le_bytes())
}
struct Case<'a> {
    code: usize,
    circuit: &'a str,
    backend: &'a str,
    key_backend: &'a str,
    rows: usize,
    key: &'a [u8],
    wire: Vec<u8>,
    outer_cap: usize,
    inner_cap: usize,
    proof_len: usize,
}
impl Case<'_> {
    fn emit(&self, out: &mut impl Write) -> io::Result<()> {
        let accepted = (|| {
            if self.wire.len() > self.outer_cap {
                return None;
            }
            let outer = norito::decode_canonical::<OpenVerifyEnvelope>(&self.wire).ok()?;
            outer
                .validate_with_bounds(OpenVerifyEnvelopeBounds {
                    max_proof_bytes: self.inner_cap,
                    ..Default::default()
                })
                .ok()?;
            let kind = validate_metadata(self.backend, &outer).ok()?;
            if kind.circuit_id() != self.circuit
                || outer.vk_hash != hash_vk_bytes(self.backend, self.key)
                || outer.proof_bytes.len() > MAX_PROOF_BYTES
            {
                return None;
            }
            let inner = norito::decode_canonical::<NativePipaRProofV1>(&outer.proof_bytes).ok()?;
            if inner.public_inputs.len() != self.rows
                || inner.proof.len() != self.proof_len
                || inner.proof.is_empty()
                || inner
                    .public_inputs
                    .iter()
                    .any(|v| !confidential_tree_node_is_canonical_v2(*v))
            {
                return None;
            }
            Some(inner)
        })();
        out.write_all(&[self.code as u8, self.backend.len() as u8])?;
        u32_word(out, self.key.len())?;
        out.write_all(self.backend.as_bytes())?;
        out.write_all(self.key)?;
        out.write_all(&hash_vk_bytes(self.backend, self.key))?;
        for n in [
            self.outer_cap,
            self.inner_cap,
            self.proof_len,
            self.wire.len(),
        ] {
            u32_word(out, n)?;
        }
        out.write_all(&self.wire)?;
        if let Some(inner) = &accepted {
            out.write_all(&[1, inner.public_inputs.len() as u8])?;
            for w in &inner.public_inputs {
                out.write_all(w)?;
            }
            out.write_all(&inner.proof)?;
        } else {
            out.write_all(&[0])?;
        }
        out.write_all(&[self.key_backend.len() as u8])?;
        out.write_all(self.key_backend.as_bytes())?;
        let bound = self.key.len() > 64
            && self.key_backend == self.backend
            && accepted.is_some()
            && validate_key(
                self.backend,
                self.circuit,
                &VerifyingKeyBox::new(self.key_backend.into(), self.key.to_vec()),
            )
            .is_ok();
        if bound {
            let components = norito::decode_canonical::<CompiledVerifyingKeyV1>(self.key).unwrap();
            out.write_all(&[1])?;
            for part in [components.descriptor, components.key] {
                u32_word(out, part.len())?;
                out.write_all(&part)?;
            }
        } else {
            out.write_all(&[0])?;
        }
        Ok(())
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let ids = [
        CONFIDENTIAL_TRANSFER_V2_CIRCUIT_ID,
        CONFIDENTIAL_UNSHIELD_V2_CIRCUIT_ID,
        CONFIDENTIAL_UNSHIELD_V3_CIRCUIT_ID,
        "pipa-r/pasta/kaigi-authorization-v1",
        "pipa-r/pasta/kaigi-usage-v1",
    ];
    for (code, id) in ids.into_iter().enumerate() {
        let rows = relation(BACKEND, id).unwrap().instance_rows();
        let kind = relation(BACKEND, id).unwrap();
        for backend in [BACKEND, id] {
            let key = b"sample structural key";
            let mut inputs = vec![[0; 32]; rows];
            for (i, w) in inputs.iter_mut().enumerate() {
                w[0] = i as u8;
            }
            let native = NativePipaRProofV1 {
                public_inputs: inputs,
                proof: (0u8..63).collect(),
            };
            let outer = OpenVerifyEnvelope {
                backend: BackendTag::NativePipaRPasta,
                circuit_id: id.into(),
                vk_hash: hash_vk_bytes(backend, key),
                public_inputs: public_schema(kind).to_vec(),
                proof_bytes: norito::encode_canonical(&native)?,
                aux: vec![],
            };
            for variation in 0..27 {
                let mut e = outer.clone();
                let mut n = native.clone();
                let mut name = backend;
                let mut chosen = id;
                let mut selected = code;
                let mut assumed_key: &[u8] = key;
                let mut proof_len = n.proof.len();
                match variation {
                    0 => {}
                    1 => e.backend = BackendTag::Stark,
                    2 => e.aux.push(1),
                    3 => e.public_inputs[0] ^= 1,
                    4 => e.public_inputs.clear(),
                    5 => {
                        selected = (code + 1) % ids.len();
                        chosen = ids[selected];
                    }
                    6 => name = "pipa-r/pasta/unknown",
                    7 => assumed_key = b"other key",
                    8 => e.vk_hash = [0; 32],
                    9 => e.circuit_id.push(' '),
                    10 => e.circuit_id.make_ascii_uppercase(),
                    11 => n.public_inputs[0] = [255; 32],
                    12 => {
                        n.public_inputs.pop();
                    }
                    13 => n.public_inputs.push([0; 32]),
                    14 => n.proof.clear(),
                    15 => {
                        n.proof = vec![13; 131072];
                        proof_len = n.proof.len();
                    }
                    16 => proof_len += 1,
                    17 => n.public_inputs[0][31] = 63,
                    18 => e.proof_bytes[31] ^= 1,
                    19 => e.proof_bytes.push(0),
                    20 => e.proof_bytes[6] ^= 1,
                    21..=26 => {}
                    _ => unreachable!(),
                }
                if (11..=15).contains(&variation) || variation == 17 {
                    e.proof_bytes = norito::encode_canonical(&n)?;
                }
                let mut wire = norito::encode_canonical(&e)?;
                match variation {
                    21 => {
                        wire.remove(0);
                    }
                    22 => wire.push(0),
                    23 => wire[31] ^= 1,
                    24 => wire[6] ^= 1,
                    _ => {}
                }
                let outer_cap = if variation == 25 {
                    wire.len() - 1
                } else {
                    wire.len()
                };
                let inner_cap = if variation == 26 {
                    e.proof_bytes.len() - 1
                } else {
                    e.proof_bytes.len()
                };
                Case {
                    code: selected,
                    circuit: chosen,
                    backend: name,
                    key_backend: name,
                    rows,
                    key: assumed_key,
                    wire,
                    outer_cap,
                    inner_cap,
                    proof_len,
                }
                .emit(&mut out)?;
            }
        }
    }
    if let Some(folder) = std::env::args_os().nth(1) {
        let folder = std::path::PathBuf::from(folder);
        for (code, (circuit, file)) in ids
            .into_iter()
            .zip(["transfer", "full", "change", "authorization", "usage"])
            .enumerate()
        {
            let key = std::fs::read(folder.join(format!("{file}.carrier")))?;
            let wire = std::fs::read(folder.join(format!("{file}.envelope")))?;
            let expected = std::fs::read(folder.join(format!("{file}.proof")))?;
            let inputs = std::fs::read(folder.join(format!("{file}.inputs")))?;
            let outer = norito::decode_canonical::<OpenVerifyEnvelope>(&wire)?;
            assert_eq!(outer.vk_hash, hash_vk_bytes(BACKEND, &key));
            let inner = norito::decode_canonical::<NativePipaRProofV1>(&outer.proof_bytes)?;
            assert_eq!(inner.proof, expected);
            assert_eq!(inner.public_inputs.concat(), inputs);
            let rows = relation(BACKEND, circuit).unwrap().instance_rows();
            let authentic = ProofBox::new(BACKEND.into(), wire);
            let registered = VerifyingKeyBox::new(BACKEND.into(), key.clone());
            assert!(iroha_core_zk::verify_backend(
                BACKEND,
                &authentic,
                Some(&registered)
            )?);
            for variation in 0..8 {
                let mut registry = key.clone();
                let mut envelope = outer.clone();
                let mut label = BACKEND;
                let mut key_label = BACKEND;
                match variation {
                    0 => {}
                    1 => *registry.last_mut().unwrap() ^= 1,
                    2 => {
                        *registry.last_mut().unwrap() ^= 1;
                        envelope.vk_hash = hash_vk_bytes(BACKEND, &registry);
                    }
                    3 => {
                        let other = ["transfer", "full", "change", "authorization", "usage"]
                            [(code + 1) % ids.len()];
                        registry = std::fs::read(folder.join(format!("{other}.carrier")))?;
                        envelope.vk_hash = hash_vk_bytes(BACKEND, &registry);
                    }
                    4 => key_label = circuit,
                    5 => {
                        label = circuit;
                        key_label = circuit;
                        envelope.vk_hash = hash_vk_bytes(circuit, &registry);
                    }
                    6 => {
                        let mut malformed = inner.clone();
                        malformed.public_inputs[0] = [255; 32];
                        envelope.proof_bytes = norito::encode_canonical(&malformed)?;
                    }
                    7 => {
                        let mut altered = inner.clone();
                        altered.proof[0] ^= 1;
                        envelope.proof_bytes = norito::encode_canonical(&altered)?;
                        let corrupted =
                            ProofBox::new(BACKEND.into(), norito::encode_canonical(&envelope)?);
                        assert!(!iroha_core_zk::verify_backend(
                            BACKEND,
                            &corrupted,
                            Some(&registered)
                        )?);
                    }
                    _ => unreachable!(),
                }
                let inner_cap = envelope.proof_bytes.len();
                let wire = norito::encode_canonical(&envelope)?;
                Case {
                    code,
                    circuit,
                    backend: label,
                    key_backend: key_label,
                    rows,
                    key: &registry,
                    outer_cap: wire.len(),
                    wire,
                    inner_cap,
                    proof_len: expected.len(),
                }
                .emit(&mut out)?;
            }
        }
    }
    Ok(())
}
