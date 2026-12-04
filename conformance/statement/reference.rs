//! Export V3 domain-tag outputs from the Rust confidential relation owners.
use iroha_core_zk::confidential_v2::{
    derive_confidential_asset_tag_v3, derive_confidential_network_tag_v3,
};
use iroha_crypto::{Hash, HashOf};
use iroha_data_model::{asset::AssetDefinitionId, block::BlockHeader, id::NetworkId};
use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let material = Hash::new(b"Makoto confidential public conformance");
    let id = AssetDefinitionId::from_uuid_bytes([
        1, 2, 3, 4, 5, 6, 0x47, 8, 0x89, 10, 11, 12, 13, 14, 15, 16,
    ])?
    .to_string();
    stdout.write_all(&[u8::try_from(id.len())?])?;
    stdout.write_all(id.as_bytes())?;
    stdout.write_all(material.as_ref())?;
    let mut input = io::stdin().lock();
    loop {
        let mut n = [0u8; 2];
        input.read_exact(&mut n)?;
        let n = u16::from_le_bytes(n);
        if n == u16::MAX {
            break;
        }
        let mut key = vec![0; n.into()];
        input.read_exact(&mut key)?;
        let mut raw = [0; 32];
        input.read_exact(&mut raw)?;
        let network = NetworkId::from_genesis_hash(HashOf::<BlockHeader>::from_untyped_unchecked(
            Hash::prehashed(raw),
        ));
        if let Some(tag) = std::str::from_utf8(&key)
            .ok()
            .and_then(|s| derive_confidential_asset_tag_v3(s).ok())
        {
            stdout.write_all(&[1])?;
            stdout.write_all(&tag)?;
            stdout.write_all(&derive_confidential_network_tag_v3(&network)?)?;
        } else {
            stdout.write_all(&[0])?;
        }
    }
    Ok(())
}
