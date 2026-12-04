//! Emit frontier, root and path decisions from the production confidential tree.
use iroha_core_zk::confidential_v2::{
    ConfidentialTreeFrontierV2, append_confidential_tree_frontier_v2 as append,
    compute_confidential_merkle_path_v2 as path, compute_confidential_prefix_roots_v2,
    poseidon_empty_root_v2, validate_confidential_tree_frontier_v2 as validate,
};
use std::io::{self, Write};
type Word = [u8; 32];
fn scalar(n: usize) -> Word {
    let mut b = [0; 32];
    b[..8].copy_from_slice(&(n as u64).to_le_bytes());
    b
}
fn slots(out: &mut impl Write, frontier: &ConfidentialTreeFrontierV2) -> io::Result<()> {
    for slot in frontier {
        out.write_all(&slot.unwrap_or([0; 32]))?;
    }
    Ok(())
}
fn restore(
    out: &mut impl Write,
    n: usize,
    f: &ConfidentialTreeFrontierV2,
    r: Word,
) -> io::Result<()> {
    let mask = f
        .iter()
        .enumerate()
        .fold(0u32, |m, (i, s)| m | (u32::from(s.is_some()) << i));
    out.write_all(&[2])?;
    out.write_all(&(n as u32).to_le_bytes())?;
    out.write_all(&mask.to_le_bytes())?;
    slots(out, f)?;
    out.write_all(&r)?;
    out.write_all(&[u8::from(validate(n, f, r).is_ok())])
}
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let leaves: Vec<Word> = (1..=17).map(|n| scalar(113 * n)).collect();
    let all = compute_confidential_prefix_roots_v2(&leaves).unwrap();
    let mut frontier = [None; 16];
    let mut root = poseidon_empty_root_v2();
    out.write_all(&[0])?;
    out.write_all(&root)?;
    for n in 0..leaves.len() {
        for v in [leaves[n], [0; 32], [255; 32]] {
            let current = n + usize::from(v != leaves[n]);
            let next = append(current, &frontier, root, &[v]);
            let ok = next.is_ok();
            if let Ok(next) = next {
                assert_eq!(next.current_root, all[n]);
                root = next.current_root;
                frontier = next.frontier;
            }
            out.write_all(&[1])?;
            out.write_all(&v)?;
            out.write_all(&[u8::from(ok)])?;
            out.write_all(&root)?;
            slots(&mut out, &frontier)?;
        }
        if [0, 1, 2, 3, 7, 15, 16].contains(&n) {
            restore(&mut out, n + 1, &frontier, root)?;
            let mut wrong = root;
            wrong[0] ^= 1;
            restore(&mut out, n + 1, &frontier, wrong)?;
            let mut wrong = frontier;
            wrong[(n + 1).trailing_zeros() as usize] = Some([255; 32]);
            restore(&mut out, n + 1, &wrong, root)?;
            let mut wrong = frontier;
            wrong[15] = Some([255; 32]);
            restore(&mut out, n + 1, &wrong, root)?;
        }
    }
    for index in [0, 1, 7, 15, 16] {
        let branch = path(&leaves, index).unwrap();
        assert_eq!(branch.root, root);
        for variant in 0..5 {
            let mut ns = branch.siblings.clone();
            let mut value = leaves[index];
            let mut pos = index;
            if variant == 1 {
                ns[15] = [255; 32];
            }
            if variant == 2 {
                pos ^= 1;
            }
            if variant == 3 {
                value = [0; 32];
            }
            if variant == 4 {
                pos = 65536;
            }
            out.write_all(&[3])?;
            out.write_all(&(pos as u32).to_le_bytes())?;
            out.write_all(&value)?;
            for node in ns {
                out.write_all(&node)?;
            }
            out.write_all(&root)?;
            out.write_all(&[u8::from(variant == 0)])?;
        }
    }
    let empty = [None; 16];
    restore(&mut out, 0, &empty, poseidon_empty_root_v2())?;
    restore(&mut out, 65536, &empty, root)?;
    restore(&mut out, 65536, &empty, [255; 32])?;
    restore(&mut out, 65537, &empty, root)?;
    Ok(())
}
