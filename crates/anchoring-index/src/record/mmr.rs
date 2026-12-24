//! The contract's Merkle Mountain Range, hashed as its `MMR` library does.

use alloy_primitives::{B256, keccak256};

pub(super) fn hash_leaf(commitment: B256) -> B256 {
    keccak256([b"leaf", commitment.as_slice()].concat())
}

pub(super) fn hash_merge(left: B256, right: B256) -> B256 {
    keccak256([b"merge", left.as_slice(), right.as_slice()].concat())
}

/// The root over `peaks`, the highest first; zero when there are none.
pub(super) fn bag(peaks: &[B256]) -> B256 {
    peaks
        .iter()
        .copied()
        .reduce(|root, peak| keccak256([b"bag", root.as_slice(), peak.as_slice()].concat()))
        .unwrap_or_default()
}

/// The heights of the trees over `leaf_count` leaves, the highest first.
pub(super) fn heights(leaf_count: u64) -> impl Iterator<Item = u32> {
    (0..u64::BITS)
        .rev()
        .filter(move |height| (leaf_count >> height) & 1 == 1)
}

/// The height of the tree that leaf `index`, one of `leaf_count`, is under, and how many trees
/// are higher.
pub(super) fn tree_of(leaf_count: u64, index: u64) -> (u32, usize) {
    // Above its tree's bit the two agree: `index` counts the leaves of the higher trees too.
    let height = (leaf_count ^ index).ilog2();
    let higher = heights(leaf_count).filter(|h| *h > height).count();
    (height, higher)
}

/// The peak that `siblings`, the lowest first, lead leaf `index` to.
pub(super) fn climb(leaf: B256, index: u64, siblings: &[B256]) -> B256 {
    siblings
        .iter()
        .enumerate()
        .fold(leaf, |node, (height, sibling)| {
            if (index >> height) & 1 == 0 {
                hash_merge(node, *sibling)
            } else {
                hash_merge(*sibling, node)
            }
        })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::b256;

    use super::*;

    /// Roots the contracts repo pins in `test/MMR.t.sol`, over `bytes32(1)`, `bytes32(2)`, ….
    #[test]
    fn a_root_is_the_contracts() {
        let leaf = |n: u64| hash_leaf(B256::left_padding_from(&n.to_be_bytes()));
        let pair = hash_merge(leaf(1), leaf(2));
        assert_eq!(bag(&[]), B256::ZERO);
        assert_eq!(
            bag(&[leaf(1)]),
            b256!("0x5786039c2502cb1b5ff9a9f0b0b6957bb8b3f6489d20080f677236b2dd590dcd")
        );
        assert_eq!(
            bag(&[pair, leaf(3)]),
            b256!("0x036e11a04c28d071bc9b3961be683ff7eac4aad9234b6a21904de44b952cb3c9")
        );
        let four = hash_merge(pair, hash_merge(leaf(3), leaf(4)));
        assert_eq!(
            bag(&[four, hash_merge(leaf(5), leaf(6)), leaf(7)]),
            b256!("0x237757481f6015968d2dd6b7784aa544f822d29f6a520bfae222c79c16051c14")
        );
    }

    #[test]
    fn a_leaf_is_under_the_tree_its_index_falls_in() {
        for leaf_count in 1..200 {
            let mut index = 0;
            for (higher, height) in heights(leaf_count).enumerate() {
                for _ in 0..1u64 << height {
                    assert_eq!(tree_of(leaf_count, index), (height, higher));
                    index += 1;
                }
            }
            assert_eq!(index, leaf_count);
        }
    }
}
