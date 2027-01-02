use super::*;
#[cfg(feature = "std")]
use crate::wots::tests::randomizer_of_sum;

/// A made-up level of the tree at [`CACHED_LEVEL`], node `j` holding `j`.
#[cfg(feature = "std")]
fn made_up_level() -> Vec<Digest> {
    (0..1u32 << (LOG_LIFETIME - CACHED_LEVEL))
        .map(|j| core::array::from_fn(|k| j.to_le_bytes().get(k).copied().unwrap_or(0)))
        .collect()
}

fn unhex(hex: &str) -> Vec<u8> {
    let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

/// The known answer's leaf index.
const KNOWN_LEAF_INDEX: LeafIndex = 0xA5C3_7E19;

/// The known answer's seed, `S[i] = 37 i + 11`, and message, `m[i] = 7 i + 3`.
fn known_seed_and_message() -> (SecretKey, Message) {
    (
        core::array::from_fn(|i| (37 * i + 11) as u8),
        core::array::from_fn(|i| (7 * i + 3) as u8),
    )
}

/// The known answer: seed, message, the full key's public key and its signature at [`KNOWN_LEAF_INDEX`].
fn known_answer() -> (SecretKey, Message, LeanXmssPublicKey, LeanXmssSignature) {
    let mut lines = include_str!("../../../test-vectors/lean_xmss/known_answer.hex").lines().map(unhex);
    let pk = LeanXmssPublicKey::from_bytes(&lines.next().unwrap().try_into().unwrap());
    let signature = LeanXmssSignature::from_bytes(&lines.next().unwrap().try_into().unwrap());
    assert_eq!(signature.leaf_index, KNOWN_LEAF_INDEX);
    let (seed, message) = known_seed_and_message();
    (seed, message, pk, signature)
}

/// The digits of the signature's digest, codeword or not, and the root it folds to under them: `verify`
/// without the target-sum check.
fn root_of_any_sum(
    pp: &PublicParam,
    root: &Digest,
    message: &Message,
    signature: &LeanXmssSignature,
) -> ([u8; V], Digest) {
    let e = signature.leaf_index;
    let x = digits(&message_digest(&signature.randomizer, pp, root, e, message));
    let leaf = wots_pk(pp, e, &chain_ends(pp, e, &x, &signature.chain_values));
    (x, tree_fold(pp, e, leaf, &signature.path))
}

/// The digest binds the leaf index: a signature moved to leaf index 6, with the same randomizer and
/// message and that index's chains opened at the same codeword, does not verify, though its chains and its path
/// reach the root under that codeword.
#[cfg(feature = "std")]
#[test]
fn verify_binds_the_leaf_index() {
    let (seed, message) = ([3; SECRET_KEY_LEN], [9; MESSAGE_LEN]);
    let sk = LeanXmssExpandedSecretKey::pruned(&seed, 3).unwrap();
    let pk = sk.public_key;
    let (pp, root) = (&pk.public_param, &pk.merkle_root);
    let signed = sign(&sk, &message, 5);
    let x = codeword(&message_digest(&signed.randomizer, pp, root, 5, &message)).unwrap();
    let moved = LeanXmssSignature {
        leaf_index: 6,
        randomizer: signed.randomizer,
        chain_values: wots_open(pp, &seed, 6, &x),
        path: sk.tree.path(pp, &seed, 6),
    };
    let leaf = wots_pk(pp, 6, &chain_ends(pp, 6, &x, &moved.chain_values));
    assert_eq!(tree_fold(pp, 6, leaf, &moved.path), *root);
    assert!(verify(&pk, &message, &signed));
    assert!(!verify(&pk, &message, &moved));
}

/// The full key's known answer: the signature verifies, and the public parameter and the one-time signature are
/// the seed's.
#[cfg(feature = "std")]
#[test]
fn known_answer_verifies() {
    let (seed, message, pk, signature) = known_answer();
    assert!(verify(&pk, &message, &signature));
    let (pp, sk_prf) = key_values(&seed, &(0..=LeafIndex::MAX));
    assert_eq!(pk.public_param, pp);
    let one_time = wots_sign(&pp, &pk.merkle_root, &seed, &sk_prf, signature.leaf_index, &message).unwrap();
    assert_eq!(one_time, (signature.randomizer, signature.chain_values));
}

/// The full key over a made-up level of its tree (node `j` holding `j`, except the node on the known answer's
/// path). At the known answer's leaf index its signature is the known answer's below
/// that level, where the path's nodes are the seed's, and verifies under the root of the made-up level.
#[cfg(feature = "std")]
#[test]
fn full_tree_over_a_made_up_level() {
    let (key_seed, message, pk, signature) = known_answer();
    let (pp, e) = (&pk.public_param, signature.leaf_index);
    let mut level = made_up_level();
    let leaf = wots_leaf(
        pp,
        &pk.merkle_root,
        e,
        &message,
        &signature.randomizer,
        &signature.chain_values,
    )
    .unwrap();
    level[above(e, CACHED_LEVEL) as usize] = tree_fold(pp, e, leaf, &signature.path[..CACHED_LEVEL]);
    let cached = Some((&pk, level.as_flattened()));
    let sk = LeanXmssExpandedSecretKey::new(&key_seed, LOG_LIFETIME as u32, cached).unwrap();
    let signed = sign(&sk, &message, e);
    assert!(verify(&sk.public_key, &message, &signed));
    let below = SIG_SIZE - (LOG_LIFETIME - CACHED_LEVEL) * N;
    assert_eq!(signed.to_bytes()[..below], signature.to_bytes()[..below]);
}

/// `verify` rejects every case of `known_answer_rejects.hex`, each line a name, then a public key, a message and
/// a signature in hex. A case is the known answer with one byte changed: in each part of the signature, the leaf
/// index included, in the public key's public parameter and root, and in the message. The two `digit_sum` cases
/// are the known answer's key and path with every chain opened at the digit of a digest whose digits sum to one
/// less or one more than the target, so the target-sum check alone rejects them.
#[test]
fn known_answer_rejects() {
    let (_, message, pk, signature) = known_answer();
    let known = [&pk.to_bytes()[..], &message, &signature.to_bytes()].concat();
    let mut off_sums: Vec<usize> = Vec::new();
    let cases = include_str!("../../../test-vectors/lean_xmss/known_answer_rejects.hex");
    assert_eq!(cases.lines().count(), 11);
    for line in cases.lines() {
        let (name, hex) = line.split_once(' ').unwrap();
        let case = unhex(&hex.replace(' ', ""));
        let (case_pk, rest) = case.split_first_chunk().unwrap();
        let (case_message, case_signature) = rest.split_first_chunk().unwrap();
        let case_pk = LeanXmssPublicKey::from_bytes(case_pk);
        let case_signature = LeanXmssSignature::from_bytes(case_signature.try_into().unwrap());
        assert!(!verify(&case_pk, case_message, &case_signature), "{name}");
        if name.starts_with("digit_sum") {
            let (x, root) = root_of_any_sum(&pk.public_param, &pk.merkle_root, &message, &case_signature);
            assert_eq!((case_pk, *case_message, root), (pk, message, pk.merkle_root), "{name}");
            off_sums.push(x.iter().map(|&digit| usize::from(digit)).sum());
        } else {
            assert_eq!(case.iter().zip(&known).filter(|(a, b)| a != b).count(), 1, "{name}");
        }
    }
    assert_eq!(off_sums, [TARGET_SUM - 1, TARGET_SUM + 1]);
}

/// Reproduces `known_answer.hex` and `known_answer_rejects.hex` in memory (without mutating disk)
/// and asserts byte-for-byte identity with the committed fixtures.
#[cfg(feature = "std")]
#[test]
fn known_answer_fixtures_are_reproducible() {
    use std::fmt::Write;
    let (seed, message) = known_seed_and_message();
    let e = KNOWN_LEAF_INDEX;
    let (pp, sk_prf) = key_values(&seed, &(0..=LeafIndex::MAX));
    let mut level = made_up_level();
    let b = LOG_LIFETIME as u32;
    level[above(e, CACHED_LEVEL) as usize] = subtree(&pp, &seed, b, e)[CACHED_LEVEL][0];
    let tree = Tree::load(&pp, &seed, b, level.as_flattened()).unwrap();
    let pk = LeanXmssPublicKey {
        merkle_root: tree.root(),
        public_param: pp,
    };
    let sk = LeanXmssExpandedSecretKey {
        key_seed: seed,
        sk_prf,
        public_key: pk,
        tree,
    };
    let signature = sign(&sk, &message, e);
    assert!(verify(&pk, &message, &signature));
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    };
    let (pkb, sigb) = (pk.to_bytes(), signature.to_bytes());
    let expected_known = format!("{}\n{}\n", hex(&pkb), hex(&sigb));
    assert_eq!(
        expected_known,
        include_str!("../../../test-vectors/lean_xmss/known_answer.hex").replace("\r\n", "\n")
    );
    let mut lines = String::new();
    let mut case = |name: &str, pk: &[u8], message: &[u8], sig: &[u8]| {
        writeln!(lines, "{name} {} {} {}", hex(pk), hex(message), hex(sig)).unwrap();
    };
    let flip = |bytes: &[u8], at: usize| {
        let mut out = bytes.to_vec();
        out[at] ^= 1;
        out
    };
    let chains = LEAF_INDEX_SIZE + RANDOMIZER_LEN;
    let path = SIG_SIZE - LOG_LIFETIME * N;
    for (name, at) in [
        ("leaf_index", 0),
        ("randomizer", LEAF_INDEX_SIZE),
        ("first_chain_value", chains),
        ("last_chain_value", path - 1),
        ("first_path_node", path),
        ("last_path_node", SIG_SIZE - 1),
    ] {
        case(name, &pkb, &message, &flip(&sigb, at));
    }
    case("public_param", &flip(&pkb, 0), &message, &sigb);
    case("root", &flip(&pkb, N), &message, &sigb);
    case("message", &pkb, &flip(&message, 0), &sigb);
    for target in [TARGET_SUM - 1, TARGET_SUM + 1] {
        let (randomizer, x) = randomizer_of_sum(&pp, &pk.merkle_root, e, &message, target);
        let forged = LeanXmssSignature {
            randomizer,
            chain_values: wots_open(&pp, &seed, e, &x),
            ..signature.clone()
        };
        case(&format!("digit_sum_{target}"), &pkb, &message, &forged.to_bytes());
    }
    assert_eq!(
        lines,
        include_str!("../../../test-vectors/lean_xmss/known_answer_rejects.hex").replace("\r\n", "\n")
    );
}
