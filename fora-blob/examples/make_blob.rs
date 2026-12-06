//! Write the CBOR files needed to publish and retire a blob with `fdev`.
//!
//! Usage: cargo run -p fora-blob --example make_blob -- <out-dir>
//!
//! The keys are fixed seeds: this is a development helper, not a client.

use fora_blob_core::{
    board_owner_key_set_id, sha256, uploader_key_set_id, AlgId, BlobParametersV1, BlobStateV1,
    SigningKeySet, HYBRID_DEFAULT,
};
use std::fs;
use std::path::Path;

const OWNER_ALGS: &[AlgId] = &[
    AlgId::ED25519,
    AlgId::ML_DSA_65,
    AlgId::SLH_DSA_SHA2_128S,
];

/// A 1x1 transparent PNG.
const IMAGE: [u8; 67] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

fn write_cbor<T: serde::Serialize>(path: &Path, value: &T) {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).expect("serializes");
    fs::write(path, bytes).expect("write");
}

fn main() {
    let out = std::env::args().nth(1).expect("out directory");
    let out = Path::new(&out);
    fs::create_dir_all(out).expect("create dir");

    let uploader = SigningKeySet::from_seed(&[11u8; 32], HYBRID_DEFAULT).expect("uploader sk");
    let uploader_vks = uploader.verifying_keys();
    let founding_vks = SigningKeySet::from_seed(&[12u8; 32], OWNER_ALGS)
        .expect("founding sk")
        .verifying_keys();
    let current_vks = SigningKeySet::from_seed(&[13u8; 32], OWNER_ALGS)
        .expect("current sk")
        .verifying_keys();

    let parameters = BlobParametersV1::new(
        sha256(&IMAGE),
        uploader_key_set_id(&uploader_vks),
        board_owner_key_set_id(&founding_vks),
        board_owner_key_set_id(&current_vks),
    );
    let state = BlobStateV1::live(
        &parameters,
        "image/png".to_string(),
        1,
        1,
        IMAGE.to_vec(),
    )
    .sign_live(&parameters, &uploader)
    .expect("sign_live");
    let retired = state
        .retire(&parameters, uploader_vks, &uploader)
        .expect("uploader can retire");

    write_cbor(&out.join("params.cbor"), &parameters);
    write_cbor(&out.join("state.cbor"), &state);
    write_cbor(&out.join("retired.cbor"), &retired);
    println!("wrote params.cbor, state.cbor, retired.cbor in {}", out.display());
}
