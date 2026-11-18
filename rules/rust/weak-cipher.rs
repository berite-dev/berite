// Test cases for berite.rust.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
use openssl::symm::{encrypt, Cipher};

fn legacy_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    // ruleid: berite.rust.weak-cipher
    encrypt(Cipher::des_ede3_cbc(), key, Some(iv), data).unwrap()
}

fn ecb(key: &[u8], data: &[u8]) -> Vec<u8> {
    // ruleid: berite.rust.weak-cipher
    let c = Cipher::aes_128_ecb();
    // ruleid: berite.rust.weak-cipher
    let e = ecb::Encryptor::<aes::Aes128>::new(key.into());
    // ok: berite.rust.weak-cipher
    let c = Cipher::aes_256_gcm();
    Vec::new()
}

fn rc4(key: &[u8]) {
    // ruleid: berite.rust.weak-cipher
    let mut c = Rc4::new(key.into());
    // ok: berite.rust.weak-cipher
    let aead = Aes256Gcm::new_from_slice(key).unwrap();
}
