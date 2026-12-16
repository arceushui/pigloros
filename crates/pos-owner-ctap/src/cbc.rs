use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, Key, KeyInit};
use aes::{Aes256, Block};

pub type CbcBlock = [u8; 16];

fn xor(block: &mut CbcBlock, with: &CbcBlock) {
    block
        .iter_mut()
        .zip(with)
        .for_each(|(byte, other)| *byte ^= other);
}

pub fn encrypt(key: &[u8; 32], iv: &CbcBlock, blocks: &mut [CbcBlock]) {
    let cipher = Aes256::new(Key::<Aes256>::cast_from_core(key));
    let mut chain = *iv;
    for block in blocks {
        xor(block, &chain);
        cipher.encrypt_block(Block::cast_from_core_mut(block));
        chain = *block;
    }
}

pub fn decrypt(key: &[u8; 32], iv: &CbcBlock, blocks: &mut [CbcBlock]) {
    let cipher = Aes256::new(Key::<Aes256>::cast_from_core(key));
    let mut chain = *iv;
    for block in blocks {
        let ciphertext = *block;
        cipher.decrypt_block(Block::cast_from_core_mut(block));
        xor(block, &chain);
        chain = ciphertext;
    }
}

#[cfg(test)]
mod tests;
