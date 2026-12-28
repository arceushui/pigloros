//! Seals the copy of a resident key file for the systemd drill, as the running
//! holder does once it has a second place. It isn't shipped.
//!
//! `resident_drill_copy <key-file> <copy-file>` reads the file key from
//! standard input.

use std::error::Error;
use std::io::Read as _;

use pos_core::ResidentHolderV1;
use pos_crypto::resident::copy::seal_resident_copy_v1;
use pos_crypto::resident::key_file::ResidentKeyFileV1;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [key_file, copy_file] = arguments.as_slice() else {
        return Err("usage: resident_drill_copy <key-file> <copy-file>".into());
    };
    let mut file_key = Zeroizing::new([0; 32]);
    std::io::stdin().read_exact(file_key.as_mut_slice())?;
    let bytes = std::fs::read(key_file)?;
    let file = ResidentKeyFileV1::open(&bytes, &file_key, ResidentHolderV1::Gateway)?;
    std::fs::write(copy_file, seal_resident_copy_v1(&file)?)?;
    Ok(())
}
