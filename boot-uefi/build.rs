use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=SILICA_BOOT_KEYS");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("boot.keys");
    let keys = match env::var_os("SILICA_BOOT_KEYS") {
        Some(path) => {
            println!("cargo:rerun-if-changed={}", PathBuf::from(&path).display());
            fs::read(&path).unwrap_or_else(|e| panic!("SILICA_BOOT_KEYS: {}: {e}", PathBuf::from(&path).display()))
        }
        None => Vec::new(),
    };
    fs::write(&out, keys).expect("the keys are written beside the build");
}
