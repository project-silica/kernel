//! The signature schemes against another implementation (OpenSSL, on the
//! host): what it signs verifies here, what is signed here verifies
//! there, and neither accepts the other's signature changed. Where the
//! host has no OpenSSL that knows a scheme the test says so and checks
//! nothing (the RFC's and the modules' own vectors are checked anyway).

/// Whether the host's OpenSSL signs with `algorithm`.
fn openssl_knows(algorithm: &str) -> bool {
    let known = std::process::Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).to_ascii_uppercase().contains(algorithm));
    if !known {
        println!("SKIPPED: no OpenSSL with {algorithm} on this host: not checked against another implementation");
    }
    known
}

#[cfg(test)]
mod mldsa_tests {
    use silica_formats::mldsa;
    use std::borrow::ToOwned;
    use std::process::Command;
    use std::vec::Vec;

    fn openssl(args: &[&str]) {
        let s = Command::new("openssl").args(args).status().unwrap();
        assert!(s.success(), "openssl {args:?}");
    }

    #[test]
    fn openssl_signatures_verify_and_changed_ones_do_not() {
        if !super::openssl_knows("ML-DSA-87") {
            return;
        }
        let dir = std::env::temp_dir().join(std::format!("mldsa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        for round in 0..6u8 {
            openssl(&["genpkey", "-algorithm", "ML-DSA-87", "-out", &p("k.pem")]);
            openssl(&["pkey", "-in", &p("k.pem"), "-pubout", "-outform", "DER", "-out", &p("pub.der")]);
            let der = std::fs::read(p("pub.der")).unwrap();
            let key: [u8; mldsa::PUBLIC_KEY] = der[der.len() - mldsa::PUBLIC_KEY..].try_into().unwrap();
            // Never empty: OpenSSL 3.5's pkeyutl cannot sign an empty file
            // ("Could not allocate 0 bytes for oneshot sign/verify buffer").
            let msg: Vec<u8> = (0..(1 + round as usize * 977)).map(|i| (i * 31 + round as usize) as u8).collect();
            std::fs::write(p("msg"), &msg).unwrap();
            let ctx = ["", "silica boot v2", "c"][round as usize % 3];
            let hexctx: std::string::String = ctx.bytes().map(|b| std::format!("{b:02x}")).collect();
            let mut args = std::vec!["pkeyutl", "-sign", "-rawin", "-inkey", "k", "-in", "m", "-out", "s"];
            let (k, m, s) = (p("k.pem"), p("msg"), p("sig"));
            (args[4], args[6], args[8]) = (&k, &m, &s);
            let opt = std::format!("hexcontext-string:{hexctx}");
            if !ctx.is_empty() {
                args.extend(["-pkeyopt", &opt]);
            }
            openssl(&args);
            let sig: [u8; mldsa::SIGNATURE] = std::fs::read(p("sig")).unwrap().try_into().unwrap();
            let (a, b) = msg.split_at(msg.len() / 3);
            assert!(mldsa::verify(&key, ctx.as_bytes(), &[a, b], &sig), "round {round}");
            assert!(!mldsa::verify(&key, b"other", &[&msg], &sig));
            assert!(!mldsa::verify(&key, ctx.as_bytes(), &[&msg, b"x"], &sig));
            // Every region of the signature and the key, one bit at a time.
            for at in (0..mldsa::SIGNATURE).step_by(61).chain(mldsa::SIGNATURE - 90..mldsa::SIGNATURE) {
                let mut bad = sig;
                bad[at] ^= 1 << (at % 8);
                assert!(!mldsa::verify(&key, ctx.as_bytes(), &[&msg], &bad), "signature byte {at} changed");
            }
            for at in (0..mldsa::PUBLIC_KEY).step_by(97) {
                let mut bad = key;
                bad[at] ^= 1 << (at % 8);
                assert!(!mldsa::verify(&bad, ctx.as_bytes(), &[&msg], &sig), "key byte {at} changed");
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod mldsa_sign_tests {
    use silica_formats::mldsa::{self, sign};
    use std::process::Command;

    #[test]
    fn what_is_signed_here_verifies_here_and_in_openssl() {
        if !super::openssl_knows("ML-DSA-87") {
            return;
        }
        let dir = std::env::temp_dir().join(std::format!("mldsa-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The empty message, here alone (OpenSSL 3.5's tool does not take one).
        let empty = sign::sign(&[1; 32], b"", &[]).unwrap();
        assert!(mldsa::verify(&sign::public_key(&[1; 32]), b"", &[b""], &empty));
        for round in 0..8u8 {
            let seed = [round.wrapping_mul(37) ^ 0x5c; 32];
            let key = sign::public_key(&seed);
            let msg: std::vec::Vec<u8> = (0..(1 + round as usize * 301)).map(|i| (i * 7) as u8).collect();
            let ctx: &[u8] = if round % 2 == 0 { b"silica boot v2" } else { b"" };
            let sig = sign::sign(&seed, ctx, &[&msg]).unwrap();
            assert_eq!(sig, sign::sign(&seed, ctx, &[&msg]).unwrap());
            assert!(mldsa::verify(&key, ctx, &[&msg], &sig), "round {round}");
            assert!(!mldsa::verify(&sign::public_key(&[9; 32]), ctx, &[&msg], &sig));
            // The same, by another implementation.
            let mut der = std::vec![
                0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0a,
                0x21, 0x00
            ];
            der.extend_from_slice(&key);
            let p = |n: &str| std::string::String::from(dir.join(n).to_str().unwrap());
            std::fs::write(p("pub.der"), &der).unwrap();
            std::fs::write(p("msg"), &msg).unwrap();
            std::fs::write(p("sig"), sig).unwrap();
            let hexctx: std::string::String = ctx.iter().map(|b| std::format!("{b:02x}")).collect();
            let (k, m, s, o) = (p("pub.der"), p("msg"), p("sig"), std::format!("hexcontext-string:{hexctx}"));
            let mut args = std::vec!["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", &k, "-in", &m, "-sigfile", &s];
            if !ctx.is_empty() {
                args.extend(["-pkeyopt", &o]);
            }
            let out = Command::new("openssl").args(&args).output().unwrap();
            assert!(out.status.success(), "round {round}: openssl: {}", std::string::String::from_utf8_lossy(&out.stderr));
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod ed25519_tests {
    use silica_formats::ed25519::{self, sign};
    use std::process::Command;
    use std::string::String;
    use std::vec::Vec;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc_8032_vectors() {
        for (seed, key, msg, sig) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ] {
            let seed: [u8; 32] = unhex(seed).try_into().unwrap();
            let key: [u8; 32] = unhex(key).try_into().unwrap();
            let (msg, sig) = (unhex(msg), <[u8; 64]>::try_from(unhex(sig)).unwrap());
            assert_eq!(sign::public_key(&seed), key);
            assert_eq!(sign::sign(&seed, &[&msg]), sig);
            assert!(ed25519::verify(&key, &[&msg], &sig));
            assert!(!ed25519::verify(&key, &[&msg, b"x"], &sig));
        }
    }

    #[test]
    fn one_form_only() {
        let seed = [0x42u8; 32];
        let key = sign::public_key(&seed);
        let sig = sign::sign(&seed, &[b"silica"]);
        // S + L: the same signature to a verifier that does not insist.
        let l = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let mut other = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let v = other[32 + i] as u16 + l[i] as u16 + carry;
            other[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert!(!ed25519::verify(&key, &[b"silica"], &other));
        for at in 0..64 {
            let mut bad = sig;
            bad[at] ^= 1 << (at % 8);
            assert!(!ed25519::verify(&key, &[b"silica"], &bad), "byte {at}");
        }
        // A key that is not a point's one encoding: y = p (0, said twice).
        let mut y = [0xffu8; 32];
        (y[0], y[31]) = (0xed, 0x7f);
        assert!(!ed25519::verify(&y, &[b"silica"], &sig));
    }

    #[test]
    fn agrees_with_openssl_both_ways() {
        if !super::openssl_knows("ED25519") {
            return;
        }
        let dir = std::env::temp_dir().join(std::format!("ed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| String::from(dir.join(n).to_str().unwrap());
        let run = |args: &[&str]| Command::new("openssl").args(args).output().unwrap().status.success();
        for round in 0..16u8 {
            let msg: Vec<u8> = (0..(1 + round as usize * 131)).map(|i| (i * 13 + 1) as u8).collect();
            std::fs::write(p("msg"), &msg).unwrap();
            // Theirs, verified here.
            assert!(run(&["genpkey", "-algorithm", "ED25519", "-out", &p("k.pem")]));
            assert!(run(&["pkey", "-in", &p("k.pem"), "-pubout", "-outform", "DER", "-out", &p("pub.der")]));
            assert!(run(&["pkeyutl", "-sign", "-rawin", "-inkey", &p("k.pem"), "-in", &p("msg"), "-out", &p("sig")]));
            let der = std::fs::read(p("pub.der")).unwrap();
            let key: [u8; 32] = der[der.len() - 32..].try_into().unwrap();
            let sig: [u8; 64] = std::fs::read(p("sig")).unwrap().try_into().unwrap();
            let (a, b) = msg.split_at(msg.len() / 2);
            assert!(ed25519::verify(&key, &[a, b], &sig), "round {round}");
            // Ours, verified there.
            let seed = [round ^ 0xa7; 32];
            let mut der = unhex("302a300506032b6570032100");
            der.extend_from_slice(&sign::public_key(&seed));
            std::fs::write(p("our.der"), der).unwrap();
            std::fs::write(p("our.sig"), sign::sign(&seed, &[a, b])).unwrap();
            assert!(
                run(&[
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-inkey",
                    &p("our.der"),
                    "-in",
                    &p("msg"),
                    "-sigfile",
                    &p("our.sig")
                ]),
                "round {round}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
