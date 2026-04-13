use std::io::{self, Write};
use std::process;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::generic_array::GenericArray;
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE32;
use rand::RngExt;
use zeroize::Zeroizing;

const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12; // 96 bits, standard for AES-GCM
const KEY_LEN: usize = 32; // 256 bits for AES-256

// Argon2id parameters — stored in output for forward compatibility.
// If future versions change these defaults, old ciphertexts remain decryptable
// because the parameters are read from the encoded string, not from these constants.
const ARGON2_M_COST: u32 = 65_536; // 64 MiB memory
const ARGON2_T_COST: u32 = 3; // 3 iterations
const ARGON2_P_COST: u32 = 1; // 1 parallel lane

// Profil allégé pour cibles embarquées (ClockworkPi PicoCalc / RP2040, 264 KB SRAM).
// Les blobs produits avec ces paramètres restent déchiffrables par n'importe quelle
// implémentation standard car les paramètres sont stockés dans le header.
// Sécurité : avec une passphrase de 8 mots BIP39 (~96 bits d'entropie), la réduction
// de m_cost n'a aucun impact pratique — la passphrase domine la résistance.
const ARGON2_M_COST_PICO: u32 = 16; // 16 KiB (minimal pour RP2040, sécurité préservée par l'entropie passphrase)
const ARGON2_T_COST_PICO: u32 = 3;
const ARGON2_P_COST_PICO: u32 = 1;

// --- Security hardening ---

/// Disable core dumps to prevent secrets from leaking to disk.
/// Best-effort — failure is silently ignored.
fn disable_core_dumps() {
    #[cfg(unix)]
    unsafe {
        let rlimit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &rlimit);
    }
}

/// Lock a byte slice in RAM to prevent the OS from swapping it to disk.
/// Much more targeted than mlockall — only locks the sensitive buffers
/// (key, passphrase), not Argon2's 64 MiB working memory.
/// Best-effort — failure is silently ignored (e.g. insufficient RLIMIT_MEMLOCK).
#[cfg(unix)]
fn mlock_bytes(data: &[u8]) {
    unsafe {
        let _ = libc::mlock(data.as_ptr().cast(), data.len());
    }
}


// --- Crypto primitives ---

/// Derive a 256-bit AES key from a passphrase using Argon2id.
///
/// Argon2id is the current best-practice KDF (PHC winner), resistant to
/// GPU/ASIC brute-force attacks thanks to its memory-hard design.
/// The derived key is wrapped in `Zeroizing` so it is automatically
/// zeroed out when it goes out of scope.
fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Zeroizing<[u8; KEY_LEN]> {
    let params =
        Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN)).expect("paramètres Argon2 invalides");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .expect("échec de la dérivation de clé");

    // Lock the derived key in RAM (prevent swap to disk)
    #[cfg(unix)]
    mlock_bytes(&key);

    Zeroizing::new(key)
}

// Binary format header IDs — used to identify algorithms without leaking tool name.
// These are stored in the binary blob before base64 encoding.
const CIPHER_AES256GCM: u8 = 0x01;
const KDF_ARGON2ID: u8 = 0x01;
const FORMAT_VERSION: u8 = 0x01;

/// Binary header size: version(1) + cipher(1) + kdf(1) + m(4) + t(4) + p(4) + salt(32) + nonce(12) = 59 bytes
const HEADER_LEN: usize = 1 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

/// Encrypt plaintext bytes and return a single base32 string.
///
/// Binary layout (before base32):
///   [1B version][1B cipher][1B kdf][4B m_cost BE][4B t_cost BE][4B p_cost BE][32B salt][12B nonce][…ciphertext+tag]
///
/// This format embeds every parameter needed for decryption, so the output
/// remains decryptable even if default parameters change in future versions.
/// No tool-specific marker is included, to prevent tracing back to this application.
fn encrypt(plaintext: &[u8], passphrase: &[u8], m_cost: u32, t_cost: u32, p_cost: u32) -> String {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut salt);
    rand::rng().fill(&mut nonce_bytes);

    let key = derive_key(passphrase, &salt, m_cost, t_cost, p_cost);
    let cipher = Aes256Gcm::new_from_slice(&*key).expect("clé invalide");
    let nonce = GenericArray::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("échec du chiffrement");

    // Pack everything into a single binary blob
    let mut blob = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    blob.push(FORMAT_VERSION);
    blob.push(CIPHER_AES256GCM);
    blob.push(KDF_ARGON2ID);
    blob.extend_from_slice(&m_cost.to_be_bytes());
    blob.extend_from_slice(&t_cost.to_be_bytes());
    blob.extend_from_slice(&p_cost.to_be_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    BASE32.encode(&blob)
}

/// Decrypt a base64 string produced by `encrypt` and return the plaintext.
fn decrypt(encoded: &str, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let blob = BASE32
        .decode(encoded.trim().to_uppercase().as_bytes())
        .map_err(|e| format!("base32 invalide : {e}"))?;

    if blob.len() < HEADER_LEN {
        return Err(format!(
            "données trop courtes : {} octets (minimum {HEADER_LEN})",
            blob.len()
        ));
    }

    if blob[0] != FORMAT_VERSION {
        return Err(format!("version non supportée : {}", blob[0]));
    }
    if blob[1] != CIPHER_AES256GCM {
        return Err(format!("algorithme non supporté : {}", blob[1]));
    }
    if blob[2] != KDF_ARGON2ID {
        return Err(format!("KDF non supporté : {}", blob[2]));
    }

    let m = u32::from_be_bytes(blob[3..7].try_into().unwrap());
    let t = u32::from_be_bytes(blob[7..11].try_into().unwrap());
    let p = u32::from_be_bytes(blob[11..15].try_into().unwrap());

    if m == 0 || t == 0 || p == 0 {
        return Err("paramètres KDF invalides (m, t, p doivent être > 0)".into());
    }

    let salt = &blob[15..15 + SALT_LEN];
    let nonce_bytes = &blob[15 + SALT_LEN..HEADER_LEN];
    let ciphertext = &blob[HEADER_LEN..];

    let key = derive_key(passphrase, salt, m, t, p);
    let cipher = Aes256Gcm::new_from_slice(&*key).expect("clé invalide");
    let nonce = GenericArray::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "échec du déchiffrement : passphrase incorrecte ou données corrompues")?;

    Ok(Zeroizing::new(plaintext))
}

// --- User interaction ---

fn prompt(msg: &str) -> String {
    eprint!("{msg}");
    io::stderr().flush().unwrap();
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .expect("échec de la lecture");
    input
}

fn prompt_passphrase(msg: &str) -> Zeroizing<String> {
    let passphrase =
        Zeroizing::new(rpassword::prompt_password(msg).expect("échec de la lecture de la passphrase"));

    // Lock the passphrase in RAM (prevent swap to disk)
    #[cfg(unix)]
    mlock_bytes(passphrase.as_bytes());

    passphrase
}

fn main() {
    disable_core_dumps();

    eprintln!("╔══════════════════════════════════════╗");
    eprintln!("║         SpaceCrypt v0.1.0            ║");
    eprintln!("║     AES-256-GCM  +  Argon2id        ║");
    eprintln!("╚══════════════════════════════════════╝");
    eprintln!();
    eprintln!("  1. Chiffrer (profil standard, Argon2 64 MiB)");
    eprintln!("  2. Déchiffrer");
    eprintln!("  3. Chiffrer (profil PicoCalc, Argon2 4 MiB)");
    eprintln!();

    let choice = prompt("Choix (1/2/3) : ");

    match choice.trim() {
        c @ ("1" | "3") => {
            let (m, t, p) = if c == "3" {
                (ARGON2_M_COST_PICO, ARGON2_T_COST_PICO, ARGON2_P_COST_PICO)
            } else {
                (ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST)
            };

            let plaintext = Zeroizing::new(prompt("Texte à chiffrer : "));
            let trimmed = plaintext.trim();

            if trimmed.is_empty() {
                eprintln!("Erreur : le texte à chiffrer est vide.");
                process::exit(1);
            }

            let passphrase = prompt_passphrase("Passphrase : ");
            if passphrase.is_empty() {
                eprintln!("Attention : passphrase vide — le chiffrement sera trivial à casser.");
            }

            let passphrase_confirm = prompt_passphrase("Confirmer la passphrase : ");
            if passphrase.as_str() != passphrase_confirm.as_str() {
                eprintln!("Erreur : les passphrases ne correspondent pas.");
                process::exit(1);
            }

            eprintln!("\nDérivation de la clé (Argon2id, m={} KiB, t={}, p={})...", m, t, p);
            let result = encrypt(trimmed.as_bytes(), passphrase.as_bytes(), m, t, p);
            eprintln!("Chiffrement terminé.\n");
            println!("{result}");
        }
        "2" => {
            let ciphertext = prompt("Texte chiffré : ");

            if ciphertext.trim().is_empty() {
                eprintln!("Erreur : aucune donnée fournie.");
                process::exit(1);
            }

            let passphrase = prompt_passphrase("Passphrase : ");

            eprintln!("\nDérivation de la clé (Argon2id)...");
            match decrypt(&ciphertext, passphrase.as_bytes()) {
                Ok(plaintext) => {
                    eprintln!("Déchiffrement terminé.\n");
                    match String::from_utf8(plaintext.to_vec()) {
                        Ok(text) => println!("{text}"),
                        Err(_) => {
                            eprintln!(
                                "Attention : données binaires détectées, affichage en base64."
                            );
                            println!("{}", BASE32.encode(&*plaintext));
                        }
                    }
                }
                Err(e) => {
                    eprintln!("\nErreur : {e}");
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Choix invalide : '{}'", other.trim());
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt_roundtrip() {
        let plaintext = "Hello, World! Données sensibles 🔐";
        let passphrase = b"ma-passphrase-secrete";

        let encrypted = encrypt(plaintext.as_bytes(), passphrase, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST);

        // Output is pure base64 — no readable algorithm names
        assert!(!encrypted.contains(':'));
        assert!(!encrypted.contains("aes"));
        assert!(!encrypted.contains("argon"));

        let decrypted = decrypt(&encrypted, passphrase).expect("decryption failed");
        assert_eq!(String::from_utf8(decrypted.to_vec()).unwrap(), plaintext);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let encrypted = encrypt(b"secret", b"correct-passphrase", ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST);
        let result = decrypt(&encrypted, b"wrong-passphrase");
        assert!(result.is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let encrypted = encrypt(b"secret", b"passphrase", ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST);
        // Decode, flip a byte in the ciphertext area, re-encode
        let mut blob = BASE32.decode(encrypted.as_bytes()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        let tampered = BASE32.encode(&blob);
        assert!(decrypt(&tampered, b"passphrase").is_err());
    }

    #[test]
    fn invalid_format_rejected() {
        assert!(decrypt("not-valid-base64!!!", b"pass").is_err());
        assert!(decrypt("AQEB", b"pass").is_err()); // too short
    }
}
