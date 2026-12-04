//! The credential store the password-shaped verifiers share.
//!
//! ADR-0050 section 6: `password`, `basic`, `digest` and `scram` verify
//! against one store, and the store is the capability's so that none of them
//! depends on another (ADR-0044). One entry per username and hash, and what
//! the entry holds is a SCRAM verifier as RFC 7677 and PostgreSQL keep it —
//! the salt, the iteration count, the `StoredKey` and the `ServerKey` — and
//! never the password or the salted password. A password is checked by
//! deriving the salted password with PBKDF2-HMAC-SHA256, taking the
//! `ClientKey` from it and comparing `H(ClientKey)` with the `StoredKey` in
//! constant time; a SCRAM exchange is served from the same two keys. Whoever
//! reads the store can therefore verify nobody and impersonate nobody, which
//! is the property RFC 5802 section 9 asks of a server's storage.
//!
//! **One hash a verifier, SHA-256 the password's.** A user is enrolled
//! under SHA-256, which `password` and `basic` check; one SCRAM-SHA-512
//! serves, as a Kafka broker's, is enrolled under SHA-512 beside it
//! ([`CredentialStore::insert_under`]), since a verifier of one hash proves
//! nothing of another (2026-12-03).
//!
//! Digest cannot share the verifier: RFC 7616's `HA1` is a hash of the
//! password itself, per realm and per algorithm, so the store keeps `HA1`
//! beside the verifier for the realms a user was enrolled in — as `htdigest`
//! files do — and computes the SHA-256 one itself.
//!
//! The hashes are the estate's one SHA family, HMAC and PBKDF2
//! (`codec::digest`), picked by [`Sha`]. The keys RFC 5802 section 3
//! derives from a password are derived here once ([`salted_password_under`],
//! [`client_key`], [`server_key`]), and the `scram` technology computes a
//! client's proof and checks one with them, both sides. Until 2026-12-03
//! they were SHA-256 alone. [`salted_password`] is public because a test
//! plays the client.

use codec::digest::{Sha, pbkdf2_hmac_sha256, sha256};
use codec::{constant_time, hex, random};
use std::collections::{BTreeSet, HashMap};

/// The iteration count a store derives with unless configured otherwise.
/// OWASP's 2023 figure for PBKDF2-HMAC-SHA256; a test uses far fewer.
pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// The width of a SHA-256 key and hash: a password's verifier's, and a
/// held secret's hash (`crate::secret`).
pub const KEY_LENGTH: usize = 32;

/// The width of an enrollment's salt, drawn from the operating system's
/// random source: 128 bits, as RFC 8018 section 4.1 asks at least 64.
pub const SALT_LENGTH: usize = 16;

/// The `HA1` algorithm names RFC 7616 spells, as [`CredentialStore::ha1`]
/// takes them.
pub const MD5: &str = "MD5";
pub const SHA_256: &str = "SHA-256";

/// RFC 5802's `SaltedPassword`: PBKDF2-HMAC-SHA256 of `password`, one
/// 32-byte block (`codec::digest`). Zero iterations are taken as one.
#[must_use]
pub fn salted_password(password: &[u8], salt: &[u8], iterations: u32) -> [u8; KEY_LENGTH] {
    let mut salted = [0; KEY_LENGTH];
    pbkdf2_hmac_sha256(password, salt, iterations, &mut salted);
    salted
}

/// `SaltedPassword := Hi(password, salt, i)` under `sha`: PBKDF2 under its
/// HMAC, one block of its length. Zero iterations are taken as one.
#[must_use]
pub fn salted_password_under(sha: Sha, password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut salted = vec![0; sha.length()];
    sha.pbkdf2(password, salt, iterations, &mut salted);
    salted
}

/// `ClientKey := HMAC(SaltedPassword, "Client Key")`.
#[must_use]
pub fn client_key(sha: Sha, salted: &[u8]) -> Vec<u8> {
    sha.hmac(salted, b"Client Key")
}

/// `ServerKey := HMAC(SaltedPassword, "Server Key")`.
#[must_use]
pub fn server_key(sha: Sha, salted: &[u8]) -> Vec<u8> {
    sha.hmac(salted, b"Server Key")
}

/// What the store holds for one username under one hash: RFC 5802 section
/// 3's four values.
///
/// `StoredKey = H(HMAC(SaltedPassword, "Client Key"))` and
/// `ServerKey = HMAC(SaltedPassword, "Server Key")`, where
/// `SaltedPassword = PBKDF2(password, salt, iterations)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Verifier {
    sha: Sha,
    salt: Vec<u8>,
    iterations: u32,
    stored_key: Vec<u8>,
    server_key: Vec<u8>,
}

impl Verifier {
    /// Derive a SHA-256 verifier from a password. The password is not kept.
    #[must_use]
    pub fn derive(password: &str, salt: &[u8], iterations: u32) -> Self {
        Self::derive_under(Sha::Sha256, password, salt, iterations)
    }

    /// Derive a verifier under `sha` from a password. The password is not
    /// kept.
    #[must_use]
    pub fn derive_under(sha: Sha, password: &str, salt: &[u8], iterations: u32) -> Self {
        let salted = salted_password_under(sha, password.as_bytes(), salt, iterations);
        Self {
            sha,
            salt: salt.to_vec(),
            iterations,
            stored_key: sha.digest(&client_key(sha, &salted)),
            server_key: server_key(sha, &salted),
        }
    }

    /// From the four values as configuration holds them, under `sha`.
    #[must_use]
    pub fn from_keys(
        sha: Sha,
        salt: &[u8],
        iterations: u32,
        stored_key: &[u8],
        server_key: &[u8],
    ) -> Self {
        Self {
            sha,
            salt: salt.to_vec(),
            iterations,
            stored_key: stored_key.to_vec(),
            server_key: server_key.to_vec(),
        }
    }

    /// The hash it was derived under.
    #[must_use]
    pub const fn sha(&self) -> Sha {
        self.sha
    }

    #[must_use]
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    #[must_use]
    pub fn stored_key(&self) -> &[u8] {
        &self.stored_key
    }

    #[must_use]
    pub fn server_key(&self) -> &[u8] {
        &self.server_key
    }

    /// Whether `password` is the one this was derived from, in constant time
    /// once the derivation is done.
    #[must_use]
    pub fn matches(&self, password: &str) -> bool {
        let salted =
            salted_password_under(self.sha, password.as_bytes(), &self.salt, self.iterations);
        self.proves(&client_key(self.sha, &salted))
    }

    /// Whether `client_key` — recovered from a SCRAM `ClientProof` — is the
    /// one behind the `StoredKey`.
    #[must_use]
    pub fn proves(&self, client_key: &[u8]) -> bool {
        constant_time::equal(&self.sha.digest(client_key), &self.stored_key)
    }
}

/// Salted verifiers keyed by username and hash, and `HA1` per realm for
/// Digest.
///
/// Built from configuration through [`CredentialStore::from_entries`] or
/// [`CredentialStore::insert_verifier`]; the first derives, the second takes
/// what was derived elsewhere. A store is read-only once built and can be
/// shared between threads.
#[derive(Debug)]
pub struct CredentialStore {
    iterations: u32,
    verifiers: HashMap<(String, Sha), Verifier>,
    ha1: HashMap<(String, String, String), String>,
    /// Verified against when the username is unknown, so that an unknown
    /// name costs the same time as a wrong password.
    decoy: Verifier,
}

impl Default for CredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore {
    /// An empty store deriving with [`DEFAULT_ITERATIONS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_iterations(DEFAULT_ITERATIONS)
    }

    /// An empty store deriving with `iterations`.
    #[must_use]
    pub fn with_iterations(iterations: u32) -> Self {
        Self {
            iterations,
            verifiers: HashMap::new(),
            ha1: HashMap::new(),
            decoy: Verifier::derive("", &random::array::<SALT_LENGTH>(), iterations),
        }
    }

    /// A store enrolling every `(username, password)` given, deriving with
    /// `iterations`.
    #[must_use]
    pub fn from_entries<'a>(
        iterations: u32,
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        let mut store = Self::with_iterations(iterations);
        for (username, password) in entries {
            store.insert(username, password);
        }
        store
    }

    /// The iteration count new enrollments derive with.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Enroll a password under SHA-256 and a fresh salt. A second enrollment
    /// of the same name replaces the first.
    pub fn insert(&mut self, username: &str, password: &str) {
        self.insert_under(Sha::Sha256, username, password);
    }

    /// Enroll a password under `sha` and a fresh salt: SHA-512 for a
    /// SCRAM-SHA-512 exchange, beside the SHA-256 one a password checks.
    pub fn insert_under(&mut self, sha: Sha, username: &str, password: &str) {
        let salt = random::array::<SALT_LENGTH>();
        let verifier = Verifier::derive_under(sha, password, &salt, self.iterations);
        self.insert_verifier(username, verifier);
    }

    /// Enroll a verifier derived elsewhere, under its hash.
    pub fn insert_verifier(&mut self, username: &str, verifier: Verifier) {
        self.verifiers
            .insert((username.to_string(), verifier.sha()), verifier);
    }

    /// The SHA-256 verifier enrolled under `username`.
    #[must_use]
    pub fn verifier(&self, username: &str) -> Option<&Verifier> {
        self.verifier_under(Sha::Sha256, username)
    }

    /// The verifier enrolled under `username` and `sha`, for a SCRAM
    /// exchange of that hash.
    #[must_use]
    pub fn verifier_under(&self, sha: Sha, username: &str) -> Option<&Verifier> {
        self.verifiers.get(&(username.to_string(), sha))
    }

    /// Whether `username` is enrolled under any hash.
    #[must_use]
    pub fn contains(&self, username: &str) -> bool {
        self.verifiers
            .keys()
            .any(|(enrolled, _)| enrolled == username)
    }

    /// The usernames enrolled, each once, in order.
    pub fn usernames(&self) -> impl Iterator<Item = &str> {
        let names: BTreeSet<&str> = self
            .verifiers
            .keys()
            .map(|(name, _)| name.as_str())
            .collect();
        names.into_iter()
    }

    /// Whether `password` is the one enrolled under `username`, by its
    /// SHA-256 verifier.
    ///
    /// Takes the same time for an unknown name as for a wrong password, so
    /// the store does not say which names it knows.
    #[must_use]
    pub fn verify(&self, username: &str, password: &str) -> bool {
        match self.verifier(username) {
            Some(verifier) => verifier.matches(password),
            None => {
                let _ = self.decoy.matches(password);
                false
            }
        }
    }

    /// Keep an `HA1` an operator computed elsewhere — an `htdigest` line —
    /// as lower-case hexadecimal, for `realm` and `algorithm` ([`MD5`] or
    /// [`SHA_256`]).
    pub fn insert_ha1(&mut self, username: &str, realm: &str, algorithm: &str, ha1: &str) {
        self.ha1.insert(
            (
                username.to_string(),
                realm.to_string(),
                algorithm.to_string(),
            ),
            ha1.to_ascii_lowercase(),
        );
    }

    /// Compute and keep the SHA-256 `HA1` for `realm`:
    /// `SHA-256(username:realm:password)`. The MD5 one is the `digest`
    /// verifier's to compute, since MD5 is not this capability's dependency.
    pub fn insert_sha256_ha1(&mut self, username: &str, realm: &str, password: &str) {
        let ha1 = hex::encode(&sha256(format!("{username}:{realm}:{password}").as_bytes()));
        self.insert_ha1(username, realm, SHA_256, &ha1);
    }

    /// The `HA1` kept for `username` in `realm` under `algorithm`.
    #[must_use]
    pub fn ha1(&self, username: &str, realm: &str, algorithm: &str) -> Option<&str> {
        self.ha1
            .get(&(
                username.to_string(),
                realm.to_string(),
                algorithm.to_string(),
            ))
            .map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::digest::hmac_sha256;

    const ITERATIONS: u32 = 4096;

    #[test]
    fn the_derivation_is_pbkdf2_hmac_sha256_by_the_published_vector() {
        // The widely reproduced vector for ("password", "salt", 4096).
        let derived = salted_password(b"password", b"salt", 4096);
        assert_eq!(
            hex::encode(&derived),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        assert_eq!(
            hex::encode(&salted_password(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            salted_password_under(Sha::Sha256, b"password", b"salt", 4096),
            derived
        );
    }

    #[test]
    fn the_right_password_verifies_and_a_wrong_one_does_not() {
        let store = CredentialStore::from_entries(ITERATIONS, [("alice", "pencil")]);
        assert!(store.verify("alice", "pencil"));
        assert!(!store.verify("alice", "pencil "));
        assert!(!store.verify("alice", ""));
    }

    #[test]
    fn an_unknown_name_is_refused_without_saying_it_is_unknown() {
        let store = CredentialStore::from_entries(ITERATIONS, [("alice", "pencil")]);
        assert!(!store.verify("bob", "pencil"));
        assert!(!store.contains("bob"));
        assert_eq!(store.usernames().collect::<Vec<_>>(), ["alice"]);
    }

    #[test]
    fn the_password_and_the_salted_password_are_not_kept() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert("alice", "pencil");
        let verifier = store.verifier("alice").expect("enrolled");
        let printed = format!("{verifier:?}");
        assert!(!printed.contains("pencil"));
        let salted = salted_password(b"pencil", verifier.salt(), ITERATIONS);
        assert_ne!(verifier.stored_key(), &salted);
        assert_ne!(verifier.server_key(), &salted);
        // What is kept is what RFC 5802 says: H(ClientKey) and ServerKey.
        assert_eq!(
            verifier.stored_key(),
            &sha256(&hmac_sha256(&salted, b"Client Key"))
        );
        assert_eq!(verifier.server_key(), &hmac_sha256(&salted, b"Server Key"));
    }

    #[test]
    fn two_enrollments_of_one_password_take_two_salts() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert("alice", "pencil");
        store.insert("carol", "pencil");
        let alice = store.verifier("alice").expect("enrolled");
        let carol = store.verifier("carol").expect("enrolled");
        assert_ne!(alice.salt(), carol.salt());
        assert_ne!(alice.stored_key(), carol.stored_key());
    }

    #[test]
    fn a_verifier_from_configuration_verifies_as_a_derived_one_does() {
        let derived = Verifier::derive("pencil", b"0123456789abcdef", ITERATIONS);
        let configured = Verifier::from_keys(
            Sha::Sha256,
            b"0123456789abcdef",
            ITERATIONS,
            derived.stored_key(),
            derived.server_key(),
        );
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert_verifier("alice", configured);
        assert!(store.verify("alice", "pencil"));
        assert!(!store.verify("alice", "pen"));
    }

    #[test]
    fn a_sha_512_verifier_stands_beside_the_sha_256_one_a_password_checks() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert_under(Sha::Sha512, "alice", "pencil");
        assert!(!store.verify("alice", "pencil"), "no SHA-256 verifier yet");
        assert!(store.contains("alice"));
        store.insert("alice", "pencil");
        assert!(store.verify("alice", "pencil"));
        let longer = store
            .verifier_under(Sha::Sha512, "alice")
            .expect("enrolled");
        assert_eq!((longer.sha(), longer.stored_key().len()), (Sha::Sha512, 64));
        assert!(longer.matches("pencil") && !longer.matches("pen"));
        assert_eq!(store.usernames().collect::<Vec<_>>(), ["alice"]);
    }

    #[test]
    fn a_client_key_proves_the_stored_key_it_hashes_to() {
        let verifier = Verifier::derive("pencil", b"salt", ITERATIONS);
        let salted = salted_password(b"pencil", b"salt", ITERATIONS);
        assert!(verifier.proves(&hmac_sha256(&salted, b"Client Key")));
        assert!(!verifier.proves(&hmac_sha256(&salted, b"Server Key")));
        assert_eq!(
            client_key(Sha::Sha256, &salted),
            hmac_sha256(&salted, b"Client Key")
        );
        assert_eq!(
            server_key(Sha::Sha256, &salted),
            hmac_sha256(&salted, b"Server Key")
        );
    }

    #[test]
    fn ha1_is_kept_per_realm_and_per_algorithm() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert_sha256_ha1("alice", "xmip", "pencil");
        store.insert_ha1("alice", "xmip", MD5, "0A1B2C");
        assert_eq!(
            store.ha1("alice", "xmip", SHA_256),
            Some(hex::encode(&sha256(b"alice:xmip:pencil")).as_str())
        );
        assert_eq!(store.ha1("alice", "xmip", MD5), Some("0a1b2c"));
        assert_eq!(store.ha1("alice", "other", SHA_256), None);
        assert_eq!(store.ha1("bob", "xmip", SHA_256), None);
    }
}
