#![forbid(unsafe_code)]

//! Verifying a presented credential, and resolving it to a Party.
//!
//! ADR-0019 clause 2 orders the gates and the order does not vary by transport:
//!
//! ```text
//! identity  ->  authentication  ->  authorization
//! who is claimed    is the claim true    may this true identity do this
//! ```
//!
//! This module is the middle box. It is handed a claim that
//! `xmip-core-identify` read out of the arrival, plus what the Receive Location
//! declared it would take, and it answers with an [`AuthenticatedIdentity`] or
//! a [`Refusal`].
//!
//! The claim comes from the first gate rather than being read here.
//! Identification and authentication are separate because the estate needs them
//! separate: X12 identifies and never authenticates, and a record that cannot
//! tell a claim from a proof cannot settle a dispute.
//!
//! **The Party is the output, never the input.** An earlier signature here took
//! a `&Party` and a credential, which required knowing who the caller was
//! before checking who the caller was. Authentication verifies the presented
//! credential and *resolves it to* a Party, per ADR-0019 clause 4 — only
//! where it was proven or vouched for: a claim nothing proved names nobody
//! (ADR-0019, amendment 2026-11-11).

pub mod account;
pub mod admit;
pub mod broker;
pub mod circumstance;
pub mod claims;
pub mod clock;
pub mod conclusion;
pub mod handshake;
pub mod mechanism;
pub mod peer_credentials;
pub mod present;
pub mod replay;
pub mod secret;
pub mod store;

/// X.509 chains, for the two technologies that verify one (ADR-0033). Off
/// unless a technology turns the `x509` feature on.
#[cfg(feature = "x509")]
pub mod x509;

pub use broker::Broker;
pub use circumstance::Circumstance;
pub use conclusion::Conclusion;
pub use handshake::Handshake;
pub use peer_credentials::PeerCredentials;
pub use present::{Presenter, Presenters};

use context::{AuthenticatedIdentity, Verified};
use identify::Presented;
use std::error::Error;
use std::fmt;
use xcore::{Mechanism, PartyId, Purpose};

/// What a Receive Location declares it will take. ADR-0019 clause 1.
///
/// A **closed set**. An identity presented by a mechanism not declared here is
/// refused, and is not then attempted against the other configured mechanisms.
///
/// Trying every configured mechanism against every caller is how credential
/// stuffing across mechanisms works, and how a downgrade to the weakest
/// configured scheme works. It is also slow, in the one place in Xmip where
/// latency is paid by a caller waiting on a connection.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Acceptance {
    mechanisms: Vec<String>,
    parties: Vec<PartyId>,
}

impl Acceptance {
    /// Accepts nothing.
    ///
    /// The deliberate failure mode from ADR-0019: a Receive Location that
    /// declares no accepted mechanism accepts nothing. An unconfigured endpoint
    /// is closed, not open.
    #[must_use]
    pub fn closed() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn accepting(mut self, mechanism: &Mechanism) -> Self {
        self.mechanisms.push(mechanism.name().to_string());
        self
    }

    /// Narrow to named Parties: a verified identity that resolves to another
    /// Party, or to none, is refused (ADR-0019 clause 1: the closed set is
    /// of identities and mechanisms both). Left empty, any identity the
    /// mechanisms verify is accepted, resolved to a Party or not.
    #[must_use]
    pub fn from_party(mut self, party_id: PartyId) -> Self {
        self.parties.push(party_id);
        self
    }

    /// Whether the location takes named Parties only.
    #[must_use]
    pub fn names_parties(&self) -> bool {
        !self.parties.is_empty()
    }

    #[must_use]
    pub fn declares(&self, mechanism: &Mechanism) -> bool {
        self.mechanisms.iter().any(|name| name == mechanism.name())
    }

    #[must_use]
    pub fn permits(&self, party_id: PartyId) -> bool {
        self.parties.is_empty() || self.parties.contains(&party_id)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.mechanisms.is_empty()
    }
}

/// Why an arrival did not authenticate.
///
/// Each variant names something an operator can act on. "Authentication
/// failed" without the reason is a message that sends someone reading
/// configuration files for an afternoon.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The Receive Location declares no mechanism at all.
    LocationAcceptsNothing,
    /// Presented by a mechanism this location does not declare. Not attempted
    /// against the others — that is the rule, not an optimization.
    MechanismNotDeclared { presented: String },
    /// Declared, and nothing loaded can verify it.
    NoAuthenticator { mechanism: String },
    /// The mechanism ran and the claim did not hold.
    NotProven { mechanism: String, detail: String },
    /// Verified, and resolved to a Party this location does not take.
    PartyNotPermitted { party_id: PartyId },
    /// Verified, at a location that takes named Parties only, and resolved
    /// to no Party at all.
    NoParty { mechanism: String },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocationAcceptsNothing => {
                f.write_str("the Receive Location declares no accepted mechanism")
            }
            Self::MechanismNotDeclared { presented } => write!(
                f,
                "'{presented}' was presented and this Receive Location does not declare it"
            ),
            Self::NoAuthenticator { mechanism } => {
                write!(f, "'{mechanism}' is declared and no module implements it")
            }
            Self::NotProven { mechanism, detail } => write!(f, "'{mechanism}' refused: {detail}"),
            Self::PartyNotPermitted { party_id } => {
                write!(
                    f,
                    "resolved to {party_id}, which this location does not take"
                )
            }
            Self::NoParty { mechanism } => write!(
                f,
                "the '{mechanism}' identity resolved to no Party, and this location takes \
                 named Parties only"
            ),
        }
    }
}

impl Error for Refusal {}

xcore::declare_error!(AuthenticateError);

/// Text that is not the encoding it claims, in a credential a technology reads.
impl From<codec::CodecError> for AuthenticateError {
    fn from(error: codec::CodecError) -> Self {
        Self::new(error.message)
    }
}

/// What the first gate could not read, refused here in the same words.
impl From<identify::IdentifyError> for AuthenticateError {
    fn from(error: identify::IdentifyError) -> Self {
        Self::new(error.message)
    }
}

/// An NTLM message that is not what it says it is, in a credential a
/// technology reads.
impl From<ntlm::NtlmError> for AuthenticateError {
    fn from(error: ntlm::NtlmError) -> Self {
        Self::new(error.message)
    }
}

/// X.690 that is not what it says it is, in a credential a technology reads.
impl From<asn1::Asn1Error> for AuthenticateError {
    fn from(error: asn1::Asn1Error) -> Self {
        Self::new(error.message)
    }
}

/// A JOSE token that does not read, or a signature no key holds, in what a
/// technology verifies.
impl From<jose::JoseError> for AuthenticateError {
    fn from(error: jose::JoseError) -> Self {
        Self::new(error.message)
    }
}

/// One mechanism, implemented by one module.
///
/// `xmip-core-authenticate-mutual-tls`, `-kerberos`, `-oauth2` and the rest.
pub trait Authenticator: Send + Sync {
    fn mechanism(&self) -> Mechanism;

    /// Verify the claim. Returns what was concluded, not whether it passed —
    /// [`Verified::Claimed`] is a legitimate answer for a mechanism carrying no
    /// cryptography.
    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError>;

    /// Verify the claim and say what verifying taught: the client a ticket
    /// sealed, the scopes an authorization server answered with (ADR-0054).
    /// The gate calls this and not [`Authenticator::verify`]; a mechanism
    /// that learns nothing keeps the default, which is the verdict alone.
    ///
    /// # Errors
    ///
    /// As [`Authenticator::verify`].
    fn conclude(&self, presented: &Presented) -> Result<Conclusion, AuthenticateError> {
        self.verify(presented).map(Conclusion::of)
    }
}

/// Where a verified value is looked up.
///
/// A registry lookup, not a decision. Resolving to nothing is ordinary and
/// decides nothing by itself: a Party is a shortcut to an identity, not a
/// permission.
///
/// Answers with a [`PartyId`] and not a `Party`, which is why this gate has no
/// dependency on `xmip-core-party` — `architecture.toml` gives it `xmip-core`
/// and `xmip-core-context` and nothing else. The restriction is the design
/// rather than an accident of packaging: proving a credential and knowing whose
/// it is are different questions, and a gate that could read a Party's
/// associations would eventually decide something with them.
pub trait PartyRegistry: Send + Sync {
    /// Which Party a verified value belongs to, if any.
    fn resolve(&self, mechanism: &str, purpose: Purpose, value: &str) -> Option<PartyId>;
}

/// Run the authentication gate.
///
/// The order matters and is the clause-1 rule made executable: the declared set
/// is consulted *before* any authenticator runs, so an undeclared mechanism
/// never reaches verification and cannot be used to probe which mechanisms
/// exist.
///
/// # Errors
///
/// Returns the [`Refusal`] that stopped it, naming what an operator would need
/// to change.
pub fn authenticate(
    acceptance: &Acceptance,
    authenticators: &[&dyn Authenticator],
    registry: &dyn PartyRegistry,
    presented: &Presented,
) -> Result<AuthenticatedIdentity, Refusal> {
    if acceptance.is_closed() {
        return Err(Refusal::LocationAcceptsNothing);
    }

    if !acceptance.declares(&presented.mechanism) {
        return Err(Refusal::MechanismNotDeclared {
            presented: presented.mechanism.name().to_string(),
        });
    }

    let authenticator = authenticators
        .iter()
        .find(|candidate| candidate.mechanism().name() == presented.mechanism.name())
        .ok_or_else(|| Refusal::NoAuthenticator {
            mechanism: presented.mechanism.name().to_string(),
        })?;

    let Conclusion {
        verified,
        learned,
        proven,
    } = authenticator
        .conclude(presented)
        .map_err(|failure| Refusal::NotProven {
            mechanism: presented.mechanism.name().to_string(),
            detail: failure.message,
        })?;

    if verified == Verified::Refused {
        return Err(Refusal::NotProven {
            mechanism: presented.mechanism.name().to_string(),
            detail: "the claim did not hold".to_string(),
        });
    }

    // Who the proof proved, where the mechanism says: a ticket's client,
    // never the service the claim could name. That is the identity, and
    // the Party is resolved by it.
    let value = proven.as_deref().unwrap_or(&presented.value);
    let mut identity = AuthenticatedIdentity::new(
        presented.mechanism.clone(),
        value,
        presented.established,
        verified,
    );

    // What verifying taught is the mechanism's own word and takes the place
    // of a presented pair of the same name: a claimed `principal.user` does
    // not stand beside a verified one.
    let claimed = presented
        .evidence
        .iter()
        .filter(|(name, _)| learned.iter().all(|(taught, _)| taught != name));

    for (name, value) in claimed.chain(&learned) {
        identity = identity.with_evidence(name, value);
    }

    // The lookup happens after verification, never before. Resolving first
    // would leak which values are known to an unauthenticated caller. And
    // only what the sender proved, or a party Xmip proved vouches for, names
    // a Party: a claim nothing proved is a name anyone can write, so it
    // resolves to none (ADR-0019, amendment 2026-11-11).
    let resolved = verified
        .names_a_party()
        .then(|| registry.resolve(presented.mechanism.name(), Purpose::Receive, value))
        .flatten();
    match resolved {
        Some(party_id) if !acceptance.permits(party_id) => {
            return Err(Refusal::PartyNotPermitted { party_id });
        }
        Some(party_id) => identity = identity.resolving_to(party_id),
        None if acceptance.names_parties() => {
            return Err(Refusal::NoParty {
                mechanism: presented.mechanism.name().to_string(),
            });
        }
        None => {}
    }

    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mechanism;
    use xcore::mechanism::stand_in;

    struct Always(Mechanism, Verified);

    impl Authenticator for Always {
        fn mechanism(&self) -> Mechanism {
            self.0.clone()
        }

        fn verify(&self, _presented: &Presented) -> Result<Verified, AuthenticateError> {
            Ok(self.1)
        }
    }

    struct Registry(Vec<(PartyId, &'static str, Purpose, &'static str)>);

    impl PartyRegistry for Registry {
        fn resolve(&self, mechanism: &str, purpose: Purpose, value: &str) -> Option<PartyId> {
            self.0
                .iter()
                .find(|(_, m, p, v)| *m == mechanism && *p == purpose && *v == value)
                .map(|(party_id, _, _, _)| *party_id)
        }
    }

    fn registry() -> Registry {
        Registry(vec![(
            PartyId::new(1),
            "mutual-tls",
            Purpose::Receive,
            "CN=party-x.example",
        )])
    }

    /// Proves, and learns the client by proving, as a ticket does.
    struct Learns;

    impl Authenticator for Learns {
        fn mechanism(&self) -> Mechanism {
            mechanism::kerberos()
        }

        fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
            self.conclude(presented)
                .map(|conclusion| conclusion.verified)
        }

        fn conclude(&self, _presented: &Presented) -> Result<Conclusion, AuthenticateError> {
            Ok(Conclusion::proven()
                .learning("principal.user", "jane@corp.example")
                .proving("jane@CORP.EXAMPLE"))
        }
    }

    #[test]
    fn the_party_is_resolved_by_who_the_proof_proved_and_not_by_the_service_claimed() {
        // A ticket's claim can name only the service; a Party registered
        // for the service must not be what every client of it resolves to.
        let registry = Registry(vec![
            (
                PartyId::new(7),
                "kerberos",
                Purpose::Receive,
                "HTTP/xmip.example",
            ),
            (
                PartyId::new(8),
                "kerberos",
                Purpose::Receive,
                "jane@CORP.EXAMPLE",
            ),
        ]);

        let identity = authenticate(
            &Acceptance::closed().accepting(&mechanism::kerberos()),
            &[&Learns],
            &registry,
            &Presented::passed(mechanism::kerberos(), "HTTP/xmip.example"),
        )
        .expect("accepted");

        assert_eq!(identity.value, "jane@CORP.EXAMPLE");
        assert_eq!(identity.party_id, Some(PartyId::new(8)));
    }

    #[test]
    fn what_verifying_taught_is_on_the_identity_in_place_of_what_was_claimed() {
        let presented = Presented::passed(mechanism::kerberos(), "HTTP/xmip.example")
            .with_evidence("principal.user", "mallory@corp.example")
            .with_evidence("principal.service", "HTTP/xmip.example");

        let identity = authenticate(
            &Acceptance::closed().accepting(&mechanism::kerberos()),
            &[&Learns],
            &registry(),
            &presented,
        )
        .expect("accepted");

        let users: Vec<&str> = identity
            .evidence
            .iter()
            .filter(|(name, _)| name == "principal.user")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(users, ["jane@corp.example"]);
        assert!(
            identity
                .evidence
                .iter()
                .any(|(name, _)| name == "principal.service")
        );
    }

    fn tls_proves() -> Always {
        Always(mechanism::mutual_tls(), Verified::Proven)
    }

    #[test]
    fn a_verified_credential_resolves_to_a_party() {
        let identity = authenticate(
            &Acceptance::closed().accepting(&mechanism::mutual_tls()),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::mutual_tls(), "CN=party-x.example"),
        )
        .expect("accepted");

        assert_eq!(identity.party_id, Some(PartyId::new(1)));
        assert_eq!(identity.verified, Verified::Proven);
    }

    #[test]
    fn an_undeclared_mechanism_is_never_attempted_against_the_declared_ones() {
        // The clause-1 rule. An api-key arrival at a mutual-tls location is
        // refused outright — not tried against mutual-tls, and not tried at
        // all. This is what stops a downgrade to the weakest configured scheme.
        let refusal = authenticate(
            &Acceptance::closed().accepting(&mechanism::mutual_tls()),
            &[
                &tls_proves(),
                &Always(mechanism::api_key(), Verified::Proven),
            ],
            &registry(),
            &Presented::passed(mechanism::api_key(), "k-123"),
        )
        .expect_err("refused");

        assert_eq!(
            refusal,
            Refusal::MechanismNotDeclared {
                presented: "api-key".to_string()
            }
        );
    }

    #[test]
    fn an_unconfigured_location_is_closed_rather_than_open() {
        let refusal = authenticate(
            &Acceptance::closed(),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::mutual_tls(), "CN=party-x.example"),
        )
        .expect_err("refused");

        assert_eq!(refusal, Refusal::LocationAcceptsNothing);
    }

    #[test]
    fn an_unresolved_caller_still_authenticates() {
        // A Party is a shortcut, not a permission. A verified credential the
        // registry has never seen is authenticated; whether it may do anything
        // is authorization's question.
        let identity = authenticate(
            &Acceptance::closed().accepting(&mechanism::mutual_tls()),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::mutual_tls(), "CN=stranger.example"),
        )
        .expect("accepted");

        assert_eq!(identity.verified, Verified::Proven);
        assert_eq!(identity.party_id, None);
    }

    #[test]
    fn a_party_outside_the_declared_set_is_refused_after_verification() {
        let refusal = authenticate(
            &Acceptance::closed()
                .accepting(&mechanism::mutual_tls())
                .from_party(PartyId::new(99)),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::mutual_tls(), "CN=party-x.example"),
        )
        .expect_err("refused");

        assert_eq!(
            refusal,
            Refusal::PartyNotPermitted {
                party_id: PartyId::new(1)
            }
        );
    }

    #[test]
    fn a_location_naming_its_parties_refuses_an_identity_that_resolves_to_none() {
        // ADR-0019 clause 1: the closed set is of identities as well as
        // mechanisms. The same stranger a location naming no Party takes
        // (above) is refused by one that names its Parties, after it was
        // verified and never before.
        let refusal = authenticate(
            &Acceptance::closed()
                .accepting(&mechanism::mutual_tls())
                .from_party(PartyId::new(1)),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::mutual_tls(), "CN=stranger.example"),
        )
        .expect_err("refused");

        assert_eq!(
            refusal,
            Refusal::NoParty {
                mechanism: "mutual-tls".to_string()
            }
        );
        assert!(
            refusal.to_string().contains("named Parties only"),
            "{refusal}"
        );
    }

    #[test]
    fn a_declared_mechanism_with_no_module_says_so() {
        let refusal = authenticate(
            &Acceptance::closed().accepting(&mechanism::kerberos()),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::kerberos(), "svc@CORP.EXAMPLE"),
        )
        .expect_err("refused");

        assert_eq!(
            refusal,
            Refusal::NoAuthenticator {
                mechanism: "kerberos".to_string()
            }
        );
    }

    #[test]
    fn anonymous_is_an_authenticated_outcome_and_not_a_skipped_gate() {
        // ADR-0019 clause 2. The claim is "nobody", it is verified as such, and
        // authorization then decides whether nobody may post here.
        let identity = authenticate(
            &Acceptance::closed().accepting(&stand_in::anonymous()),
            &[&Always(stand_in::anonymous(), Verified::Proven)],
            &registry(),
            &Presented::inferred(stand_in::anonymous(), ""),
        )
        .expect("accepted");

        assert_eq!(identity.verified, Verified::Proven);
    }

    #[test]
    fn a_claim_with_no_cryptography_is_recorded_as_claimed() {
        // X12 over a drop folder. It passes the gate and it does not pretend to
        // have been proven.
        let identity = authenticate(
            &Acceptance::closed().accepting(&stand_in::edi_x12_interchange()),
            &[&Always(stand_in::edi_x12_interchange(), Verified::Claimed)],
            &registry(),
            &Presented::detected(stand_in::edi_x12_interchange(), "ISA06=PARTYX"),
        )
        .expect("accepted");

        assert_eq!(identity.verified, Verified::Claimed);
    }

    #[test]
    fn a_claim_nothing_proved_resolves_to_no_party_and_a_vouched_one_does() {
        // The owner, 2026-11-10: a Party only from what the sender proved.
        // The same registered value, claimed, names nobody; a location that
        // takes named Parties only refuses it rather than letting it in.
        let isa06 = || Presented::detected(stand_in::edi_x12_interchange(), "ISA06=PARTYX");
        let registry = Registry(vec![(
            PartyId::new(5),
            "edi-x12-interchange",
            Purpose::Receive,
            "ISA06=PARTYX",
        )]);
        let accepting = || Acceptance::closed().accepting(&stand_in::edi_x12_interchange());
        let gate = |verdict, acceptance: &Acceptance| {
            authenticate(
                acceptance,
                &[&Always(stand_in::edi_x12_interchange(), verdict)],
                &registry,
                &isa06(),
            )
        };

        let claimed = gate(Verified::Claimed, &accepting()).expect("authenticated");
        assert_eq!(claimed.party_id, None);
        let named = accepting().from_party(PartyId::new(5));
        assert!(matches!(
            gate(Verified::Claimed, &named),
            Err(Refusal::NoParty { .. })
        ));
        for verdict in [Verified::Vouched, Verified::Proven] {
            let resolved = gate(verdict, &named).expect("authenticated");
            assert_eq!(resolved.party_id, Some(PartyId::new(5)), "{verdict:?}");
        }
    }

    #[test]
    fn evidence_from_the_transport_reaches_the_record() {
        let identity = authenticate(
            &Acceptance::closed().accepting(&mechanism::mutual_tls()),
            &[&tls_proves()],
            &registry(),
            &Presented::passed(mechanism::mutual_tls(), "CN=party-x.example")
                .with_evidence("issuer", "CN=Example CA")
                .with_evidence("source", "203.0.113.7"),
        )
        .expect("accepted");

        assert_eq!(identity.evidence.len(), 2);
    }
}
