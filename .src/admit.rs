//! The inward side of a mechanism, as a far end steps it: a far end logging
//! a client in by SASL (RFC 4422), or checking a request signed in its HTTP
//! `Authorization`, asks, and never answers for itself (ADR-0019 clause 2,
//! amendment 2026-12-04).
//!
//! A far end that logs a client in — Kafka's `SaslAuthenticate` — or takes
//! a signed request — an AWS or Azure service's — is handed an [`Admit`],
//! built where the mechanisms are linked, and steps each client's exchange
//! through it, keeping only its framing; a signed request is one step, its
//! challenge the request as `net::http::signing` writes it. The mechanism's
//! module runs the steps that come before a claim ([`Inward`]): SCRAM's
//! server-first-message, say. What the client finally presents is not
//! admitted there: it is a [`Claim::Presented`], a claim carrying the
//! mechanism's proof, as a handshake's verified proof is one
//! ([`crate::Handshake`]), and [`Gated`] hands it to the inward chain every
//! arrival passes — identify, authenticate, authorize ([`Gates`]) — so the
//! Party is resolved and authorized as for every arrival. Only a claim the
//! chain passed is [`Answer::Admitted`], with what the mechanism sends last:
//! SCRAM's server-final-message, which proves the node knew the verifier.
//!
//! Each exchange is opened with what the far end knows as it opens
//! ([`Opening`]): the [`Channel`] it is on, the same fact a presentation is
//! told, and what a protocol settles before the mechanism speaks — the user
//! MySQL's handshake response or IBM MQ's MQCSP names, the scramble MySQL's
//! greeting issued. SASL opens with the channel alone.
//!
//! The words of a refusal are the far end's to send back and a log's to
//! keep; a step never prints what it carries.

use std::fmt;
use std::sync::Arc;

use context::Verified;
use identify::Presented;

use crate::present::Channel;
use crate::{AuthenticateError, Authenticator};

/// What a far end that logs a client in is handed: the mechanisms it
/// offers, each client's exchange stepped through them and the gates. A
/// trait takes no `#[non_exhaustive]`: what it gains later comes with a
/// default, so no implementation breaks.
pub trait Admit: Send + Sync {
    /// The mechanisms offered, as the protocol names them, in the order a
    /// far end lists them.
    fn mechanisms(&self) -> Vec<String>;

    /// A new exchange of `mechanism` for one client, opened as `opening`
    /// says, where it is offered; `None` where it is not.
    fn exchange(&self, mechanism: &str, opening: &Opening<'_>) -> Option<Box<dyn Admitting>>;
}

/// What a far end knows as it opens an exchange, built by the far end.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub struct Opening<'a> {
    /// What protects the connection, as a presentation is told it.
    pub channel: Channel,
    /// The user the protocol named before the mechanism spoke: MySQL's
    /// handshake response's, IBM MQ's MQCSP's; `None` for SASL.
    pub user: Option<&'a str>,
    /// The nonce the protocol issued before the user was known: MySQL's
    /// greeting scramble; `None` for SASL.
    pub nonce: Option<&'a [u8]>,
}

impl<'a> Opening<'a> {
    /// On `channel`, nothing settled before the mechanism speaks: SASL's.
    #[must_use]
    pub const fn on(channel: Channel) -> Self {
        Self {
            channel,
            user: None,
            nonce: None,
        }
    }

    /// With `user`, which the protocol named before the mechanism spoke.
    #[must_use]
    pub const fn for_user(mut self, user: &'a str) -> Self {
        self.user = Some(user);
        self
    }

    /// With `nonce`, which the protocol issued before the user was known.
    #[must_use]
    pub const fn with_nonce(mut self, nonce: &'a [u8]) -> Self {
        self.nonce = Some(nonce);
        self
    }
}

/// The channel and the user; a nonce by its length alone.
impl fmt::Debug for Opening<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opening")
            .field("channel", &self.channel)
            .field("user", &self.user)
            .field("nonce", &self.nonce.map(<[u8]>::len))
            .finish()
    }
}

/// One client's exchange of one mechanism, a response at a time.
pub trait Admitting: Send {
    /// What the far end answers the client's next `response`.
    fn step(&mut self, response: &[u8]) -> Answer;
}

/// What a far end answers a client's response with.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// More is asked: the challenge goes back, and the client answers it.
    Challenge(Vec<u8>),
    /// The inward chain passed the client's claim: the user it proved, and
    /// what goes back last, empty for a mechanism that sends nothing.
    Admitted {
        /// Who the client proved to be.
        user: String,
        /// The far end's last message.
        last: Vec<u8>,
    },
    /// The client is refused, saying why in words a log may keep.
    Refused(String),
}

/// An answer printed without its bytes: a challenge or a last message may
/// carry what the exchange proves with.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Challenge(bytes) => write!(f, "Challenge({} bytes)", bytes.len()),
            Self::Admitted { user, .. } => write!(f, "Admitted({user})"),
            Self::Refused(why) => write!(f, "Refused({why})"),
        }
    }
}

/// The inward side of one mechanism, in its module: the exchanges it opens
/// for the names the protocol knows it by.
pub trait Inward: Send + Sync {
    /// The names it is offered under: `SCRAM-SHA-256`, `PLAIN`.
    fn names(&self) -> &'static [&'static str];

    /// A new exchange under `name`, where it is one of [`Inward::names`],
    /// opened as `opening` says. A claim names the user `opening` carried,
    /// where it carried one.
    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>>;
}

/// One client's exchange in the mechanism's module, up to its claim.
pub trait Claiming: Send {
    /// What the client's next `response` asks for: a challenge, or the
    /// claim it makes.
    ///
    /// # Errors
    ///
    /// In words, where the response does not read or asks for what the
    /// mechanism does not offer.
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError>;

    /// What goes back once the inward chain passed the claim; empty, as by
    /// default, for a mechanism that sends nothing last.
    fn last(&mut self) -> Vec<u8> {
        Vec::new()
    }
}

/// What a client's response comes to in the mechanism's module.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Claim {
    /// More is asked of the client.
    Challenge(Vec<u8>),
    /// The client's claim, carrying the mechanism's proof, for the gates.
    Presented(Presented),
}

/// A claim printed by its mechanism and value alone.
impl fmt::Debug for Claim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Challenge(bytes) => write!(f, "Challenge({} bytes)", bytes.len()),
            Self::Presented(claim) => {
                write!(f, "Presented({} '{}')", claim.mechanism.name(), claim.value)
            }
        }
    }
}

/// The inward chain every arrival passes, built where the gates are
/// linked: identify, authenticate, authorize.
pub trait Gates: Send + Sync {
    /// Whether `claim` is proven and its Party may connect: `Ok`, or the
    /// refusal in words.
    ///
    /// # Errors
    ///
    /// Where a gate refuses the claim, saying which and why.
    fn pass(&self, claim: &Presented) -> Result<(), String>;
}

/// The gates of a far end that stands alone, its mechanisms'
/// authenticators and no Party behind them: a claim passes where the
/// authenticator of its mechanism proves it. What a mechanism's own tests
/// and the System Tests' far ends hand [`Gated`], written once; a node
/// hands its inward chain. An authenticator is shared where its
/// mechanism's inward side keeps state with it, as SCRAM's does.
#[derive(Clone)]
pub struct Proving(pub Vec<Arc<dyn Authenticator>>);

impl fmt::Debug for Proving {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mechanisms: Vec<String> = self
            .0
            .iter()
            .map(|authenticator| authenticator.mechanism().name().to_string())
            .collect();
        f.debug_tuple("Proving").field(&mechanisms).finish()
    }
}

impl Gates for Proving {
    /// The words of the authenticator's own refusal pass on as they are: a
    /// far end may answer a code they open with, Service Bus's.
    fn pass(&self, claim: &Presented) -> Result<(), String> {
        let refused = |why: &str| {
            format!(
                "the {} gate does not prove '{}': {why}",
                claim.mechanism.name(),
                claim.value
            )
        };
        let authenticator = self
            .0
            .iter()
            .find(|authenticator| authenticator.mechanism() == claim.mechanism)
            .ok_or_else(|| refused("no gate here checks it"))?;
        match authenticator.verify(claim) {
            Ok(Verified::Proven) => Ok(()),
            Ok(verdict) => Err(refused(&format!("{verdict:?}"))),
            Err(failure) => Err(failure.message),
        }
    }
}

/// The mechanisms' inward sides behind the gates: the one [`Admit`] a
/// build hands its far ends.
#[derive(Clone)]
pub struct Gated {
    inward: Vec<Arc<dyn Inward>>,
    gates: Arc<dyn Gates>,
}

impl Gated {
    /// `inward`, each claim passed through `gates`; the first of a name
    /// the one opened.
    #[must_use]
    pub fn new(inward: Vec<Arc<dyn Inward>>, gates: Arc<dyn Gates>) -> Self {
        Self { inward, gates }
    }
}

impl fmt::Debug for Gated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Gated").field(&self.mechanisms()).finish()
    }
}

impl Admit for Gated {
    fn mechanisms(&self) -> Vec<String> {
        let mut names: Vec<&'static str> = Vec::new();
        for name in self
            .inward
            .iter()
            .flat_map(|inward| inward.names().iter().copied())
        {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names.into_iter().map(str::to_string).collect()
    }

    fn exchange(&self, mechanism: &str, opening: &Opening<'_>) -> Option<Box<dyn Admitting>> {
        let claiming = self
            .inward
            .iter()
            .find(|inward| inward.names().contains(&mechanism))?
            .open(mechanism, opening)?;
        Some(Box::new(Passing {
            claiming,
            gates: Arc::clone(&self.gates),
        }))
    }
}

/// One exchange, its claim passed through the gates.
struct Passing {
    claiming: Box<dyn Claiming>,
    gates: Arc<dyn Gates>,
}

impl Admitting for Passing {
    fn step(&mut self, response: &[u8]) -> Answer {
        match self.claiming.step(response) {
            Ok(Claim::Challenge(challenge)) => Answer::Challenge(challenge),
            Ok(Claim::Presented(claim)) => match self.gates.pass(&claim) {
                Ok(()) => Answer::Admitted {
                    user: claim.value,
                    last: self.claiming.last(),
                },
                Err(why) => Answer::Refused(why),
            },
            Err(failure) => Answer::Refused(failure.message),
        }
    }
}

#[cfg(test)]
mod tests;
