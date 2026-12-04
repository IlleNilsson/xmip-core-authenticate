//! The outward side: Xmip presenting an identity it holds to the far side it
//! connects to (ADR-0019 clause 3, amendment 2026-12-04).
//!
//! Inward, an arrival passes three gates in order: identify, authenticate,
//! authorize (clause 2). Outward, Xmip only presents an identity, the one
//! clause 3 resolves for the Send Location, and the far side does its own
//! checking (the owner, 2026-12-04: *outwards we just have to present an
//! identity. It is no joke.*).
//!
//! A mechanism's both directions live in its one module,
//! `xmip-core-authenticate-<mechanism>`: the [`crate::Authenticator`] that
//! checks it inward and the [`Presenter`] that presents it outward (the
//! owner, 2026-12-04: *Each authentication should be in its module aka
//! repo*). The composition root hands each presenter in ([`Presenters`]);
//! a transport reaches one through this trait alone and keeps only its
//! framing: an HTTP `Authorization` header line, Kafka's
//! `SaslAuthenticate`, IBM MQ's MQCSP.
//!
//! A protocol carries an identity in one of a few [`Frame`]s, and a
//! presenter gives, in each:
//!
//! ```text
//! Authorization  an HTTP credential, "<scheme> <credentials>" (RFC 9110
//!                section 11.4)
//! Sasl           a SASL mechanism's messages (RFC 4422), the client's first
//!                first
//! Login          the password; the user is the identity's value, in the
//!                protocol's own fields
//! Key            a key as it is held, in a field the protocol names
//! Certificate    a client certificate chain and its key, PEM, for the TLS
//!                handshake
//! Ssh            public key user authentication (RFC 4252 section 7): the
//!                public key, then a signature over what the session asks
//! Token          a security token a protocol wraps: NTLM's messages, each
//!                answering the far side's challenge
//! Plugin         what the plugin the server names answers its challenge
//!                with: MySQL's and MariaDB's
//! ```
//!
//! Each presentation is told the [`Channel`] it is made on, and a
//! mechanism whose standard forbids a clear one refuses there. What is
//! said is never printed and is zeroed as it is dropped: it carries the
//! secret, or what proves it.

mod form;

pub use form::{Channel, Form, Frame};

use std::fmt;
use std::sync::Arc;

use xcore::{Mechanism, Secret, SecretKind};
use zeroize::Zeroizing;

use crate::AuthenticateError;

/// The identity presented: what its mechanism names — a user, a key's
/// name, empty where it names nothing — and the secret proving it, read as
/// the connection is made and dropped after it.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    /// What the mechanism names.
    pub value: &'a str,
    /// The secret it is proven by.
    pub secret: &'a Secret,
}

impl<'a> Identity<'a> {
    /// `value`, proven by `secret`.
    #[must_use]
    pub const fn new(value: &'a str, secret: &'a Secret) -> Self {
        Self { value, secret }
    }

    /// The secret's value, where it is of `kind`, `mechanism` presenting it.
    ///
    /// # Errors
    ///
    /// In words naming the secret and never its value, where it is of
    /// another kind.
    pub fn held(&self, kind: SecretKind, mechanism: &str) -> Result<&'a str, AuthenticateError> {
        self.secret
            .as_kind(kind, mechanism)
            .map_err(|failure| AuthenticateError::new(failure.message))
    }
}

/// The value and the secret's name alone: never the secret.
impl fmt::Debug for Identity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("value", &self.value)
            .field("secret", &self.secret.name().as_str())
            .finish()
    }
}

/// What goes on the wire: never printed, zeroed as it is dropped.
pub struct Said(Zeroizing<Vec<u8>>);

impl Said {
    /// `bytes`, as they go.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes, as they go.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as text, for a frame that carries text.
    ///
    /// # Errors
    ///
    /// Where they are not UTF-8.
    pub fn text(&self) -> Result<&str, AuthenticateError> {
        core::str::from_utf8(&self.0)
            .map_err(|_| AuthenticateError::new("what is presented is not text"))
    }
}

impl From<String> for Said {
    fn from(text: String) -> Self {
        Self::new(text.into_bytes())
    }
}

impl fmt::Debug for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Said({} bytes)", self.0.len())
    }
}

/// What a presenter gives next.
#[derive(Debug)]
pub enum Step {
    /// These go on the wire, framed by the protocol.
    Send(Said),
    /// Nothing more goes: the far side's last word, where the mechanism
    /// checks one, was checked.
    Done,
}

/// One presentation to one far side, a step at a time.
pub trait Exchange: Send {
    /// What goes on the wire next, answering the far side's `challenge`:
    /// empty before it said anything, and for a frame whose far side says
    /// nothing between.
    ///
    /// # Errors
    ///
    /// In words never saying the secret: the challenge does not read, or a
    /// far side that proves itself back did not.
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError>;
}

/// The outward side of one mechanism, in the module that checks it inward.
pub trait Presenter: Send + Sync {
    /// The mechanism it is, as its module declares it.
    fn mechanism(&self) -> Mechanism;

    /// The mechanism of the identity it presents: its own, as by default,
    /// or the one a protocol's own mechanism answers with — a MySQL plugin
    /// presents a `password` identity.
    fn presents(&self) -> Mechanism {
        self.mechanism()
    }

    /// The forms it presents in, the one it prefers first.
    fn forms(&self) -> &'static [Form];

    /// One presentation of `identity` in `form` on `channel`.
    ///
    /// # Errors
    ///
    /// In words never saying the secret: `form` is not one of
    /// [`Presenter::forms`], the channel is clear and the mechanism's
    /// standard forbids that ([`clear_refused`]), or the identity cannot be
    /// presented — a secret of another kind, a value the mechanism cannot
    /// carry.
    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError>;

    /// What a one-shot form says: the presentation's first step.
    ///
    /// # Errors
    ///
    /// As [`Presenter::present`], or where the presentation says nothing.
    fn said(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Said, AuthenticateError> {
        match self.present(identity, form, channel)?.step(&[])? {
            Step::Send(said) => Ok(said),
            Step::Done => Err(AuthenticateError::new(format!(
                "{} says nothing in {form}",
                self.mechanism().name()
            ))),
        }
    }
}

/// A one-shot presentation: what it says once, then nothing.
pub struct Once(Option<Said>);

impl Once {
    /// Saying `said` once.
    #[must_use]
    pub fn saying(said: Said) -> Box<dyn Exchange> {
        Box::new(Self(Some(said)))
    }
}

impl Exchange for Once {
    fn step(&mut self, _challenge: &[u8]) -> Result<Step, AuthenticateError> {
        Ok(self.0.take().map_or(Step::Done, Step::Send))
    }
}

/// `form` refused by the presenter of `mechanism`, which does not present
/// in it: what [`Presenter::present`] answers a form it does not have.
#[must_use]
pub fn unpresented(mechanism: &Mechanism, form: Form) -> AuthenticateError {
    AuthenticateError::new(format!("{} is not presented in {form}", mechanism.name()))
}

/// `form` refused on a clear channel, which `standard` forbids for it:
/// what a presenter answers rather than say its secret in the clear.
#[must_use]
pub fn clear_refused(mechanism: &Mechanism, form: Form, standard: &str) -> AuthenticateError {
    AuthenticateError::new(format!(
        "{} in {form} is presented on a channel TLS protects alone ({standard}), and this \
         one is clear",
        mechanism.name()
    ))
}

/// The presenters a build links: what the composition root hands in
/// (ADR-0068).
#[derive(Clone, Default)]
pub struct Presenters(Vec<Arc<dyn Presenter>>);

impl Presenters {
    /// `presenters`, in the order handed in.
    #[must_use]
    pub fn new(presenters: Vec<Arc<dyn Presenter>>) -> Self {
        Self(presenters)
    }

    /// Every presenter of an identity under `mechanism` — matched on what
    /// it presents ([`Presenter::presents`]) — with a form in one of
    /// `frames`, each with that form: in the order of `frames`, then of the
    /// presenters and their forms. The transport chooses among them by its
    /// protocol's rule: SASL's mechanism list, the plugin a MySQL server
    /// names. None where nothing linked presents it so.
    #[must_use]
    pub fn forms(
        &self,
        mechanism: &Mechanism,
        frames: &[Frame],
    ) -> Vec<(Arc<dyn Presenter>, Form)> {
        let mut forms = Vec::new();
        for frame in frames {
            for presenter in self.0.iter().filter(|it| it.presents() == *mechanism) {
                for form in presenter.forms().iter().filter(|form| form.frame == *frame) {
                    forms.push((Arc::clone(presenter), *form));
                }
            }
        }
        forms
    }

    /// The one presenter of an identity under `mechanism` in `frame` and
    /// its form, where exactly one is: the convenience for a frame with
    /// nothing to choose — a TLS client certificate, an HTTP credential of
    /// one scheme. `None` where none is, or more than one, which
    /// [`Presenters::forms`] lets the protocol choose among.
    #[must_use]
    pub fn framed(
        &self,
        mechanism: &Mechanism,
        frame: Frame,
    ) -> Option<(Arc<dyn Presenter>, Form)> {
        let mut forms = self.forms(mechanism, &[frame]);
        if forms.len() == 1 { forms.pop() } else { None }
    }

    /// The first presenter presenting in `form`, where one is linked: what
    /// presents an identity whose form, not its mechanism, is known — Xmip's
    /// own certificate, a Location's own secret in its technology's form.
    #[must_use]
    pub fn in_form(&self, form: Form) -> Option<Arc<dyn Presenter>> {
        self.0
            .iter()
            .find(|presenter| presenter.forms().contains(&form))
            .cloned()
    }

    /// The mechanisms the presenters are, each once, in the order handed
    /// in: their modules' declarations, for the build's mechanisms.
    #[must_use]
    pub fn mechanisms(&self) -> Vec<Mechanism> {
        let mut mechanisms: Vec<Mechanism> = Vec::new();
        for presenter in &self.0 {
            let mechanism = presenter.mechanism();
            if !mechanisms.contains(&mechanism) {
                mechanisms.push(mechanism);
            }
        }
        mechanisms
    }
}

impl fmt::Debug for Presenters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let named: Vec<String> = self
            .mechanisms()
            .iter()
            .map(|mechanism| mechanism.name().to_string())
            .collect();
        f.debug_tuple("Presenters").field(&named).finish()
    }
}

#[cfg(test)]
mod tests;
