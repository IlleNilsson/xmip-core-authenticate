//! Where a protocol carries an identity, and what the transport knows of
//! the channel it presents one on: what a [`super::Presenter`] is asked in.

use std::fmt;

/// Where a protocol carries the identity it presents: the framing a
/// transport keeps. More may come, as protocols do.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Frame {
    /// An HTTP credential, `<scheme> <credentials>` (RFC 9110 section 11.4).
    Authorization,
    /// A SASL mechanism's messages (RFC 4422).
    Sasl,
    /// A user and its password in the protocol's own fields.
    Login,
    /// A key as it is held, in a field the protocol names.
    Key,
    /// A client certificate for the TLS handshake.
    Certificate,
    /// SSH public key user authentication (RFC 4252 section 7).
    Ssh,
    /// A security token the protocol wraps.
    Token,
    /// A protocol whose server names the mechanism, a plugin the client
    /// answers in: MySQL's and MariaDB's authentication plugins, an
    /// `AuthSwitchRequest` among them. The form's name is the plugin's.
    Plugin,
}

impl fmt::Display for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authorization => "an HTTP Authorization credential",
            Self::Sasl => "SASL",
            Self::Login => "a login",
            Self::Key => "a key",
            Self::Certificate => "a TLS client certificate",
            Self::Ssh => "SSH public key user authentication",
            Self::Token => "a security token",
            Self::Plugin => "an authentication plugin",
        })
    }
}

/// One way a presenter presents: its frame, and the name the frame knows
/// the mechanism by where it names one — a SASL mechanism, `SCRAM-SHA-256`;
/// an HTTP scheme, `Bearer`; a plugin, `caching_sha2_password` — empty
/// where it names none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Form {
    /// Where the protocol carries it.
    pub frame: Frame,
    /// What the frame names it, or empty.
    pub name: &'static str,
}

impl Form {
    /// In `frame`, under the name `name`, empty where it names none.
    #[must_use]
    pub const fn new(frame: Frame, name: &'static str) -> Self {
        Self { frame, name }
    }
}

impl fmt::Display for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.name.is_empty() {
            write!(f, "{}", self.frame)
        } else {
            write!(f, "{} '{}'", self.frame, self.name)
        }
    }
}

/// What the transport knows of the channel an identity is presented on,
/// built by the transport as it connects: whether TLS protects it. A
/// mechanism whose standard forbids it on a clear channel refuses there —
/// SASL PLAIN (RFC 4616 section 5) — rather than say its secret in the
/// clear. More facts, a channel binding among them, come as mechanisms ask.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    protected: bool,
}

impl Channel {
    /// A channel TLS protects.
    #[must_use]
    pub const fn protected() -> Self {
        Self { protected: true }
    }

    /// A channel nothing protects.
    #[must_use]
    pub const fn clear() -> Self {
        Self { protected: false }
    }

    /// A channel TLS protects where `protected` says it does, as a
    /// transport knows from its address or its guard, and a clear one
    /// otherwise.
    #[must_use]
    pub const fn protected_if(protected: bool) -> Self {
        Self { protected }
    }

    /// Whether TLS protects it.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.protected
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.protected {
            "a channel TLS protects"
        } else {
            "a clear channel"
        })
    }
}
