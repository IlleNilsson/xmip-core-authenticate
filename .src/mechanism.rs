//! The mechanisms the authenticate capability declares: the two that no
//! module of their own implements — a drop folder's circumstance and the
//! kernel's word for a local peer, both checked here — and a password,
//! which several of its modules present or check (SASL PLAIN, a login, the
//! MySQL and MariaDB login plugins), beside the ones the
//! identify capability declares for every module that reads or checks them
//! (`identify::mechanism`), re-exported so an authenticate module reaches
//! all of them in one place (ADR-0068, amendment 2026-12-04).
//!
//! A mechanism one authenticate module implements alone is declared by
//! that module, `crate::mechanism()` there, as `basic` is.

pub use identify::mechanism::*;

use xcore::{Assurance::*, IdentityClass::*, Layer::*, Mechanism};

/// The module these are declared by.
const MODULE: &str = env!("CARGO_PKG_NAME");

/// `SO_PEERCRED` on a Unix socket, the caller SID on a named pipe.
///
/// The kernel vouches for it and it is never presented at all, which makes
/// it stronger than most credentials and unlike all of them.
#[must_use]
pub fn peer_credentials() -> Mechanism {
    Mechanism::declare(
        MODULE,
        "peer-credentials",
        HighAssurance,
        Transport,
        Authenticates,
    )
}

/// The path, the permissions and the source address of a drop folder.
///
/// ADR-0019 clause 7: a Party drop folder is not an absence of identity.
/// The circumstance *is* the transport identity, and it is authenticated as
/// that — weakly, and on the record.
#[must_use]
pub fn circumstance() -> Mechanism {
    Mechanism::declare(
        MODULE,
        "circumstance",
        SharedSecret,
        Transport,
        Authenticates,
    )
}

/// A user name and password over a protected channel — FTPS, SASL PLAIN, a
/// SQL login — presented as it is or answering a login plugin's challenge.
#[must_use]
pub fn password() -> Mechanism {
    Mechanism::declare(MODULE, "password", SharedSecret, Transport, Authenticates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drop_folder_is_an_identity_rather_than_the_absence_of_one() {
        let folder = circumstance();

        assert_eq!(folder.layer(), Transport);
        assert_ne!(folder.class(), Anonymous);
        assert!(folder.authenticates());
    }

    #[test]
    fn a_kernel_vouched_identity_is_never_presented_and_still_proves_most() {
        assert_eq!(peer_credentials().class(), HighAssurance);
        assert_eq!(peer_credentials().module(), "xmip-core-authenticate");
    }
}
