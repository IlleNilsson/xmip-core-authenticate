use xcore::{Assurance, IdentityClass, Layer, Mechanism};

use super::*;

/// The mechanism these tests declare, as its module would.
fn echo() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "echo",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// A mechanism of two messages: a challenge, then a claim proving a word,
/// for the user the opening named or, where it named none, the response's.
struct Echo;

struct Echoing {
    asked: bool,
    user: Option<String>,
}

impl Inward for Echo {
    fn names(&self) -> &'static [&'static str] {
        &["ECHO"]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == "ECHO").then(|| {
            Box::new(Echoing {
                asked: false,
                user: opening.user.map(str::to_string),
            }) as Box<dyn Claiming>
        })
    }
}

impl Claiming for Echoing {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        if !self.asked {
            self.asked = true;
            return Ok(Claim::Challenge(b"say it".to_vec()));
        }
        let said =
            core::str::from_utf8(response).map_err(|_| AuthenticateError::new("not UTF-8"))?;
        let user = self.user.as_deref().unwrap_or(said);
        Ok(Claim::Presented(
            Presented::passed(echo(), user).with_proof("echo.word", "said"),
        ))
    }

    fn last(&mut self) -> Vec<u8> {
        b"signed".to_vec()
    }
}

/// The gates: `orders` with its proof passes, anyone else is refused.
struct OrdersOnly;

impl Gates for OrdersOnly {
    fn pass(&self, claim: &Presented) -> Result<(), String> {
        if claim.value == "orders" && claim.proof("echo.word") == Some("said") {
            Ok(())
        } else {
            Err(format!("the Party for '{}' may not connect", claim.value))
        }
    }
}

fn gated() -> Gated {
    let inward: Vec<Arc<dyn Inward>> = vec![Arc::new(Echo), Arc::new(Echo)];
    Gated::new(inward, Arc::new(OrdersOnly))
}

/// SASL's opening: the channel alone.
const SASL: Opening<'static> = Opening::on(Channel::clear());

#[test]
fn a_claim_the_gates_pass_is_admitted_with_the_mechanisms_last_word() {
    let admit = gated();
    assert_eq!(admit.mechanisms(), ["ECHO"], "each name once");
    let mut exchange = admit.exchange("ECHO", &SASL).expect("offered");
    assert_eq!(exchange.step(b""), Answer::Challenge(b"say it".to_vec()));
    assert_eq!(
        exchange.step(b"orders"),
        Answer::Admitted {
            user: "orders".to_string(),
            last: b"signed".to_vec()
        }
    );
    assert!(admit.exchange("PLAIN", &SASL).is_none());
}

#[test]
fn a_claim_names_the_user_the_opening_carried() {
    let admit = gated();
    let opening = Opening::on(Channel::protected()).for_user("orders");
    let mut exchange = admit.exchange("ECHO", &opening).expect("offered");
    exchange.step(b"");
    assert!(matches!(
        exchange.step(b"invoices"),
        Answer::Admitted { user, .. } if user == "orders"
    ));
}

#[test]
fn a_claim_the_gates_refuse_and_a_response_that_does_not_read_are_refused_in_words() {
    let admit = gated();
    let mut exchange = admit.exchange("ECHO", &SASL).expect("offered");
    exchange.step(b"");
    assert_eq!(
        exchange.step(b"invoices"),
        Answer::Refused("the Party for 'invoices' may not connect".to_string())
    );
    let mut exchange = admit.exchange("ECHO", &SASL).expect("offered");
    exchange.step(b"");
    assert_eq!(
        exchange.step(&[0xff]),
        Answer::Refused("not UTF-8".to_string())
    );
}

#[test]
fn an_answer_a_claim_and_an_opening_never_print_what_they_carry() {
    let admitted = Answer::Admitted {
        user: "orders".to_string(),
        last: b"v=signature".to_vec(),
    };
    let claim =
        Claim::Presented(Presented::passed(echo(), "orders").with_proof("echo.word", "secret"));
    let opening = SASL.for_user("orders").with_nonce(b"scramble");
    let printed = format!(
        "{admitted:?} {:?} {claim:?} {:?} {opening:?}",
        Answer::Challenge(b"r=fyko+d2lbbFgONRv9qkxdawL".to_vec()),
        gated()
    );
    assert!(
        printed.contains("orders") && printed.contains("ECHO"),
        "{printed}"
    );
    assert!(printed.contains("Some(8)"), "the nonce's length: {printed}");
    for carried in ["signature", "fyko", "secret", "scramble"] {
        assert!(!printed.contains(carried), "{printed}");
    }
}

/// An authenticator that concludes what it was built with.
struct Concluding(Result<Verified, &'static str>);

impl Authenticator for Concluding {
    fn mechanism(&self) -> Mechanism {
        echo()
    }

    fn verify(&self, _presented: &Presented) -> Result<Verified, AuthenticateError> {
        self.0.map_err(AuthenticateError::new)
    }
}

#[test]
fn a_far_end_standing_alone_passes_only_what_its_mechanisms_authenticator_proves() {
    let claim = Presented::passed(echo(), "orders");
    let proving = |concluded: Result<Verified, &'static str>| {
        let authenticator: Arc<dyn Authenticator> = Arc::new(Concluding(concluded));
        Proving(vec![authenticator])
    };
    assert_eq!(proving(Ok(Verified::Proven)).pass(&claim), Ok(()));
    let claimed = proving(Ok(Verified::Claimed))
        .pass(&claim)
        .expect_err("claimed is not proven");
    assert!(
        claimed.contains("the echo gate does not prove 'orders'"),
        "{claimed}"
    );
    assert_eq!(
        proving(Err("40102: the signature does not match")).pass(&claim),
        Err("40102: the signature does not match".to_string()),
        "the authenticator's words as they are"
    );
    let none = Proving(Vec::new()).pass(&claim).expect_err("no gate");
    assert!(none.contains("no gate here checks it"), "{none}");
    assert_eq!(
        format!("{:?}", proving(Ok(Verified::Proven))),
        "Proving([\"echo\"])"
    );
}
