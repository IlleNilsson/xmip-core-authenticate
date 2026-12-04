use xcore::{Assurance, IdentityClass, Layer, SecretName};

use super::*;

/// A mechanism a test declares, as its module would.
fn declared(name: &str) -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        name,
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// A value drawn for the test, never one written down.
fn drawn() -> String {
    format!("drawn-{}", codec::hex::encode(&codec::random::array::<8>()))
}

fn secret(name: &str, kind: SecretKind, value: &str) -> Secret {
    let name = SecretName::new(name).expect("a name");
    Secret::new(name, kind, value.as_bytes().to_vec()).expect("of its kind")
}

const KEY: Form = Form::new(Frame::Key, "");
const ANSWER: Form = Form::new(Frame::Sasl, "TEST-ANSWER");
const PLUGIN: Form = Form::new(Frame::Plugin, "test_plugin");

/// One-shot: the key as it is held, on a protected channel alone.
struct Key;

impl Presenter for Key {
    fn mechanism(&self) -> Mechanism {
        declared("test-key")
    }

    fn forms(&self) -> &'static [Form] {
        &[KEY]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if !self.forms().contains(&form) {
            return Err(unpresented(&self.mechanism(), form));
        }
        if !channel.is_protected() {
            return Err(clear_refused(&self.mechanism(), form, "a test's own rule"));
        }
        let key = identity.held(SecretKind::Password, "test-key")?;
        Ok(Once::saying(Said::from(key.to_string())))
    }
}

/// Multi-step: the user first, then the challenge answered with the
/// secret, then the far side's last word checked.
struct Answer;

struct Answering {
    user: String,
    secret: String,
    said: usize,
}

impl Exchange for Answering {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        self.said += 1;
        match self.said {
            1 => Ok(Step::Send(Said::from(self.user.clone()))),
            2 => {
                let mut answer = challenge.to_vec();
                answer.extend_from_slice(self.secret.as_bytes());
                Ok(Step::Send(Said::new(answer)))
            }
            _ if challenge == b"proven" => Ok(Step::Done),
            _ => Err(AuthenticateError::new("the far side did not prove itself")),
        }
    }
}

impl Presenter for Answer {
    fn mechanism(&self) -> Mechanism {
        declared("test-answer")
    }

    fn forms(&self) -> &'static [Form] {
        &[ANSWER]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        _form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        Ok(Box::new(Answering {
            user: identity.value.to_string(),
            secret: identity
                .held(SecretKind::Password, "test-answer")?
                .to_string(),
            said: 0,
        }))
    }
}

/// A plugin a server names, answering for a `test-key` identity.
struct Plugin;

impl Presenter for Plugin {
    fn mechanism(&self) -> Mechanism {
        declared("test-plugin")
    }

    fn presents(&self) -> Mechanism {
        declared("test-key")
    }

    fn forms(&self) -> &'static [Form] {
        &[PLUGIN]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        _form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        let key = identity.held(SecretKind::Password, "test-plugin")?;
        Ok(Once::saying(Said::from(
            key.chars().rev().collect::<String>(),
        )))
    }
}

#[test]
fn a_one_shot_says_its_secret_once_and_is_never_printed() {
    let value = drawn();
    let held = secret("party-x.key", SecretKind::Password, &value);
    let identity = Identity::new("party-x", &held);
    let protected = Channel::protected();

    let said = Key.said(identity, KEY, &protected).expect("said");
    assert_eq!(said.text().expect("text"), value);
    let printed = format!("{said:?} {identity:?}");
    assert!(!printed.contains(&value), "{printed}");
    assert!(printed.contains("party-x.key"), "{printed}");

    let mut once = Key.present(identity, KEY, &protected).expect("presented");
    assert!(matches!(once.step(&[]).expect("first"), Step::Send(_)));
    assert!(matches!(once.step(&[]).expect("then"), Step::Done));

    let refused = Key
        .present(identity, Form::new(Frame::Login, ""), &protected)
        .err()
        .expect("not its form");
    assert_eq!(refused.message, "test-key is not presented in a login");

    let clear = Key
        .said(identity, KEY, &Channel::clear())
        .expect_err("clear");
    assert!(clear.message.contains("this one is clear"), "{clear}");
    assert!(!clear.message.contains(&value), "{clear}");

    let certificate = secret(
        "party-x.tls",
        SecretKind::Certificate,
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
         -----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
    );
    let wrong = Key
        .said(Identity::new("party-x", &certificate), KEY, &protected)
        .expect_err("not a password");
    assert!(wrong.message.contains("party-x.tls"), "{wrong}");
}

#[test]
fn a_multi_step_answers_each_challenge_and_checks_the_far_sides_last_word() {
    let value = drawn();
    let held = secret("party-x.login", SecretKind::Password, &value);
    let identity = Identity::new("party-x", &held);
    let form = Answer.forms()[0];
    let channel = Channel::clear();

    let mut exchange = Answer.present(identity, form, &channel).expect("presented");
    let Step::Send(first) = exchange.step(&[]).expect("first") else {
        panic!("the user goes first");
    };
    assert_eq!(first.bytes(), b"party-x");
    let Step::Send(answer) = exchange.step(b"nonce-").expect("answered") else {
        panic!("the challenge is answered");
    };
    assert_eq!(answer.bytes(), format!("nonce-{value}").as_bytes());
    assert!(matches!(
        exchange.step(b"proven").expect("checked"),
        Step::Done
    ));

    let mut doubted = Answer.present(identity, form, &channel).expect("presented");
    doubted.step(&[]).expect("first");
    doubted.step(b"n").expect("answered");
    assert!(
        doubted.step(b"forged").is_err(),
        "a far side that proves nothing"
    );
}

#[test]
fn presenters_are_found_by_the_identity_they_present_and_the_frames_a_protocol_carries() {
    let presenters = Presenters::new(vec![Arc::new(Key), Arc::new(Answer), Arc::new(Plugin)]);
    let key = declared("test-key");

    let every = presenters.forms(&key, &[Frame::Plugin, Frame::Key]);
    let forms: Vec<String> = every.iter().map(|(_, form)| form.to_string()).collect();
    assert_eq!(
        forms,
        ["an authentication plugin 'test_plugin'", "a key"],
        "a key identity, by the plugin first as the frames prefer"
    );
    assert_eq!(every[0].0.mechanism(), declared("test-plugin"));
    assert!(presenters.forms(&key, &[Frame::Sasl]).is_empty());
    assert!(
        presenters
            .forms(&declared("test-unlinked"), &[Frame::Key])
            .is_empty()
    );
    let (one, form) = presenters.framed(&key, Frame::Key).expect("exactly one");
    assert_eq!((one.mechanism(), form), (key.clone(), KEY));
    let doubled = Presenters::new(vec![Arc::new(Key), Arc::new(Key)]);
    assert!(
        doubled.framed(&key, Frame::Key).is_none(),
        "two to choose among"
    );

    let answer = presenters.in_form(Form::new(Frame::Sasl, "TEST-ANSWER"));
    assert_eq!(
        answer.map(|found| found.mechanism()),
        Some(declared("test-answer"))
    );
    assert!(
        presenters
            .in_form(Form::new(Frame::Sasl, "PLAIN"))
            .is_none()
    );
    assert_eq!(
        format!("{presenters:?}"),
        "Presenters([\"test-key\", \"test-answer\", \"test-plugin\"])"
    );
    assert_eq!(Channel::protected().to_string(), "a channel TLS protects");
}
