//! Validity of the authority already verified for an operation.
use crate::types::now_unix;
use std::fmt;

#[derive(Clone, Copy, Debug, Default)]
pub struct AuthorityWindow {
    identity_expires_at: Option<u64>,
    policy_expires_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityExpired {
    Identity,
    Policy,
}

impl AuthorityExpired {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Identity => "identity_expired",
            Self::Policy => "policy_expired",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Identity => "identity assertion has expired",
            Self::Policy => "policy bundle has expired",
        }
    }
}

impl fmt::Display for AuthorityExpired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl AuthorityWindow {
    pub fn new(identity_expires_at: Option<u64>, policy_expires_at: Option<u64>) -> Self {
        Self {
            identity_expires_at,
            policy_expires_at,
        }
    }

    pub fn require_current(self) -> Result<(), AuthorityExpired> {
        self.require_at(now_unix())
    }

    fn require_at(self, now: u64) -> Result<(), AuthorityExpired> {
        if self.identity_expires_at.is_some_and(|expiry| now >= expiry) {
            return Err(AuthorityExpired::Identity);
        }
        if self.policy_expires_at.is_some_and(|expiry| now >= expiry) {
            return Err(AuthorityExpired::Policy);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_authority_is_exclusive_at_expiration() {
        assert_eq!(AuthorityWindow::new(Some(10), None).require_at(9), Ok(()));
        assert_eq!(
            AuthorityWindow::new(Some(10), None).require_at(10),
            Err(AuthorityExpired::Identity)
        );
        assert_eq!(
            AuthorityWindow::new(Some(20), Some(10)).require_at(10),
            Err(AuthorityExpired::Policy)
        );
        assert_eq!(
            AuthorityWindow::new(None, None).require_at(u64::MAX),
            Ok(())
        );
    }
}

/// A host-resolved exact operation binding. This is NOT an authorization token.
/// Do not deserialize either side from a caller or let an agent supply its
/// own expected scope. The host must verify signed evidence and current
/// delegation/nonce state independently before using this preflight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentBinding {
    pub tenant: String,
    pub agent: String,
    pub human: String,
    pub delegation: String,
    pub operation: String,
    pub permission: String,
    pub product: String,
    pub resource_kind: String,
    pub resource: String,
    pub policy_revision: u64,
    pub payload_sha256: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentDenied {
    Binding,
    Expired,
    MissingAuthority,
}
impl AuthorityWindow {
    /// Narrow a previously verified identity+policy window with the expiry of
    /// independently verified IITF intent evidence. It cannot extend either
    /// deadline, replace the broker policy, consume a nonce or authorize an
    /// effect. The caller must pass the narrowed window through ALL waits and
    /// effect fences and recheck authoritative delegation at commit.
    pub fn bind_verified_intent(
        self,
        expected: &IntentBinding,
        verified: &IntentBinding,
        issued_at: u64,
        expires_at: u64,
        now: u64,
    ) -> Result<Self, IntentDenied> {
        if expected != verified
            || expected.policy_revision == 0
            || [
                &expected.tenant,
                &expected.agent,
                &expected.human,
                &expected.delegation,
                &expected.operation,
                &expected.permission,
                &expected.product,
                &expected.resource_kind,
                &expected.resource,
            ]
            .iter()
            .any(|v| v.is_empty() || v.len() > 200 || v.chars().any(char::is_control))
            || !expected.agent.starts_with("service:")
            || expected.agent.len() <= 8
            || !expected.human.starts_with("user:")
            || expected.human.len() <= 5
            || expected.payload_sha256.len() != 64
            || !expected
                .payload_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IntentDenied::Binding);
        }
        let (Some(identity), Some(policy)) = (self.identity_expires_at, self.policy_expires_at)
        else {
            return Err(IntentDenied::MissingAuthority);
        };
        if issued_at == 0
            || issued_at > now
            || now >= expires_at
            || expires_at - issued_at > 300
            || self.require_at(now).is_err()
        {
            return Err(IntentDenied::Expired);
        }
        Ok(Self::new(
            Some(identity.min(expires_at)),
            Some(policy.min(expires_at)),
        ))
    }
}
#[cfg(test)]
mod intent_tests {
    use super::*;
    fn binding() -> IntentBinding {
        IntentBinding {
            tenant: "tenant".into(),
            agent: "service:jani".into(),
            human: "user:alice".into(),
            delegation: "grant".into(),
            operation: "op".into(),
            permission: "sales:order.refund".into(),
            product: "sales".into(),
            resource_kind: "order".into(),
            resource: "r1".into(),
            policy_revision: 7,
            payload_sha256: "a".repeat(64),
        }
    }
    #[test]
    fn intent_never_extends_authority_or_accepts_substitution() {
        let b = binding();
        let w = AuthorityWindow::new(Some(120), Some(130));
        let narrowed = w.bind_verified_intent(&b, &b, 95, 110, 100).unwrap();
        assert_eq!(narrowed.require_at(109), Ok(()));
        assert!(narrowed.require_at(110).is_err());
        let narrowed = w.bind_verified_intent(&b, &b, 95, 140, 100).unwrap();
        assert!(narrowed.require_at(120).is_err());
        for bad in [
            IntentBinding {
                tenant: "other".into(),
                ..b.clone()
            },
            IntentBinding {
                policy_revision: 8,
                ..b.clone()
            },
            IntentBinding {
                payload_sha256: "b".repeat(64),
                ..b.clone()
            },
            IntentBinding {
                delegation: "other".into(),
                ..b.clone()
            },
        ] {
            assert!(matches!(
                w.bind_verified_intent(&b, &bad, 95, 110, 100),
                Err(IntentDenied::Binding)
            ));
        }
        assert!(matches!(
            AuthorityWindow::default().bind_verified_intent(&b, &b, 95, 110, 100),
            Err(IntentDenied::MissingAuthority)
        ));
        assert!(matches!(
            w.bind_verified_intent(&b, &b, 95, 100, 100),
            Err(IntentDenied::Expired)
        ));
        assert!(matches!(
            w.bind_verified_intent(&b, &b, 101, 110, 100),
            Err(IntentDenied::Expired)
        ));
    }
}
