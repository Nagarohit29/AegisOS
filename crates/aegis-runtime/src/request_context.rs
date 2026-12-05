use aegis_core::AgentId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedRequestContext {
    pub agent_id: AgentId,
    pub user_sid: Option<String>,
    pub session_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestContextError {
    AgentIdRequired,
    UserSidInvalid,
}

impl AuthenticatedRequestContext {
    pub fn new(
        agent_id: impl Into<String>,
        user_sid: Option<impl Into<String>>,
        session_id: Option<u32>,
    ) -> Result<Self, RequestContextError> {
        let agent_id = agent_id.into();
        if agent_id.trim().is_empty() || agent_id.len() > 128 {
            return Err(RequestContextError::AgentIdRequired);
        }
        let user_sid = user_sid.map(Into::into);
        if user_sid.as_deref().is_some_and(|sid| !valid_sid(sid)) {
            return Err(RequestContextError::UserSidInvalid);
        }
        Ok(Self {
            agent_id,
            user_sid,
            session_id,
        })
    }

    pub fn agent(agent_id: AgentId) -> Self {
        Self {
            agent_id,
            user_sid: None,
            session_id: None,
        }
    }
}

fn valid_sid(value: &str) -> bool {
    value.len() <= 184
        && value.strip_prefix("S-1-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_requires_an_authenticated_agent_id() {
        assert_eq!(
            AuthenticatedRequestContext::new(" ", None::<String>, None),
            Err(RequestContextError::AgentIdRequired)
        );
    }

    #[test]
    fn context_rejects_malformed_user_sid() {
        assert_eq!(
            AuthenticatedRequestContext::new("agent", Some("not-a-sid"), Some(1)),
            Err(RequestContextError::UserSidInvalid)
        );
    }

    #[test]
    fn context_keeps_transport_identity_outside_request_payload() {
        let context =
            AuthenticatedRequestContext::new("agent", Some("S-1-5-21-100"), Some(7)).unwrap();
        assert_eq!(context.agent_id, "agent");
        assert_eq!(context.user_sid.as_deref(), Some("S-1-5-21-100"));
        assert_eq!(context.session_id, Some(7));
    }
}
