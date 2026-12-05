use crate::request_context::AuthenticatedRequestContext;
use aegis_core::AgentId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionKind {
    Service { name: String },
    User,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionContext {
    request_context: AuthenticatedRequestContext,
    kind: SessionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionContextError {
    ServiceNameRequired,
    ServiceContextHasUserIdentity,
    UserSidRequired,
    SessionIdRequired,
    InvalidUserSession,
    InvalidRequestContext,
    UnsupportedInServiceSession,
}

impl SessionContext {
    pub fn service(
        request_context: AuthenticatedRequestContext,
        service_name: impl Into<String>,
    ) -> Result<Self, SessionContextError> {
        let service_name = service_name.into();
        if service_name.trim().is_empty() {
            return Err(SessionContextError::ServiceNameRequired);
        }
        if request_context.user_sid.is_some() || request_context.session_id.is_some() {
            return Err(SessionContextError::ServiceContextHasUserIdentity);
        }
        Ok(Self {
            request_context,
            kind: SessionKind::Service { name: service_name },
        })
    }

    pub fn user(request_context: AuthenticatedRequestContext) -> Result<Self, SessionContextError> {
        if request_context.user_sid.is_none() {
            return Err(SessionContextError::UserSidRequired);
        }
        let Some(session_id) = request_context.session_id else {
            return Err(SessionContextError::SessionIdRequired);
        };
        if session_id == 0 {
            return Err(SessionContextError::InvalidUserSession);
        }
        Ok(Self {
            request_context,
            kind: SessionKind::User,
        })
    }

    pub fn for_process(
        agent_id: AgentId,
        process_sid: impl Into<String>,
        session_id: u32,
        service_name: impl Into<String>,
    ) -> Result<Self, SessionContextError> {
        if session_id == 0 {
            return Self::service(AuthenticatedRequestContext::agent(agent_id), service_name);
        }
        let request_context =
            AuthenticatedRequestContext::new(agent_id, Some(process_sid.into()), Some(session_id))
                .map_err(|_| SessionContextError::InvalidRequestContext)?;
        Self::user(request_context)
    }

    pub fn request_context(&self) -> &AuthenticatedRequestContext {
        &self.request_context
    }

    pub fn kind(&self) -> &SessionKind {
        &self.kind
    }

    pub fn is_user_session(&self) -> bool {
        matches!(self.kind, SessionKind::User)
    }

    pub fn require_user_session(&self) -> Result<(), SessionContextError> {
        if self.is_user_session() {
            Ok(())
        } else {
            Err(SessionContextError::UnsupportedInServiceSession)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_context_cannot_run_desktop_actions() {
        let request = AuthenticatedRequestContext::agent("agent-service".into());
        let context = SessionContext::service(request, "AegisAgentService").unwrap();
        assert_eq!(
            context.require_user_session(),
            Err(SessionContextError::UnsupportedInServiceSession)
        );
    }

    #[test]
    fn user_context_carries_sid_and_session_id() {
        let request =
            AuthenticatedRequestContext::new("agent-user", Some("S-1-5-21-100"), Some(7)).unwrap();
        let context = SessionContext::user(request.clone()).unwrap();
        assert_eq!(context.request_context(), &request);
        assert!(context.is_user_session());
    }

    #[test]
    fn process_session_zero_is_classified_as_service_context() {
        let context =
            SessionContext::for_process("agent-service".into(), "S-1-5-18", 0, "AegisAgentService")
                .unwrap();
        assert!(matches!(context.kind(), SessionKind::Service { .. }));
        assert_eq!(
            context.require_user_session(),
            Err(SessionContextError::UnsupportedInServiceSession)
        );
    }
}
