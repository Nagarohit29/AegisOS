use crate::session_context::SessionContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopAction {
    ForegroundWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAgentError {
    UnsupportedInServiceSession,
    AdapterUnavailable,
}

pub struct SessionAgent {
    context: SessionContext,
}

impl SessionAgent {
    pub fn new(context: SessionContext) -> Self {
        Self { context }
    }

    pub fn context(&self) -> &SessionContext {
        &self.context
    }

    pub fn dispatch(&self, _action: DesktopAction) -> Result<(), SessionAgentError> {
        self.context
            .require_user_session()
            .map_err(|_| SessionAgentError::UnsupportedInServiceSession)?;
        // The adapter boundary is deliberately present before any UI
        // automation implementation. Application-specific adapters belong to
        // a later phase and cannot run from the service context.
        Err(SessionAgentError::AdapterUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_session_returns_explicit_unsupported_result_for_desktop_action() {
        let request = crate::request_context::AuthenticatedRequestContext::agent("agent".into());
        let context = SessionContext::service(request, "AegisAgentService").unwrap();
        let agent = SessionAgent::new(context);
        assert_eq!(
            agent.dispatch(DesktopAction::ForegroundWindow),
            Err(SessionAgentError::UnsupportedInServiceSession)
        );
    }

    #[test]
    fn user_session_routes_desktop_action_to_adapter_boundary() {
        let request = crate::request_context::AuthenticatedRequestContext::new(
            "agent",
            Some("S-1-5-21-100"),
            Some(7),
        )
        .unwrap();
        let agent = SessionAgent::new(SessionContext::user(request).unwrap());
        assert_eq!(
            agent.dispatch(DesktopAction::ForegroundWindow),
            Err(SessionAgentError::AdapterUnavailable)
        );
    }
}
