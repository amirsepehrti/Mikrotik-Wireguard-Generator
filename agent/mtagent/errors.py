"""Exception types shared by transports, planner and server."""


class AgentError(Exception):
    """Base class: the message is safe to show to the user (never contains passwords)."""


class ConnectError(AgentError):
    """Could not reach / authenticate to the router."""


class RouterError(AgentError):
    """The router rejected a command (bad value, duplicate, missing item …)."""


class SpecError(AgentError):
    """The desired-state spec sent by the UI / CLI is invalid."""


class ConflictError(AgentError):
    """The plan contains conflicts, so nothing was applied."""
