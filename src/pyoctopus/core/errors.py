"""Exception hierarchy shared by every PyOctopus layer.

Services convert expected runtime problems (a command failing, a missing
binary, a timeout) into result objects. Exceptions are reserved for invalid
input and for programming or environment errors that must stop the action.
"""


class PyOctopusError(Exception):
    """Base class for all PyOctopus errors."""


class ValidationError(PyOctopusError):
    """User-supplied input was rejected before any command was run."""


class CommandNotAllowed(PyOctopusError):
    """A command outside the runner's allowlist was requested."""


class CommandNotFound(PyOctopusError):
    """A required executable is not installed or not on the safe PATH."""


class PrivilegeError(PyOctopusError):
    """The action needs privileges that are not currently available."""


class DatabaseError(PyOctopusError):
    """The SQLite database could not be opened, migrated or written."""
