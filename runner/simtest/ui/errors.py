"""Problems the web pages show to the person using them."""

from ..assistant import AssistantError
from ..config import ConfigError
from ..coverage import CoverageError
from ..deps import DependencyError
from ..executors import TargetError
from ..loader import SimulationError
from ..scenario import ScenarioError


class ApiError(Exception):
    """A request that cannot be done, with a message for the person at the page."""


class NotFound(ApiError):
    pass


# Errors from the rest of SimTest whose messages are written for people.
KNOWN = (AssistantError, ConfigError, CoverageError, DependencyError, SimulationError, TargetError, ScenarioError)
