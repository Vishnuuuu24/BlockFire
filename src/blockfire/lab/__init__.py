"""P2 isolated-Mininet lab primitives.

Nothing in this package touches OVS or starts a traffic generator merely by
being imported.  The privileged operations are deliberately behind explicit
Linux-only entry points and the preflight/ROE gates.
"""

from .scenarios import ScenarioCatalogue, ScenarioRequest, ScenarioRunPlan
from .safety import LabPreflight, LabSafetyError, OwnedObjectRegistry
from .topology import LabTopology, TopologyManifest

__all__ = [
    "LabPreflight",
    "LabSafetyError",
    "LabTopology",
    "OwnedObjectRegistry",
    "ScenarioCatalogue",
    "ScenarioRequest",
    "ScenarioRunPlan",
    "TopologyManifest",
]
