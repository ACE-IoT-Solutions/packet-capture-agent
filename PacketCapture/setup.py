import ast
from pathlib import Path

from setuptools import find_packages, setup

MAIN_MODULE = "agent"

# Find the agent package that contains the main module
packages = find_packages(".")
agent_package = "packet_capture"

# Read metadata without importing VOLTTRON or native runtime dependencies.

agent_module = agent_package + "." + MAIN_MODULE
module = ast.parse((Path(__file__).parent / agent_package / "agent.py").read_text())
__version__ = next(
    ast.literal_eval(node.value)
    for node in module.body
    if isinstance(node, ast.Assign)
    and any(
        isinstance(target, ast.Name) and target.id == "__version__"
        for target in node.targets
    )
)

# Setup
setup(
    name=agent_package + "agent",
    version=__version__,
    author="Cristian Romo",
    author_email="cristian@aceiotsolutions.com",
    install_requires=[
        "volttron",
        "ot-pcap-processor>=0.7.0,<0.8.0",
        "netifaces",
        "opentelemetry-sdk>=1.23.0",
        "opentelemetry-exporter-otlp-proto-http>=1.23.0",
    ],
    python_requires=">=3.9",
    packages=packages,
    package_data={agent_package: ["config"]},
    entry_points={
        "setuptools.installation": [
            "eggsecutable = " + agent_module + ":main",
        ]
    },
)
