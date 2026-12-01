from koopa.collectors import registry
from koopa.modules import discover, routers


def test_discovery_imports_cleanly():
    discover()
    routers()
    for name, cls in registry().items():
        assert cls.name == name
        assert cls.module is not None
