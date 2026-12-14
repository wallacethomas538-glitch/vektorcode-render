"""Fake sandbox must never leak into later tests (Big Chat)."""
import types
from tests._containment_fake import install, installed
class Real:
    def __init__(self, root): pass
    def containment_status(self): return {"available": False}
def test_install_restore_and_context_manager():
    m = types.SimpleNamespace(Sandbox=Real)
    restore = install(m)
    assert m.Sandbox is not Real
    restore(); restore()  # idempotent
    assert m.Sandbox is Real
    with installed(m):
        assert m.Sandbox is not Real
    assert m.Sandbox is Real
