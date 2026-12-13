"""Test isolation (Big Chat): when host cannot provide namespaces,
approval/F1 logic tests use a fake-available Sandbox subclass running
unchecked locally. Real containment tests (test_phase4_f2, sandbox
containment) do NOT use this and skip/report unavailable instead.
Production fail-closed gate is unchanged."""
import os, tempfile
def install(module):
    real = module.Sandbox
    try:
        with tempfile.TemporaryDirectory() as d:
            if real(d).containment_status().get("available"):
                return lambda: None
    except Exception:
        pass
    class FakeSandbox(real):
        def containment_status(self, refresh=False):
            return {"available": True, "reason": "test-isolation fake",
                    "backend": "fake", "checks": {}}
        def run(self, cmd, timeout=300, extra_env=None, cpu_seconds=None):
            return self._run_unchecked(cmd, timeout=timeout,
                                       extra_env=extra_env,
                                       cpu_seconds=cpu_seconds, jail=False)
    module.Sandbox = FakeSandbox
    return lambda: setattr(module, "Sandbox", real)
def fake_class(real):
    try:
        with tempfile.TemporaryDirectory() as d:
            if real(d).containment_status().get("available"):
                return real
    except Exception:
        pass
    class FakeSandbox(real):
        def containment_status(self, refresh=False):
            return {"available": True, "reason": "test-isolation fake",
                    "backend": "fake", "checks": {}}
        def run(self, cmd, timeout=300, extra_env=None, cpu_seconds=None):
            return self._run_unchecked(cmd, timeout=timeout,
                                       extra_env=extra_env,
                                       cpu_seconds=cpu_seconds, jail=False)
    return FakeSandbox
