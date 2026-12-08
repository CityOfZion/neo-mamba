"""Check the native contract stubs in neo3/sc/contracts/ against a live node.

Skipped unless NEO3_NATIVE_RPC is set to a node RPC url, e.g.
NEO3_NATIVE_RPC=http://seed1.neo.org:10332 python -m unittest tests.compiler.tests.test_native_stubs
"""

import ast
import json
import os
import pathlib
import unittest
import urllib.request

import neo3.sc.contracts
from neo3.compiler.hir_builder import _extract_call_flags_dec, _extract_display_name
from neo3.contracts.callflags import CallFlags

_RPC = os.environ.get("NEO3_NATIVE_RPC")


def _native_manifests(url: str) -> dict[str, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "getnativecontracts", "params": []}
        ).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.load(resp)["result"]
    return {c["hash"].lower(): c["manifest"] for c in result}


def _stubs():
    """Yield (class name, contract hash, [(python name, entry point, n_args, call flags)])."""
    for path in sorted(pathlib.Path(neo3.sc.contracts.__file__).parent.glob("*.py")):
        tree = ast.parse(path.read_text())
        for cls in tree.body:
            if not isinstance(cls, ast.ClassDef):
                continue
            chash = next(
                (
                    d.args[0].value
                    for d in cls.decorator_list
                    if isinstance(d, ast.Call)
                    and getattr(d.func, "id", "") == "contract"
                ),
                None,
            )
            if chash is None:
                continue
            methods = []
            for fn in cls.body:
                if not isinstance(fn, ast.FunctionDef):
                    continue
                name = _extract_display_name(fn, {"display_name"}) or fn.name
                flags = _extract_call_flags_dec(fn, {"call_flags"})
                methods.append(
                    (
                        fn.name,
                        name,
                        len(fn.args.args),
                        CallFlags.ALL if flags is None else flags,
                    )
                )
            yield cls.name, chash.lower(), methods


@unittest.skipUnless(_RPC, "set NEO3_NATIVE_RPC to a node RPC url to run")
class TestNativeStubs(unittest.TestCase):
    def test_stub_call_flags_match_native_safe(self):
        """A stub method has call flags within READ_ONLY if and only if the native method is safe."""
        manifests = _native_manifests(_RPC)
        for cls_name, chash, methods in _stubs():
            self.assertIn(chash, manifests, f"{cls_name}: no native contract {chash}")
            abi = manifests[chash]["abi"]["methods"]
            for py_name, name, n_args, flags in methods:
                with self.subTest(f"{cls_name}.{py_name}"):
                    native = [
                        m
                        for m in abi
                        if m["name"] == name and len(m["parameters"]) == n_args
                    ]
                    self.assertTrue(native, f"no native method {name}/{n_args}")
                    read_only = flags & ~CallFlags.READ_ONLY == 0
                    self.assertEqual(
                        read_only,
                        native[0]["safe"],
                        f"{name}: call flags {CallFlags(flags)!r}, safe={native[0]['safe']}",
                    )
