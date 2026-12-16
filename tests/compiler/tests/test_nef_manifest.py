"""P4-15: Unit tests for NEF and manifest generation via compile_to_nef."""

import hashlib
import json
import os
import tempfile
import unittest
from typing import Optional

from neo3.compiler import (
    compile_to_nef,
    CompilerWarning,
    _detect_supported_standards,
)
from neo3.contracts.abi import (
    ContractEventDescriptor,
    ContractMethodDescriptor,
    ContractParameterDefinition,
    ContractParameterType,
)

# Minimal contract with one @public method and one @public(safe=True) method.
_SRC = """
from neo3.sc.compiletime import public

@public
def add(a: int, b: int) -> int:
    return a + b

@public(safe=True)
def safe_get(x: int) -> int:
    return x
"""

_SRC_VOID = """
from neo3.sc.compiletime import public

@public
def reset() -> None:
    return
"""


def _write_contract(
    src: str, stem: str = "contract", modules: Optional[dict[str, str]] = None
) -> tuple[bytes, dict]:
    """Compile *src* via compile_to_nef and return (nef_bytes, manifest_dict).

    *modules* maps file names to the source of extra modules *src* can import.
    """
    with tempfile.TemporaryDirectory() as d:
        for mod_name, mod_src in (modules or {}).items():
            with open(os.path.join(d, mod_name), "w", encoding="utf-8") as f:
                f.write(mod_src)
        src_path = os.path.join(d, f"{stem}.py")
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(src)
        compile_to_nef(src_path)
        with open(os.path.join(d, f"{stem}.nef"), "rb") as f:
            nef_bytes = f.read()
        with open(os.path.join(d, f"{stem}.manifest.json"), encoding="utf-8") as f:
            manifest = json.load(f)
    return nef_bytes, manifest


class TestNefMagic(unittest.TestCase):
    """NEF binary layout checks."""

    def setUp(self):
        self.nef_bytes, _ = _write_contract(_SRC)

    def test_magic_bytes(self):
        # NEF3 magic = 0x3346454E (little-endian) → bytes 4e 45 46 33
        self.assertEqual(self.nef_bytes[:4], bytes.fromhex("4e454633"))

    def test_checksum_valid(self):
        # Last 4 bytes are double-SHA256 of everything before them.
        body = self.nef_bytes[:-4]
        expected = hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]
        self.assertEqual(self.nef_bytes[-4:], expected)

    def test_nef_is_bytes(self):
        self.assertIsInstance(self.nef_bytes, bytes)

    def test_minimum_length(self):
        # magic(4) + compiler(64) + source(var≥1) + reserved(1) +
        # tokens(var≥1) + reserved2(2) + script(var≥1) + checksum(4) ≥ 79
        self.assertGreaterEqual(len(self.nef_bytes), 79)


class TestManifestStructure(unittest.TestCase):
    """Manifest JSON structure checks."""

    def setUp(self):
        _, self.manifest = _write_contract(_SRC, stem="my_contract")

    def test_name_matches_stem(self):
        self.assertEqual(self.manifest["name"], "my_contract")

    def test_abi_present(self):
        self.assertIn("abi", self.manifest)

    def test_methods_list_present(self):
        self.assertIn("methods", self.manifest["abi"])

    def test_method_names_present(self):
        names = {m["name"] for m in self.manifest["abi"]["methods"]}
        self.assertIn("add", names)
        self.assertIn("safe_get", names)

    def test_add_has_correct_offset(self):
        add_m = next(m for m in self.manifest["abi"]["methods"] if m["name"] == "add")
        self.assertEqual(add_m["offset"], 0)

    def test_safe_get_offset_after_add(self):
        add_m = next(m for m in self.manifest["abi"]["methods"] if m["name"] == "add")
        safe_m = next(
            m for m in self.manifest["abi"]["methods"] if m["name"] == "safe_get"
        )
        self.assertGreater(safe_m["offset"], add_m["offset"])

    def test_add_parameters(self):
        add_m = next(m for m in self.manifest["abi"]["methods"] if m["name"] == "add")
        params = add_m["parameters"]
        self.assertEqual(len(params), 2)
        self.assertEqual(params[0]["name"], "a")
        self.assertEqual(params[0]["type"], "Integer")
        self.assertEqual(params[1]["name"], "b")
        self.assertEqual(params[1]["type"], "Integer")

    def test_add_return_type(self):
        add_m = next(m for m in self.manifest["abi"]["methods"] if m["name"] == "add")
        self.assertEqual(add_m["returntype"], "Integer")

    def test_safe_true_marker(self):
        safe_m = next(
            m for m in self.manifest["abi"]["methods"] if m["name"] == "safe_get"
        )
        self.assertTrue(safe_m["safe"])

    def test_non_safe_method_not_marked_safe(self):
        add_m = next(m for m in self.manifest["abi"]["methods"] if m["name"] == "add")
        self.assertFalse(add_m.get("safe", False))


class TestManifestVoidReturn(unittest.TestCase):
    """Void return type in manifest."""

    def test_void_return_type(self):
        _, manifest = _write_contract(_SRC_VOID)
        reset_m = next(m for m in manifest["abi"]["methods"] if m["name"] == "reset")
        self.assertEqual(reset_m["returntype"], "Void")

    def test_void_no_parameters(self):
        _, manifest = _write_contract(_SRC_VOID)
        reset_m = next(m for m in manifest["abi"]["methods"] if m["name"] == "reset")
        self.assertEqual(reset_m["parameters"], [])


class TestPublicRename(unittest.TestCase):
    """@public(rename=[...]) sets the ABI parameter names."""

    _IMPORTS = (
        "from typing import Any\n"
        "from neo3.sc.compiletime import public\n"
        "from neo3.sc.types import UInt160\n"
    )

    def _method(self, src: str, name: str) -> dict:
        _, manifest = _write_contract(self._IMPORTS + src)
        return next(m for m in manifest["abi"]["methods"] if m["name"] == name)

    def test_rename_param(self):
        m = self._method(
            '@public(rename=[("from_", "from")])\n'
            "def transfer(from_: UInt160, to: UInt160, amount: int, data: Any) -> bool:\n"
            "    return from_ != to\n",
            "transfer",
        )
        self.assertEqual(
            [(p["name"], p["type"]) for p in m["parameters"]],
            [
                ("from", "Hash160"),
                ("to", "Hash160"),
                ("amount", "Integer"),
                ("data", "Any"),
            ],
        )

    def test_rename_with_name_and_safe(self):
        m = self._method(
            '@public(name="balanceOf", safe=True, rename=[("account_", "account")])\n'
            "def balance_of(account_: UInt160) -> int:\n"
            "    return 0\n",
            "balanceOf",
        )
        self.assertTrue(m["safe"])
        self.assertEqual([p["name"] for p in m["parameters"]], ["account"])

    def test_rename_unknown_param_raises(self):
        from neo3.compiler import TypecheckError

        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(
                self._IMPORTS + '@public(rename=[("frm", "from")])\n'
                "def transfer(from_: UInt160) -> None:\n"
                "    return\n"
            )
        self.assertIn("has no parameter 'frm'", str(ctx.exception))

    def test_rename_entry_must_be_tuple(self):
        from neo3.compiler import TypecheckError

        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(
                self._IMPORTS + '@public(rename=["from_"])\n'
                "def transfer(from_: UInt160) -> None:\n"
                "    return\n"
            )
        self.assertIn("@public rename entries must be", str(ctx.exception))

    def test_rename_invalid_raises(self):
        from neo3.compiler import TypecheckError

        cases = [
            ('[("a", "b")]', "has duplicate parameter name 'b'"),
            ('[("a", "x"), ("b", "x")]', "has duplicate parameter name 'x'"),
            ('[("a", 1)]', "@public rename entries must be (str, str)"),
            ('[(1, "x")]', "@public rename entries must be (str, str)"),
            ('[("a", b"x")]', "@public rename entries must be (str, str)"),
            ('[("a", "x", "y")]', "@public rename entries must be (str, str)"),
            ('[["a", "x"]]', "@public rename entries must be (str, str)"),
            ('[("a", "")]', "new name for 'a' must not be empty"),
            ('[("a", "x y")]', "new name 'x y' for 'a' must not contain whitespace"),
            ('[("a", " x")]', "must not contain whitespace"),
            ('[("a", "x\\t")]', "must not contain whitespace"),
            ('[("a", "x"), ("a", "y")]', "parameter 'a' is renamed more than once"),
            ('(("a", "x"),)', "@public rename must be a list"),
            ('("a", "x")', "@public rename must be a list"),
        ]
        for rename, expected in cases:
            with self.subTest(rename=rename):
                with self.assertRaises(TypecheckError) as ctx:
                    _write_contract(
                        self._IMPORTS + f"@public(rename={rename})\n"
                        "def f(a: int, b: int) -> None:\n"
                        "    return\n"
                    )
                self.assertIn(expected, str(ctx.exception))

    def test_rename_error_points_at_entry(self):
        from neo3.compiler import TypecheckError

        cases = [
            # (rename, expected line, expected column) of the offending entry
            ('[\n    ("zz", "x"),\n]', 3, 4),
            ('[\n    ("a", "x"),\n    ("b", "x"),\n]', 4, 4),
            ('[\n    ("b", "c"),\n    ("a", "c"),\n]', 3, 4),
            ('[\n    ("b", "a"),\n]', 3, 4),
        ]
        for rename, lineno, col in cases:
            with self.subTest(rename=rename):
                with self.assertRaises(TypecheckError) as ctx:
                    _write_contract(
                        "from neo3.sc.compiletime import public\n"
                        f"@public(rename={rename})\n"
                        "def f(a: int, b: int, c: int) -> None:\n"
                        "    return\n"
                    )
                self.assertEqual(ctx.exception.lineno, lineno)
                self.assertEqual(ctx.exception.col_offset, col)

    def test_rename_on_static_and_class_methods(self):
        from neo3.compiler import TypecheckError

        for dec, sig in [
            ("@staticmethod", "def g(a: int) -> int"),
            ("@classmethod", "def g(cls, a: int) -> int"),
        ]:
            with self.subTest(dec=dec):
                src = (
                    "class T:\n"
                    f"    {dec}\n"
                    "    @public(rename={rename})\n"
                    f"    {sig}:\n"
                    "        return a\n"
                )
                m = self._method(src.format(rename='[("a", "from")]'), "g")
                self.assertEqual([p["name"] for p in m["parameters"]], ["from"])
                # `cls` is implicit, so it cannot be renamed
                with self.assertRaises(TypecheckError) as ctx:
                    _write_contract(self._IMPORTS + src.format(rename='[("cls", "x")]'))
                self.assertIn("'T.g' has no parameter 'cls'", str(ctx.exception))

    def test_rename_self_on_instance_method_raises(self):
        from neo3.compiler import TypecheckError

        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(
                self._IMPORTS + "class T:\n"
                '    @public(rename=[("self", "x")])\n'
                "    def g(self, a: int) -> int:\n"
                "        return a\n"
            )
        self.assertIn(
            "'@public' cannot be used on instance method 'T.g'", str(ctx.exception)
        )

    def test_rename_swap_is_allowed(self):
        m = self._method(
            '@public(rename=[("a", "b"), ("b", "a")])\n'
            "def f(a: int, b: str) -> None:\n"
            "    return\n",
            "f",
        )
        self.assertEqual(
            [(p["name"], p["type"]) for p in m["parameters"]],
            [("b", "Integer"), ("a", "String")],
        )


class TestPublicOnClassMethods(unittest.TestCase):
    """@public is allowed on static and class methods, not on instance methods."""

    _IMPORTS = "from neo3.sc.compiletime import public\n"

    def test_instance_method_raises(self):
        from neo3.compiler import TypecheckError

        for dec in ["@public", "@public(safe=True)", '@public(name="g")']:
            with self.subTest(dec=dec):
                with self.assertRaises(TypecheckError) as ctx:
                    _write_contract(
                        self._IMPORTS + "class T:\n"
                        f"    {dec}\n"
                        "    def g(self, a: int) -> int:\n"
                        "        return a\n"
                    )
                self.assertIn(
                    "'@public' cannot be used on instance method 'T.g'",
                    str(ctx.exception),
                )
                self.assertEqual(ctx.exception.lineno, 3)
                self.assertEqual(ctx.exception.col_offset, 5)

    def test_static_and_class_methods_compile(self):
        for dec, sig in [
            ("@staticmethod", "def g(a: int) -> int"),
            ("@classmethod", "def g(cls, a: int) -> int"),
        ]:
            with self.subTest(dec=dec):
                _, manifest = _write_contract(
                    self._IMPORTS + "class T:\n"
                    f"    {dec}\n"
                    "    @public\n"
                    f"    {sig}:\n"
                    "        return a\n"
                )
                m = next(m for m in manifest["abi"]["methods"] if m["name"] == "g")
                self.assertEqual(
                    [(p["name"], p["type"]) for p in m["parameters"]],
                    [("a", "Integer")],
                )


class TestPublicAbiNames(unittest.TestCase):
    """ABI method names default sensibly and must be unique per parameter count."""

    _IMPORTS = "from neo3.sc.compiletime import public\n"

    def _abi_names(self, src: str) -> list[tuple[str, int]]:
        _, manifest = _write_contract(self._IMPORTS + src)
        return [(m["name"], len(m["parameters"])) for m in manifest["abi"]["methods"]]

    def _assert_raises(
        self,
        src: str,
        expected: str,
        lineno: int,
        col_offset: int,
        modules: Optional[dict[str, str]] = None,
        filename: str = "contract.py",
    ):
        from neo3.compiler import TypecheckError

        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(self._IMPORTS + src, modules=modules)
        self.assertIn(expected, str(ctx.exception))
        self.assertEqual(ctx.exception.lineno, lineno)
        self.assertEqual(ctx.exception.col_offset, col_offset)
        self.assertEqual(os.path.basename(ctx.exception.filename), filename)

    def test_method_defaults_to_bare_name(self):
        names = self._abi_names(
            "class Token:\n"
            "    @staticmethod\n"
            "    @public\n"
            "    def get_decimals() -> int:\n"
            "        return 8\n"
            "\n"
            "    @classmethod\n"
            '    @public(name="symbol")\n'
            "    def get_symbol(cls) -> str:\n"
            '        return "TOK"\n'
        )
        self.assertEqual(names, [("get_decimals", 0), ("symbol", 0)])

    def test_inherited_classmethod_is_exposed_once(self):
        names = self._abi_names(
            "class A:\n"
            "    @classmethod\n"
            "    @public\n"
            "    def g(cls, a: int) -> int:\n"
            "        return a\n"
            "class B(A):\n"
            "    pass\n"
        )
        self.assertEqual(names, [("g", 1)])

    def test_same_name_different_parameter_count_is_allowed(self):
        names = self._abi_names(
            "@public\n"
            "def f(a: int) -> int:\n"
            "    return a\n"
            "\n"
            "class T:\n"
            "    @staticmethod\n"
            "    @public\n"
            "    def f(a: int, b: int) -> int:\n"
            "        return a + b\n"
        )
        self.assertEqual(names, [("f", 1), ("f", 2)])

    def test_duplicate_abi_name_raises(self):
        cases = [
            (
                '@public(name="f")\n'
                "def x(a: int) -> int:\n"
                "    return a\n"
                '@public(name="f")\n'
                "def y(b: int) -> int:\n"
                "    return b\n",
                "'y' (contract.py:6) and 'x' (contract.py:3) are both exposed as 'f' "
                "with 1 parameter(s)",
                6,
                0,
            ),
            (
                "@public\n"
                "def f(a: int) -> int:\n"
                "    return a\n"
                "class T:\n"
                "    @staticmethod\n"
                "    @public\n"
                "    def f(b: int) -> int:\n"
                "        return b\n",
                "'T.f' (contract.py:8) and 'f' (contract.py:3) are both exposed as 'f' "
                "with 1 parameter(s)",
                8,
                4,
            ),
            # `cls` is not counted, so this is also `f` with 1 parameter
            (
                "@public\n"
                "def f(a: int) -> int:\n"
                "    return a\n"
                "class T:\n"
                "    @classmethod\n"
                "    @public\n"
                "    def f(cls, b: int) -> int:\n"
                "        return b\n",
                "'T.f' (contract.py:8) and 'f' (contract.py:3) are both exposed as 'f' "
                "with 1 parameter(s)",
                8,
                4,
            ),
            # an override is a separate method, so both cannot keep the name
            (
                "class A:\n"
                "    @staticmethod\n"
                "    @public\n"
                "    def g() -> int:\n"
                "        return 1\n"
                "class B(A):\n"
                "    @staticmethod\n"
                "    @public\n"
                "    def g() -> int:\n"
                "        return 2\n",
                "'B.g' (contract.py:10) and 'A.g' (contract.py:5) are both exposed as 'g' "
                "with 0 parameter(s)",
                10,
                4,
            ),
        ]
        for src, expected, lineno, col_offset in cases:
            with self.subTest(expected=expected):
                self._assert_raises(src, expected, lineno, col_offset)

    def test_duplicate_abi_name_across_modules_raises(self):
        mod = (
            "from neo3.sc.compiletime import public\n"
            "@public\n"
            "def f(a: int) -> int:\n"
            "    return a\n"
        )
        self._assert_raises(
            "import mod_a\n"
            "import mod_b\n"
            "@public\n"
            "def main() -> int:\n"
            "    return mod_a.f(1) + mod_b.f(2)\n",
            "'f' (mod_b.py:3) and 'f' (mod_a.py:3) are both exposed as 'f' "
            "with 1 parameter(s)",
            3,
            0,
            modules={"mod_a.py": mod, "mod_b.py": mod},
            filename="mod_b.py",
        )

    def test_user_initialize_without_module_variables_is_allowed(self):
        names = self._abi_names("@public\n" "def _initialize() -> None:\n" "    pass\n")
        self.assertEqual(names, [("_initialize", 0)])

    def test_user_initialize_with_module_variables_raises(self):
        cases = [
            (
                "X: int = 5\n" "@public\n" "def _initialize() -> None:\n" "    pass\n",
                "'_initialize' cannot be exposed as '_initialize': the contract has "
                "module-level variables, the compiler generates its own '_initialize'",
                4,
            ),
            (
                "X: int = 5\n"
                '@public(name="_initialize")\n'
                "def setup() -> None:\n"
                "    pass\n",
                "'setup' cannot be exposed as '_initialize': the contract has "
                "module-level variables, the compiler generates its own '_initialize'",
                4,
            ),
        ]
        for src, expected, lineno in cases:
            with self.subTest(expected=expected):
                self._assert_raises(src, expected, lineno, 0)

    def test_compiled_name_clash_raises(self):
        cases = [
            # `T.g` and `T_g` both compile to `T_g`
            (
                "class T:\n"
                "    @staticmethod\n"
                "    @public\n"
                "    def g(a: int) -> int:\n"
                "        return a\n"
                "def T_g(b: str) -> str:\n"
                "    return b\n",
                "Method 'T.g' clashes with function 'T_g': both compile to 'T_g'",
                5,
            ),
            (
                "class T:\n"
                "    @classmethod\n"
                "    @public\n"
                "    def g(cls) -> int:\n"
                "        return 1\n"
                "def T_g() -> int:\n"
                "    return 2\n",
                "Method 'T.g' clashes with function 'T_g': both compile to 'T_g'",
                5,
            ),
            # `A_B.c` and `A.B_c` both compile to `A_B_c`
            (
                "class A_B:\n"
                "    @staticmethod\n"
                "    def c() -> int:\n"
                "        return 1\n"
                "class A:\n"
                "    @staticmethod\n"
                "    @public\n"
                "    def B_c() -> int:\n"
                "        return 2\n",
                "Method 'A.B_c' clashes with method 'A_B.c': both compile to 'A_B_c'",
                9,
            ),
            # @contract interface methods are never compiled, but their signatures
            # are looked up by compiled name too
            (
                "from neo3.sc.compiletime import contract\n"
                "from neo3.sc.types import UInt160\n"
                "@contract('0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0')\n"
                "class Foo:\n"
                "    @staticmethod\n"
                "    def ping() -> int:\n"
                "        pass\n"
                "@public\n"
                "def Foo_ping() -> str:\n"
                '    return "x"\n',
                "Method 'Foo.ping' clashes with function 'Foo_ping': both compile "
                "to 'Foo_ping'",
                7,
            ),
        ]
        for src, expected, lineno in cases:
            with self.subTest(expected=expected):
                self._assert_raises(src, expected, lineno, 4)

    def test_inherited_method_is_not_a_clash(self):
        names = self._abi_names(
            "class A:\n"
            "    @staticmethod\n"
            "    @public\n"
            "    def g() -> int:\n"
            "        return 1\n"
            "class B(A):\n"
            "    @staticmethod\n"
            "    def h() -> int:\n"
            "        return 2\n"
        )
        self.assertEqual(names, [("g", 0)])


class TestEventRename(unittest.TestCase):
    """@event(rename=[...]) is validated the same way as @public."""

    _IMPORTS = "from neo3.sc.compiletime import public, event\n"

    def _contract(self, rename: str) -> str:
        return (
            self._IMPORTS + f'@event(name="E", rename={rename})\n'
            "def on_e(a: int, b: int) -> None:\n"
            "    pass\n"
            "\n"
            "@public\n"
            "def f() -> None:\n"
            "    on_e(1, 2)\n"
        )

    def test_rename_param(self):
        _, manifest = _write_contract(self._contract('[("a", "from")]'))
        ev = next(e for e in manifest["abi"]["events"] if e["name"] == "E")
        self.assertEqual([p["name"] for p in ev["parameters"]], ["from", "b"])

    def test_rename_swap_is_allowed(self):
        _, manifest = _write_contract(self._contract('[("a", "b"), ("b", "a")]'))
        ev = next(e for e in manifest["abi"]["events"] if e["name"] == "E")
        self.assertEqual([p["name"] for p in ev["parameters"]], ["b", "a"])

    def test_rename_invalid_raises(self):
        from neo3.compiler import TypecheckError

        cases = [
            ('[("zz", "x")]', "'on_e' has no parameter 'zz'"),
            ('[("a", "b")]', "has duplicate parameter name 'b'"),
            ('[("a", 1)]', "@event rename entries must be (str, str)"),
            ('[("a", "")]', "new name for 'a' must not be empty"),
            ('[("a", "x y")]', "must not contain whitespace"),
            ('[("a", "x"), ("a", "y")]', "parameter 'a' is renamed more than once"),
            ('("a", "x")', "@event rename must be a list"),
        ]
        for rename, expected in cases:
            with self.subTest(rename=rename):
                with self.assertRaises(TypecheckError) as ctx:
                    _write_contract(self._contract(rename))
                self.assertIn(expected, str(ctx.exception))


class TestNefOutputFiles(unittest.TestCase):
    """Verify both output files are created."""

    def test_both_files_created(self):
        with tempfile.TemporaryDirectory() as d:
            src_path = os.path.join(d, "c.py")
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(_SRC)
            compile_to_nef(src_path)
            self.assertTrue(os.path.exists(os.path.join(d, "c.nef")))
            self.assertTrue(os.path.exists(os.path.join(d, "c.manifest.json")))


class TestSafePublicWriteCheck(unittest.TestCase):
    """@public(safe=True) functions must not call state-modifying storage operations."""

    _IMPORTS = (
        "from neo3.sc.compiletime import public\n"
        "from neo3.sc.storage import put, delete\n"
    )

    def _compile(self, src: str) -> bytes:
        from neo3.compiler import compile_function

        return compile_function(src)

    def test_safe_with_storage_put_raises(self):
        from neo3.compiler import TypecheckError

        src = (
            self._IMPORTS + "@public(safe=True)\n"
            "def f(k: bytes, v: bytes) -> None:\n"
            "    put(k, v)\n"
        )
        with self.assertRaises(TypecheckError) as ctx:
            self._compile(src)
        self.assertIn("safe=True", str(ctx.exception))
        self.assertIn("storage.put", str(ctx.exception))
        self.assertIn("safe=False", str(ctx.exception))

    def test_safe_with_storage_delete_raises(self):
        from neo3.compiler import TypecheckError

        src = (
            self._IMPORTS + "@public(safe=True)\n"
            "def f(k: bytes) -> None:\n"
            "    delete(k)\n"
        )
        with self.assertRaises(TypecheckError) as ctx:
            self._compile(src)
        self.assertIn("storage.delete", str(ctx.exception))

    def test_safe_transitive_write_raises(self):
        from neo3.compiler import TypecheckError

        src = (
            self._IMPORTS + "def helper(k: bytes, v: bytes) -> None:\n"
            "    put(k, v)\n"
            "@public(safe=True)\n"
            "def f(k: bytes, v: bytes) -> None:\n"
            "    helper(k, v)\n"
        )
        with self.assertRaises(TypecheckError):
            self._compile(src)

    def test_safe_readonly_does_not_raise(self):
        src = (
            "from typing import Optional\n"
            "from neo3.sc.compiletime import public\n"
            "from neo3.sc.storage import get\n"
            "@public(safe=True)\n"
            "def f(k: bytes) -> Optional[bytes]:\n"
            "    return get(k)\n"
        )
        self.assertIsInstance(self._compile(src), bytes)

    def test_non_safe_with_storage_put_does_not_raise(self):
        src = (
            self._IMPORTS + "@public\n"
            "def f(k: bytes, v: bytes) -> None:\n"
            "    put(k, v)\n"
        )
        self.assertIsInstance(self._compile(src), bytes)

    def test_io_error_on_unwritable_nef(self):
        with tempfile.TemporaryDirectory() as d:
            src_path = os.path.join(d, "out.py")
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(_SRC)
            with self.assertRaises(OSError):
                compile_to_nef(src_path, output_dir="/no/such/dir")


class TestContractManifestOverride(unittest.TestCase):
    """ContractManifest(...) call overrides manifest fields in compile_to_nef output."""

    def _compile(self, src: str) -> dict:
        _, manifest = _write_contract(src)
        return manifest

    def test_name_override(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(name="MyToken")
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        self.assertEqual(manifest["name"], "MyToken")

    def test_supported_standards(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(supported_standards=["NEP-17", "NEP-11"])
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        self.assertEqual(manifest["supportedstandards"], ["NEP-17", "NEP-11"])

    def test_permissions_wildcard(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest, Permission
ContractManifest(permissions=[Permission(contract="*", methods="*")])
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        perms = manifest["permissions"]
        self.assertEqual(len(perms), 1)
        self.assertEqual(perms[0]["contract"], "*")
        self.assertEqual(perms[0]["methods"], "*")

    def test_permissions_specific_methods(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest, Permission
ContractManifest(
    permissions=[
        Permission(
            contract="0xd2a4cff31913016155e38e474a2c06d08be276cf",
            methods=["transfer", "balanceOf"],
        )
    ]
)
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        perms = manifest["permissions"]
        self.assertEqual(len(perms), 1)
        self.assertEqual(
            perms[0]["contract"],
            "0xd2a4cff31913016155e38e474a2c06d08be276cf",
        )
        self.assertEqual(perms[0]["methods"], ["transfer", "balanceOf"])

    def test_trusts_wildcard(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(trusts=["*"])
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        self.assertEqual(manifest["trusts"], ["*"])

    def test_extra(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(extra={"Author": "Alice", "Version": "1.0"})
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        self.assertEqual(manifest["extra"], {"Author": "Alice", "Version": "1.0"})

    def test_groups(self):
        src = """
from neo3.sc.compiletime import public, ContractManifest, Group
ContractManifest(
    groups=[
        Group(
            pubkey="02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4",
            signature="QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==",
        )
    ]
)
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        groups = manifest["groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(
            groups[0]["pubkey"],
            "02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4",
        )
        self.assertEqual(
            groups[0]["signature"],
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==",
        )

    def test_abi_not_overwritten(self):
        """Manifest override must not discard the ABI generated from @public methods."""
        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(name="Overridden", extra={"note": "test"})
@public
def add(a: int, b: int) -> int:
    return a + b
"""
        manifest = self._compile(src)
        self.assertEqual(manifest["name"], "Overridden")
        names = [m["name"] for m in manifest["abi"]["methods"]]
        self.assertIn("add", names)

    def test_duplicate_manifest_call_raises(self):
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(name="First")
ContractManifest(name="Second")
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("at most once", str(ctx.exception))

    def test_unknown_field_raises(self):
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest(unknown_field="oops")
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("unknown_field", str(ctx.exception))

    def test_permission_positional_args(self):
        """Permission("*", ["transfer"]) with positional args is parsed correctly."""
        src = """
from neo3.sc.compiletime import public, ContractManifest, Permission
ContractManifest(permissions=[Permission("*", ["transfer"])])
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        perms = manifest["permissions"]
        self.assertEqual(len(perms), 1)
        self.assertEqual(perms[0]["contract"], "*")
        self.assertEqual(perms[0]["methods"], ["transfer"])

    def test_permission_duplicate_arg_raises(self):
        """Permission("*", contract="0x...") — same param via positional and keyword → error."""
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest, Permission
ContractManifest(permissions=[Permission("*", contract="*")])
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("multiple values", str(ctx.exception))

    def test_group_positional_args(self):
        """Group(pubkey, signature) with positional args is parsed correctly."""
        src = """
from neo3.sc.compiletime import public, ContractManifest, Group
ContractManifest(
    groups=[Group(
        "02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4",
        "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==",
    )]
)
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        groups = manifest["groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(
            groups[0]["pubkey"],
            "02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4",
        )

    def test_group_duplicate_arg_raises(self):
        """Group(pubkey_val, pubkey=...) — same param via positional and keyword → error."""
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest, Group
ContractManifest(groups=[Group(
    "02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4",
    pubkey="02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4",
)])
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("multiple values", str(ctx.exception))

    def test_contract_manifest_positional_name(self):
        """ContractManifest("MyToken") with positional name arg is parsed correctly."""
        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest("MyToken")
@public
def x() -> int:
    return 1
"""
        manifest = self._compile(src)
        self.assertEqual(manifest["name"], "MyToken")

    def test_contract_manifest_duplicate_arg_raises(self):
        """ContractManifest("Foo", name="Bar") — same param positional and keyword → error."""
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest
ContractManifest("Foo", name="Bar")
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("multiple values", str(ctx.exception))

    def test_permission_invalid_contract_raises(self):
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest, Permission
ContractManifest(permissions=[Permission(contract="notvalid")])
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("permissions.contract", str(ctx.exception))

    def test_group_invalid_pubkey_raises(self):
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest, Group
ContractManifest(groups=[Group(pubkey="notahex", signature="QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==")])
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("ECPoint", str(ctx.exception))

    def test_group_invalid_signature_raises(self):
        from neo3.compiler import TypecheckError

        src = """
from neo3.sc.compiletime import public, ContractManifest, Group
ContractManifest(groups=[Group(pubkey="02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4", signature="tooshort")])
@public
def x() -> int:
    return 1
"""
        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        self.assertIn("signature", str(ctx.exception))


# Reusable @contract class definition for permission validation tests.
_STDLIB_CONTRACT_DEF = """\
from typing import Any
from neo3.sc.compiletime import contract
from neo3.sc.types import UInt160

@contract('0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0')
class StdLib:
    @staticmethod
    def serialize(item: Any) -> bytes:
        pass

    @staticmethod
    def deserialize(data: bytes) -> Any:
        pass

"""

_STDLIB_HASH = "0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0"
_OTHER_HASH = "0xd2a4cff31913016155e38e474a2c06d08be276cf"


class TestPermissionValidation(unittest.TestCase):
    """Compile-time validation that declared permissions cover all external calls."""

    def _compile_ok(self, src: str) -> dict:
        _, manifest = _write_contract(src)
        return manifest

    def _compile_err(self, src: str) -> str:
        from neo3.compiler import TypecheckError

        with self.assertRaises(TypecheckError) as ctx:
            _write_contract(src)
        return str(ctx.exception)

    def test_no_override_no_error(self):
        """No ContractManifest → default wildcard permissions, no validation needed."""
        src = (
            _STDLIB_CONTRACT_DEF + "from neo3.sc.compiletime import public\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        self._compile_ok(src)

    def test_full_wildcard_ok(self):
        """Permission(contract='*', methods='*') covers any external call."""
        src = (
            _STDLIB_CONTRACT_DEF
            + "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            "ContractManifest(permissions=[Permission(contract='*', methods='*')])\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        self._compile_ok(src)

    def test_contract_wildcard_ok(self):
        """contract='*' with a specific method list covers any contract for those methods."""
        src = (
            _STDLIB_CONTRACT_DEF
            + "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            f"ContractManifest(permissions=[Permission(contract='*', methods=['serialize'])])\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        self._compile_ok(src)

    def test_methods_wildcard_ok(self):
        """methods='*' covers all methods on a specific contract."""
        src = (
            _STDLIB_CONTRACT_DEF
            + "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            f"ContractManifest(permissions=[Permission(contract='{_STDLIB_HASH}', methods='*')])\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        self._compile_ok(src)

    def test_exact_match_ok(self):
        """Exact (contract, method) permission covers the call."""
        src = (
            _STDLIB_CONTRACT_DEF
            + "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            f"ContractManifest(permissions=[Permission(contract='{_STDLIB_HASH}', methods=['serialize'])])\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        self._compile_ok(src)

    def test_missing_method_raises(self):
        """Permission lists only 'serialize' but contract also calls 'deserialize' → error."""
        src = (
            _STDLIB_CONTRACT_DEF + "from typing import Any\n"
            "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            f"ContractManifest(permissions=[Permission(contract='{_STDLIB_HASH}', methods=['serialize'])])\n"
            "@public\n"
            "def f(x: int) -> Any:\n"
            "    StdLib.serialize(x)\n"
            "    return StdLib.deserialize(b'data')\n"
        )
        msg = self._compile_err(src)
        self.assertIn("deserialize", msg)
        self.assertIn(_STDLIB_HASH, msg)

    def test_missing_contract_raises(self):
        """Permission covers a different contract hash → error for StdLib calls."""
        src = (
            _STDLIB_CONTRACT_DEF
            + "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            f"ContractManifest(permissions=[Permission(contract='{_OTHER_HASH}', methods=['serialize'])])\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        msg = self._compile_err(src)
        self.assertIn("serialize", msg)
        self.assertIn(_STDLIB_HASH, msg)

    def test_multiple_missing_reported_together(self):
        """Both uncovered calls appear in the single error message."""
        src = (
            _STDLIB_CONTRACT_DEF + "from typing import Any\n"
            "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            f"ContractManifest(permissions=[Permission(contract='{_OTHER_HASH}', methods=['serialize'])])\n"
            "@public\n"
            "def f(x: int) -> Any:\n"
            "    StdLib.serialize(x)\n"
            "    return StdLib.deserialize(b'data')\n"
        )
        msg = self._compile_err(src)
        self.assertIn("serialize", msg)
        self.assertIn("deserialize", msg)

    def test_dynamic_call_warns(self):
        """call_contract() warns with location info pointing to the call site."""
        src = (
            "from typing import Any\n"
            "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            "from neo3.sc.types import UInt160, CallFlags\n"
            "from neo3.sc.utils import call_contract\n"
            f"ContractManifest(permissions=[Permission(contract='{_STDLIB_HASH}', methods=['transfer'])])\n"
            "@public\n"
            "def f(h: UInt160) -> Any:\n"
            "    return call_contract(h, 'balanceOf', [], CallFlags.ALL)\n"
        )
        with self.assertWarns(CompilerWarning) as ctx:
            _write_contract(src)
        messages = [str(w.message) for w in ctx.warnings]
        dyn_msgs = [m for m in messages if "dynamic" in m.lower()]
        self.assertTrue(dyn_msgs, "expected a dynamic-call warning")
        self.assertTrue(
            all("line" in m for m in dyn_msgs), "expected line number in warning"
        )

    def test_dynamic_call_two_sites_two_warnings(self):
        """Two distinct call_contract() call sites produce two separate warnings."""
        src = (
            "from typing import Any\n"
            "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            "from neo3.sc.types import UInt160, CallFlags\n"
            "from neo3.sc.utils import call_contract\n"
            f"ContractManifest(permissions=[Permission(contract='{_STDLIB_HASH}', methods=['itoa'])])\n"
            "@public\n"
            "def f(h: UInt160) -> Any:\n"
            "    call_contract(h, 'itoa', [1, 10], CallFlags.ALL)\n"
            "    return call_contract(h, 'atoi', ['1'], CallFlags.ALL)\n"
        )
        with self.assertWarns(CompilerWarning) as ctx:
            _write_contract(src)
        dyn_msgs = [
            str(w.message) for w in ctx.warnings if "dynamic" in str(w.message).lower()
        ]
        self.assertEqual(len(dyn_msgs), 2, "expected one warning per call site")

    def test_group_and_dynamic_both_warn(self):
        """Group-based permission + call_contract() → both warnings are emitted with location."""
        src = (
            "from typing import Any\n"
            "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            "from neo3.sc.types import UInt160, CallFlags\n"
            "from neo3.sc.utils import call_contract\n"
            "ContractManifest(permissions=[\n"
            f"    Permission('*', ['itoa']),\n"
            "    Permission('02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4', 'atoi'),\n"
            "])\n"
            "@public\n"
            "def f(h: UInt160) -> Any:\n"
            "    return call_contract(h, 'itoa', [42, 10], CallFlags.ALL)\n"
        )
        with self.assertWarns(CompilerWarning) as ctx:
            _write_contract(src)
        messages = [str(w.message) for w in ctx.warnings]
        group_msgs = [m for m in messages if "group" in m.lower()]
        dyn_msgs = [m for m in messages if "dynamic" in m.lower()]
        self.assertTrue(group_msgs, "expected a group-permission warning")
        self.assertTrue(dyn_msgs, "expected a dynamic-call warning")
        self.assertTrue(
            all("line" in m for m in group_msgs),
            "expected line number in group warning",
        )
        self.assertTrue(
            all("line" in m for m in dyn_msgs),
            "expected line number in dynamic warning",
        )

    def test_group_permission_warns(self):
        """ECPoint-based permission warns with location pointing to the Permission entry."""
        src = (
            _STDLIB_CONTRACT_DEF
            + "from neo3.sc.compiletime import public, ContractManifest, Permission\n"
            "ContractManifest(permissions=["
            "Permission(contract='02c0b60c995bc092e866f15a37c176bb59b7ebacf069ba94c38654a316479b7af4',"
            " methods=['serialize'])"
            "])\n"
            "@public\n"
            "def f(x: int) -> bytes:\n"
            "    return StdLib.serialize(x)\n"
        )
        with self.assertWarns(CompilerWarning) as ctx:
            _write_contract(src)
        group_msgs = [
            str(w.message) for w in ctx.warnings if "group" in str(w.message).lower()
        ]
        self.assertTrue(group_msgs, "expected a group-permission warning")
        self.assertTrue(
            all("line" in m for m in group_msgs), "expected line number in warning"
        )


_NEP17_HEADER = """
from typing import Any, Optional
from neo3.sc.compiletime import public, event, ContractManifest
from neo3.sc.types import UInt160
"""

_NEP17_EVENT = """
@event(name="Transfer")
def on_transfer(from_: Optional[UInt160], to: Optional[UInt160], amount: int) -> None: ...
"""

_NEP17_METHODS = """
@public(safe=True)
def symbol() -> str:
    return "TKN"

@public(safe=True)
def decimals() -> int:
    return 8

@public(safe=True)
def totalSupply() -> int:
    return 1

@public(safe=True)
def balanceOf(account: UInt160) -> int:
    return 0

@public
def transfer(from_: UInt160, to: UInt160, amount: int, data: Any) -> bool:
    return True
"""


def _nep17_contract(
    event: str = _NEP17_EVENT, methods: str = _NEP17_METHODS, extra: str = ""
) -> str:
    return _NEP17_HEADER + event + methods + extra


class TestSupportedStandardsDetectionNEP17(unittest.TestCase):
    """The compiler adds NEP-17 to the manifest if the ABI matches exactly."""

    def _standards(self, src: str) -> list:
        _, manifest = _write_contract(src)
        return manifest["supportedstandards"]

    def test_detected(self):
        self.assertEqual(self._standards(_nep17_contract()), ["NEP-17"])

    def test_detected_with_valid_receiver(self):
        extra = """
@public
def onNEP17Payment(from_: Optional[UInt160], amount: int, data: Any) -> None:
    return
"""
        self.assertEqual(self._standards(_nep17_contract(extra=extra)), ["NEP-17"])

    def test_not_detected_with_malformed_receiver(self):
        extra = """
@public
def onNEP17Payment(from_: Optional[UInt160], amount: int) -> None:
    return
"""
        self.assertEqual(self._standards(_nep17_contract(extra=extra)), [])

    def test_not_detected_without_transfer_event(self):
        self.assertEqual(self._standards(_nep17_contract(event="")), [])

    def test_not_detected_with_wrong_transfer_event_params(self):
        event = """
@event(name="Transfer")
def on_transfer(from_: Optional[UInt160], amount: int) -> None: ...
"""
        self.assertEqual(self._standards(_nep17_contract(event=event)), [])

    def test_not_detected_with_wrong_param_type(self):
        methods = _NEP17_METHODS.replace(
            "balanceOf(account: UInt160)", "balanceOf(account: bytes)"
        )
        self.assertEqual(self._standards(_nep17_contract(methods=methods)), [])

    def test_not_detected_with_wrong_return_type(self):
        methods = _NEP17_METHODS.replace(
            "data: Any) -> bool:\n    return True",
            "data: Any) -> int:\n    return 1",
        )
        self.assertEqual(self._standards(_nep17_contract(methods=methods)), [])

    def test_not_detected_with_wrong_arity(self):
        methods = _NEP17_METHODS.replace(
            "from_: UInt160, to: UInt160, amount: int, data: Any",
            "to: UInt160, amount: int",
        )
        self.assertEqual(self._standards(_nep17_contract(methods=methods)), [])

    def test_not_detected_with_missing_method(self):
        methods = _NEP17_METHODS.replace("totalSupply", "total_supply")
        self.assertEqual(self._standards(_nep17_contract(methods=methods)), [])

    def test_declared_event_does_not_need_to_be_emitted(self):
        # Detection only looks at the manifest. The event is declared but never
        # fired in this contract and must still end up in the ABI.
        _, manifest = _write_contract(_nep17_contract())
        self.assertEqual([e["name"] for e in manifest["abi"]["events"]], ["Transfer"])
        self.assertEqual(manifest["supportedstandards"], ["NEP-17"])

    def test_manual_declaration_is_not_duplicated(self):
        extra = 'ContractManifest(supported_standards=["NEP-17"])\n'
        self.assertEqual(self._standards(_nep17_contract(extra=extra)), ["NEP-17"])

    def test_manual_declaration_is_kept(self):
        extra = 'ContractManifest(supported_standards=["NEP-24"])\n'
        self.assertEqual(
            self._standards(_nep17_contract(extra=extra)), ["NEP-17", "NEP-24"]
        )

    def test_plain_contract_has_no_standards(self):
        self.assertEqual(self._standards(_SRC), [])


def _method(name: str, params: tuple, return_type) -> ContractMethodDescriptor:
    return ContractMethodDescriptor(
        name=name,
        offset=0,
        parameters=[
            ContractParameterDefinition(f"p{i}", t) for i, t in enumerate(params)
        ],
        return_type=return_type,
        safe=False,
    )


def _event(name: str, params: tuple) -> ContractEventDescriptor:
    return ContractEventDescriptor(
        name, [ContractParameterDefinition(f"p{i}", t) for i, t in enumerate(params)]
    )


class TestSupportedStandardsDetectionNEP11(unittest.TestCase):
    """
    The compiler currently maps `Iterator` to `Any` instead of `InteropInterface`
    so a NEP-11 ABI can't be produced from source yet. These tests therefore
    check the detection against hand-built ABIs that follow the specification.
    """

    T = ContractParameterType

    def _common(self):
        T = self.T
        return [
            _method("symbol", (), T.STRING),
            _method("decimals", (), T.INTEGER),
            _method("totalSupply", (), T.INTEGER),
            _method("balanceOf", (T.HASH160,), T.INTEGER),
            _method("tokensOf", (T.HASH160,), T.INTEROPINTERFACE),
            _method("transfer", (T.HASH160, T.BYTEARRAY, T.ANY), T.BOOLEAN),
        ]

    def _non_divisible(self):
        T = self.T
        return self._common() + [_method("ownerOf", (T.BYTEARRAY,), T.HASH160)]

    def _divisible(self):
        T = self.T
        return self._common() + [
            _method(
                "transfer",
                (T.HASH160, T.HASH160, T.INTEGER, T.BYTEARRAY, T.ANY),
                T.BOOLEAN,
            ),
            _method("ownerOf", (T.BYTEARRAY,), T.INTEROPINTERFACE),
            _method("balanceOf", (T.HASH160, T.BYTEARRAY), T.INTEGER),
        ]

    def _events(self):
        T = self.T
        return [_event("Transfer", (T.HASH160, T.HASH160, T.INTEGER, T.BYTEARRAY))]

    def test_non_divisible_detected(self):
        self.assertEqual(
            _detect_supported_standards(self._non_divisible(), self._events()),
            ["NEP-11"],
        )

    def test_divisible_detected(self):
        self.assertEqual(
            _detect_supported_standards(self._divisible(), self._events()),
            ["NEP-11"],
        )

    def test_divisible_requires_two_param_balance_of(self):
        methods = [
            m
            for m in self._divisible()
            if not (m.name == "balanceOf" and len(m.parameters) == 2)
        ]
        self.assertEqual(_detect_supported_standards(methods, self._events()), [])

    def test_divisible_requires_the_common_three_param_transfer(self):
        methods = [
            m
            for m in self._divisible()
            if not (m.name == "transfer" and len(m.parameters) == 3)
        ]
        self.assertEqual(_detect_supported_standards(methods, self._events()), [])

    def test_mixing_non_divisible_and_divisible_methods_is_not_detected(self):
        T = self.T
        # divisible `ownerOf` without the other divisible methods
        methods = [m for m in self._non_divisible() if m.name != "ownerOf"] + [
            _method("ownerOf", (T.BYTEARRAY,), T.INTEROPINTERFACE)
        ]
        self.assertEqual(_detect_supported_standards(methods, self._events()), [])

    def test_wrong_return_type_is_not_detected(self):
        T = self.T
        methods = [m for m in self._non_divisible() if m.name != "tokensOf"] + [
            _method("tokensOf", (T.HASH160,), T.ANY)
        ]
        self.assertEqual(_detect_supported_standards(methods, self._events()), [])

    def test_missing_transfer_event_is_not_detected(self):
        self.assertEqual(_detect_supported_standards(self._non_divisible(), []), [])

    def test_wrong_transfer_event_is_not_detected(self):
        T = self.T
        events = [_event("Transfer", (T.HASH160, T.HASH160, T.INTEGER))]
        self.assertEqual(_detect_supported_standards(self._non_divisible(), events), [])

    def test_receiver_with_four_parameters_is_detected(self):
        T = self.T
        methods = self._non_divisible() + [
            _method(
                "onNEP11Payment",
                (T.HASH160, T.INTEGER, T.BYTEARRAY, T.ANY),
                T.VOID,
            )
        ]
        self.assertEqual(
            _detect_supported_standards(methods, self._events()), ["NEP-11"]
        )

    def test_receiver_with_three_parameters_is_not_detected(self):
        T = self.T
        methods = self._non_divisible() + [
            _method("onNEP11Payment", (T.HASH160, T.INTEGER, T.ANY), T.VOID)
        ]
        self.assertEqual(_detect_supported_standards(methods, self._events()), [])
