"""Known standards (NEP-17, NEP-11) are added to `supportedstandards` when the ABI implements them."""

import json
import os
import tempfile
import unittest

from neo3.compiler import compile_source_to_nef, compile_to_nef
from neo3.contracts.abi import ContractParameterType

_NEP17_SRC = """
from typing import Any, Optional
from neo3.sc.compiletime import ContractManifest, event, public
from neo3.sc.types import UInt160
{manifest}

@event(name="Transfer", rename=[("from_", "from")])
def on_transfer(from_: Optional[UInt160], to: Optional[UInt160], amount: int) -> None:
    pass

@public(safe=True)
def symbol() -> str:
    return "TOKEN"

@public(safe=True)
def decimals() -> int:
    return 8

@public(name="totalSupply", safe=True)
def total_supply() -> int:
    return 100

@public(name="balanceOf", safe=True)
def balance_of(account: UInt160) -> {balance_type}:
    return {balance_value}

@public
def transfer(from_: UInt160, to: UInt160, amount: int, data: Any) -> bool:
    on_transfer(from_, to, amount)
    return True
"""

_NEP11_SRC = """
from typing import Any, Optional
from neo3.sc.compiletime import event, public
from neo3.sc.storage import find
from neo3.sc.types import UInt160
from neo3.sc.utils.iterator import Iterator

@event(name="Transfer", rename=[("from_", "from")])
def on_transfer(
    from_: Optional[UInt160], to: Optional[UInt160], amount: int, token_id: bytes
) -> None:
    pass

@public(safe=True)
def symbol() -> str:
    return "NFT"

@public(safe=True)
def decimals() -> int:
    return 0

@public(name="totalSupply", safe=True)
def total_supply() -> int:
    return 1

@public(name="balanceOf", safe=True)
def balance_of(owner: UInt160) -> int:
    return 0

@public(name="tokensOf", safe=True)
def tokens_of(owner: UInt160) -> Iterator:
    return find(owner.to_array())

@public
def transfer(to: UInt160, token_id: bytes, data: Any) -> bool:
    on_transfer(None, to, 1, token_id)
    return True

@public(name="ownerOf", safe=True)
def owner_of(token_id: bytes) -> UInt160:
    return UInt160(token_id)
"""


def _nep17(manifest: str = "", balance_type: str = "int", balance_value: str = "0"):
    src = _NEP17_SRC.format(
        manifest=manifest, balance_type=balance_type, balance_value=balance_value
    )
    _, m = compile_source_to_nef(src, "token")
    return m


class TestSupportedStandardsDetection(unittest.TestCase):
    def test_nep17_added(self):
        self.assertEqual(["NEP-17"], _nep17().supported_standards)

    def test_nep17_declared_not_duplicated(self):
        m = _nep17('ContractManifest(supported_standards=["NEP-17"])')
        self.assertEqual(["NEP-17"], m.supported_standards)

    def test_nep17_appended_to_declared(self):
        m = _nep17('ContractManifest(supported_standards=["NEP-22"])')
        self.assertEqual(["NEP-22", "NEP-17"], m.supported_standards)

    def test_nep17_wrong_return_type_not_added(self):
        m = _nep17(balance_type="str", balance_value='"0"')
        self.assertEqual([], m.supported_standards)

    def test_nep17_missing_event_not_added(self):
        src = _NEP17_SRC.format(manifest="", balance_type="int", balance_value="0")
        src = src.replace('name="Transfer"', 'name="Moved"')
        _, m = compile_source_to_nef(src, "token")
        self.assertEqual([], m.supported_standards)

    def test_nep11_added(self):
        _, m = compile_source_to_nef(_NEP11_SRC, "nft")
        self.assertEqual(["NEP-11"], m.supported_standards)

    def test_iterator_return_is_interop_interface(self):
        _, m = compile_source_to_nef(_NEP11_SRC, "nft")
        tokens_of = m.abi.get_method("tokensOf", 1)
        self.assertEqual(ContractParameterType.INTEROPINTERFACE, tokens_of.return_type)

    def test_plain_contract_has_none(self):
        src = """
from neo3.sc.compiletime import public

@public
def add(a: int, b: int) -> int:
    return a + b
"""
        _, m = compile_source_to_nef(src, "c")
        self.assertEqual([], m.supported_standards)

    def test_compile_to_nef_writes_detected_standard(self):
        src = _NEP17_SRC.format(manifest="", balance_type="int", balance_value="0")
        with tempfile.TemporaryDirectory() as d:
            src_path = os.path.join(d, "token.py")
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(src)
            compile_to_nef(src_path)
            with open(os.path.join(d, "token.manifest.json"), encoding="utf-8") as f:
                manifest = json.load(f)
        self.assertEqual(["NEP-17"], manifest["supportedstandards"])


if __name__ == "__main__":
    unittest.main()
