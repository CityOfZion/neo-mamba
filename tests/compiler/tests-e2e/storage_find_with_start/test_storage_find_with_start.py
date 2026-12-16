import asyncio
import unittest
from pathlib import Path

import yaml

from neo3 import sctesting
from neo3.sctesting import SmartContractTestCase

from neo3.compiler import compile_to_nef

HERE = Path(__file__).parent
_PROTOCOL = Path(sctesting.__file__).parent / "data" / "protocol.unittest.yml"
_HUYAO_ENABLED = "Huyao" in (
    yaml.safe_load(_PROTOCOL.read_text())["ProtocolConfiguration"]["Hardforks"]
)


@unittest.skipUnless(
    _HUYAO_ENABLED, "System.Storage.Local.FindWithStart requires the Huyao hardfork"
)
class TestStorageFindWithStart(SmartContractTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        asyncio.run(cls.asyncSetupClass())

    @classmethod
    async def asyncSetupClass(cls) -> None:
        compile_to_nef(HERE / "storage_find_with_start.py")
        cls.genesis = cls.node.wallet.account_get_by_label("committee")
        cls.contract_hash, _ = await cls.deploy(
            "./storage_find_with_start.nef", cls.genesis
        )

    @classmethod
    def tearDownClass(cls) -> None:
        for ext in (".nef", ".manifest.json"):
            (HERE / f"storage_find_with_start{ext}").unlink(missing_ok=True)
        super().tearDownClass()

    async def _keys(self, method: str, prefix: bytes, start: bytes) -> list[bytes]:
        result, _ = await self.call(method, [prefix, start], return_type=list)
        return [item.as_bytes() for item in result]

    async def test_empty_start_returns_all_prefixed_keys(self) -> None:
        result = await self._keys("find_keys", b"data", b"")
        self.assertEqual([b"data1", b"data2", b"data4", b"data5"], result)

    async def test_existing_start_key_is_inclusive(self) -> None:
        result = await self._keys("find_keys", b"data", b"2")
        self.assertEqual([b"data2", b"data4", b"data5"], result)

    async def test_missing_start_key_begins_at_next_key(self) -> None:
        result = await self._keys("find_keys", b"data", b"3")
        self.assertEqual([b"data4", b"data5"], result)

    async def test_start_past_last_key_returns_empty(self) -> None:
        result = await self._keys("find_keys", b"data", b"9")
        self.assertEqual([], result)

    async def test_backwards_from_start(self) -> None:
        result = await self._keys("find_keys_backwards", b"data", b"4")
        self.assertEqual([b"data4", b"data2", b"data1"], result)

    async def test_backwards_missing_start_key_begins_at_previous_key(self) -> None:
        result = await self._keys("find_keys_backwards", b"data", b"3")
        self.assertEqual([b"data2", b"data1"], result)

    async def test_key_value_pairs_with_remove_prefix(self) -> None:
        result = await self._keys("find_pairs", b"data", b"4")
        self.assertEqual([b"4unit", b"5test"], result)


if __name__ == "__main__":
    unittest.main()
