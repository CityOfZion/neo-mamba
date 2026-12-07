import asyncio
import json
import unittest
from pathlib import Path

from neo3.core import types
from neo3.sctesting import AbortException, SmartContractTestCase

from neo3.compiler import compile_to_nef

HERE = Path(__file__).parent

TOTAL_SUPPLY = 10_000_000 * 10**8


class TestNep17Token(SmartContractTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        asyncio.run(cls.asyncSetupClass())

    @classmethod
    async def asyncSetupClass(cls) -> None:
        compile_to_nef(HERE / "nep17_token.py")
        cls.genesis = cls.node.wallet.account_get_by_label("committee")
        cls.contract_hash, cls.deploy_notifications = await cls.deploy(
            "./nep17_token.nef", cls.genesis
        )

    @classmethod
    def tearDownClass(cls) -> None:
        for ext in (".nef", ".manifest.json"):
            (HERE / f"nep17_token{ext}").unlink(missing_ok=True)
        super().tearDownClass()

    async def balance_of(self, account: types.UInt160) -> int:
        result, _ = await self.call("balanceOf", [account], return_type=int)
        return result

    # ------------------------------------------------------------------
    # Manifest
    # ------------------------------------------------------------------

    def test_manifest(self) -> None:
        manifest = json.loads((HERE / "nep17_token.manifest.json").read_text())
        self.assertEqual(["NEP-17"], manifest["supportedstandards"])
        methods = {m["name"]: m for m in manifest["abi"]["methods"]}
        for name in ("symbol", "decimals", "totalSupply", "balanceOf"):
            self.assertTrue(methods[name]["safe"], name)
        self.assertFalse(methods["transfer"]["safe"])
        events = {e["name"]: e for e in manifest["abi"]["events"]}
        params = [p["name"] for p in events["Transfer"]["parameters"]]
        self.assertEqual(["from", "to", "amount"], params)

    # ------------------------------------------------------------------
    # Read-only methods
    # ------------------------------------------------------------------

    async def test_symbol_decimals_total_supply(self) -> None:
        result, _ = await self.call("symbol", [], return_type=str)
        self.assertEqual("TOKEN", result)
        result, _ = await self.call("decimals", [], return_type=int)
        self.assertEqual(8, result)
        result, _ = await self.call("totalSupply", [], return_type=int)
        self.assertEqual(TOTAL_SUPPLY, result)

    def test_deploy_mints_supply_to_deployer(self) -> None:
        ev = next(
            n for n in self.deploy_notifications if n.contract == self.contract_hash
        )
        self.assertEqual("Transfer", ev.event_name)
        state = ev.state.as_list()
        self.assertIsNone(state[0].as_none())
        self.assertEqual(self.genesis.script_hash, state[1].as_uint160())
        self.assertEqual(TOTAL_SUPPLY, state[2].as_int())

    async def test_balance_of_unknown_account_is_zero(self) -> None:
        self.assertEqual(0, await self.balance_of(types.UInt160(b"\x0f" * 20)))

    # ------------------------------------------------------------------
    # transfer
    # ------------------------------------------------------------------

    async def test_transfer(self) -> None:
        source = self.genesis.script_hash
        destination = types.UInt160(b"\x01" * 20)
        source_balance = await self.balance_of(source)

        success, notifications = await self.transfer(
            self.contract_hash, source, destination, 10, 8, self.genesis
        )
        self.assertTrue(success)
        self.assertEqual(source_balance - 10 * 10**8, await self.balance_of(source))
        self.assertEqual(10 * 10**8, await self.balance_of(destination))

        ev = next(n for n in notifications if n.contract == self.contract_hash)
        self.assertEqual("Transfer", ev.event_name)
        state = ev.state.as_list()
        self.assertEqual(source, state[0].as_uint160())
        self.assertEqual(destination, state[1].as_uint160())
        self.assertEqual(10 * 10**8, state[2].as_int())

    async def test_transfer_without_witness_fails(self) -> None:
        source = types.UInt160(b"\x02" * 20)
        result, _ = await self.call(
            "transfer",
            [source, self.genesis.script_hash, 0, None],
            return_type=bool,
            signing_accounts=[self.genesis],
        )
        self.assertFalse(result)

    async def test_transfer_insufficient_balance_fails(self) -> None:
        source = self.genesis.script_hash
        result, _ = await self.call(
            "transfer",
            [source, types.UInt160(b"\x03" * 20), TOTAL_SUPPLY + 1, None],
            return_type=bool,
            signing_accounts=[self.genesis],
        )
        self.assertFalse(result)

    async def test_transfer_negative_amount_aborts(self) -> None:
        source = self.genesis.script_hash
        with self.assertRaises(AbortException) as context:
            await self.call(
                "transfer",
                [source, source, -1, None],
                return_type=bool,
                signing_accounts=[self.genesis],
            )
        self.assertEqual("amount must not be negative", str(context.exception))

    async def test_transfer_to_contract_calls_on_nep17_payment(self) -> None:
        # the token contract itself has no `onNEP17Payment`, so the transfer must fail
        source = self.genesis.script_hash
        with self.assertRaises(ValueError) as context:
            await self.call(
                "transfer",
                [source, self.contract_hash, 1, None],
                return_type=bool,
                signing_accounts=[self.genesis],
            )
        self.assertIn("onNEP17Payment", str(context.exception))


if __name__ == "__main__":
    unittest.main()
