"""
A minimal NEP-17 fungible token.
See https://github.com/neo-project/proposals/blob/master/nep-17.mediawiki

The full supply is minted to the account that deploys the contract.
"""

from typing import Any, Optional

from neo3.sc.compiletime import ContractManifest, Permission, event, public
from neo3.sc.contracts.management import ContractManagement
from neo3.sc.runtime import check_witness, get_script_container
from neo3.sc.storage import get, put
from neo3.sc.types import UInt160
from neo3.sc.utils import abort, call_contract

ContractManifest(
    name="Nep17Token",
    supported_standards=["NEP-17"],
    permissions=[
        # NEP-17 requires calling `onNEP17Payment` when tokens are sent to a contract
        Permission(contract="*", methods=["onNEP17Payment"]),
        # ContractManagement.getContract, used to find out if `to` is a contract
        Permission(
            contract="0xfffdc93764dbaddd97c48f252a53ea4643faa3fd",
            methods=["getContract"],
        ),
    ],
)

TOTAL_SUPPLY = 10_000_000 * 10**8
BALANCE_PREFIX = b"\x01"


# `from` is a reserved keyword in Python, rename the parameter in the manifest
@event(name="Transfer", rename=[("from_", "from")])
def on_transfer(from_: Optional[UInt160], to: Optional[UInt160], amount: int) -> None:
    pass


def _get_balance(account: UInt160) -> int:
    balance = get(BALANCE_PREFIX + account.to_array())
    if balance is None:
        return 0
    return int(balance)


def _put_balance(account: UInt160, balance: int) -> None:
    # `bytes(int)` uses the NeoVM integer encoding (little-endian, signed).
    # `storage.put_int()` is not used because it stores a single byte only.
    put(BALANCE_PREFIX + account.to_array(), bytes(balance))


@public(safe=True)
def symbol() -> str:
    return "TOKEN"


@public(safe=True)
def decimals() -> int:
    return 8


@public(name="totalSupply", safe=True)
def total_supply() -> int:
    return TOTAL_SUPPLY


@public(name="balanceOf", safe=True)
def balance_of(account: UInt160) -> int:
    if len(account) != 20:
        abort("invalid account")
    return _get_balance(account)


# `@public` has no `rename` option yet, so the manifest lists this parameter as `from_`
@public
def transfer(from_: UInt160, to: UInt160, amount: int, data: Any) -> bool:
    if len(from_) != 20 or len(to) != 20:
        abort("invalid account")
    if amount < 0:
        abort("amount must not be negative")
    if not check_witness(from_):
        return False

    from_balance = _get_balance(from_)
    if from_balance < amount:
        return False

    if from_ != to and amount != 0:
        _put_balance(from_, from_balance - amount)
        _put_balance(to, _get_balance(to) + amount)

    on_transfer(from_, to, amount)

    # notify the receiver if it is a contract, it may reject the transfer by aborting
    if ContractManagement.get_contract(to) is not None:
        call_contract(to, "onNEP17Payment", [from_, amount, data])
    return True


@public
def _deploy(data: Any, update: bool) -> None:
    if update:
        return
    owner = get_script_container().sender
    _put_balance(owner, TOTAL_SUPPLY)
    on_transfer(None, owner, TOTAL_SUPPLY)
