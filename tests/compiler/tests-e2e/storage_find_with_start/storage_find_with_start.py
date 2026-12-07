from typing import Any

from neo3.sc.compiletime import public
from neo3.sc.storage import find_with_start, put
from neo3.sc.types import FindOptions


@public
def _deploy(data: Any, update: bool) -> None:
    put(b"data1", b"fizz")
    put(b"data2", b"buzz")
    put(b"data4", b"unit")
    put(b"data5", b"test")
    put(b"other", b"skip")


@public
def find_keys(prefix: bytes, start: bytes) -> list[bytes]:
    list_: list[bytes] = []
    for key in find_with_start(prefix, start, FindOptions.KEYS_ONLY):
        list_.append(key)
    return list_


@public
def find_keys_backwards(prefix: bytes, start: bytes) -> list[bytes]:
    list_: list[bytes] = []
    for key in find_with_start(
        prefix, start, FindOptions.KEYS_ONLY | FindOptions.BACKWARDS
    ):
        list_.append(key)
    return list_


@public
def find_pairs(prefix: bytes, start: bytes) -> list[bytes]:
    list_: list[bytes] = []
    for k, v in find_with_start(prefix, start, FindOptions.REMOVE_PREFIX):
        list_.append(k + v)
    return list_
