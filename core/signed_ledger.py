"""Signed record of what the guard caught (ML-DSA-87, NIST FIPS 204).

Every entry is chained to the previous one with SHA3-512, and each batch written is
closed by a post-quantum signature over the chain head, so anyone holding the public
key can check that nothing signed was altered, inserted or removed. Not covered:
cutting whole batches off the end, or rewriting everything with a stolen private
key. For that, keep a copy of the public key and of a recent head somewhere else.

Check a ledger:  python -m core.signed_ledger <ledger.jsonl> <key.pub>
"""

import asyncio
import hashlib
import json
import logging
import os
import sys
import time
from pathlib import Path

import pqcrypto.sign.ml_dsa_87 as _dsa

logger = logging.getLogger("aegis.ledger")

GENESIS = "0" * 128


def _digest(line: bytes) -> str:
    return hashlib.sha3_512(line).hexdigest()


def _message(seq: int, head: str, kind: str = "batch") -> bytes:
    # "carry" opens a file that continues an earlier one. It is signed apart so that
    # the end of a removed batch cannot be passed off as the start of a file.
    return f"AEGIS-ledger-v1|{kind}|{seq}|{head}".encode()


class SignedLedger:
    MAX_PENDING = 1000                # entries waiting to be written; beyond it they are counted
    MAX_BYTES = 32 * 1024 * 1024      # then the file is rotated to <name>.1

    def __init__(self, path, key_path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._secret, self.public_key = self._load_keys(Path(key_path))
        self._seq, self.head = self._resume()
        self._pending = []
        self._task = None
        self.dropped = 0

    @staticmethod
    def _load_keys(key_path: Path):
        public_path = key_path.with_name(key_path.name + ".pub")
        if not key_path.exists():
            public, secret = _dsa.generate_keypair()
            key_path.parent.mkdir(parents=True, exist_ok=True)
            public_path.write_text(public.hex(), encoding="ascii")
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(secret.hex())
        secret = bytes.fromhex(key_path.read_text(encoding="ascii").strip())
        public = bytes.fromhex(public_path.read_text(encoding="ascii").strip())
        return secret, public

    def _resume(self):
        """Continue the chain. A batch cut short by a crash was never signed: drop it."""
        seq, head, good, offset = 0, GENESIS, 0, 0
        state = (seq, head)
        if not self.path.exists():
            previous = self.path.with_name(self.path.name + ".1")
            if not previous.exists():
                return state
            source = previous
        else:
            source = self.path
        with open(source, "rb") as handle:
            for raw in handle:
                offset += len(raw)
                if not raw.endswith(b"\n"):
                    break
                try:
                    item = json.loads(raw)
                except ValueError:
                    break
                if "sig" in item:
                    seq, head = item["seq"], item["head"]
                    state, good = (seq, head), offset
                else:
                    seq, head = item["seq"], _digest(raw[:-1])
        if source == self.path and good < self.path.stat().st_size:
            logger.warning("[LEDGER] Dropping an unsigned tail left by an interrupted write")
            os.truncate(self.path, good)
        return state

    def record(self, **fields) -> None:
        """Queue one entry. Never blocks and never raises into the request path."""
        if len(self._pending) >= self.MAX_PENDING:
            self.dropped += 1
            return
        fields["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._pending.append(fields)
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._drain())

    async def flush(self) -> None:
        if self._task is not None:
            await self._task

    async def _drain(self) -> None:
        while self._pending:
            batch, self._pending = self._pending, []
            try:
                await asyncio.get_running_loop().run_in_executor(None, self._write, batch)
            except Exception as error:
                logger.warning(f"[LEDGER] Could not write: {type(error).__name__}")

    def _write(self, batch) -> None:
        if self.path.exists() and self.path.stat().st_size > self.MAX_BYTES:
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))
        seq, head, lines = self._seq, self.head, []
        if seq and (not self.path.exists() or not self.path.stat().st_size):
            signature = _dsa.sign(self._secret, _message(seq, head, "carry"))
            opening = {"carry": True, "sig": signature.hex(), "seq": seq, "head": head}
            lines.append(json.dumps(opening, sort_keys=True).encode())
        for fields in batch:
            seq += 1
            line = json.dumps({**fields, "seq": seq, "prev": head}, sort_keys=True).encode()
            head = _digest(line)
            lines.append(line)
        signature = _dsa.sign(self._secret, _message(seq, head))
        closing = {"sig": signature.hex(), "seq": seq, "head": head, "dropped": self.dropped}
        lines.append(json.dumps(closing, sort_keys=True).encode())
        descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "ab") as handle:
            handle.write(b"\n".join(lines) + b"\n")
        self._seq, self.head = seq, head


def verify(path, public_key: bytes) -> tuple:
    """(ok, detail) for one file: it starts at entry 1 or with a signed carry-over."""
    seq, head = 0, GENESIS
    start = entries = signed = 0
    with open(path, "rb") as handle:
        for number, raw in enumerate(handle, 1):
            try:
                item = json.loads(raw)
                if number == 1 and item.get("carry"):
                    seq, head = item["seq"], item["head"]
                    start = seq
                    if not _dsa.verify(public_key, _message(seq, head, "carry"),
                                       bytes.fromhex(item["sig"])):
                        return False, "line 1: bad signature"
                    continue
                if "sig" in item:
                    if (item["seq"], item["head"]) != (seq, head):
                        return False, f"line {number}: signature does not close the chain"
                    if not _dsa.verify(public_key, _message(seq, head), bytes.fromhex(item["sig"])):
                        return False, f"line {number}: bad signature"
                    signed = entries
                    continue
                if (item["seq"], item["prev"]) != (seq + 1, head):
                    return False, f"line {number}: broken chain"
                seq, head = item["seq"], _digest(raw.rstrip(b"\n"))
                entries += 1
            except (ValueError, KeyError, TypeError):
                return False, f"line {number}: unreadable"
    if entries != signed:
        return False, f"{entries - signed} entries at the end are not signed"
    after = f" after entry {start}" if start else ""
    return True, f"{entries} entries{after}, all signed; head {head[:32]}"


def main(argv) -> int:
    if len(argv) != 2:
        print("usage: python -m core.signed_ledger <ledger.jsonl> <key.pub>")
        return 2
    public_key = bytes.fromhex(Path(argv[1]).read_text(encoding="ascii").strip())
    ok, detail = verify(argv[0], public_key)
    print(("OK: " if ok else "FAILED: ") + detail)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
