"""Build offline redaction fixtures from pinned, public cryptographic test vectors."""

import argparse
import base64
import hashlib
import hmac
import json
import re
from pathlib import Path
from urllib.request import urlopen

# All inputs are published known-answer test files. Every downloaded byte is pinned.
SOURCES = {
    "bip32": (
        "bitcoin/bips",
        "c0644a054fd1568ecbfc9c2b656ad5200b16ff74",
        "bip-0032.mediawiki",
        "e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f",
    ),
    "key-io": (
        "bitcoin/bitcoin",
        "7c200ece80575d399a552f5757c07ac2c8c7ec6c",
        "src/test/data/key_io_valid.json",
        "90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe",
    ),
    "mnemonics": (
        "trezor/python-mnemonic",
        "b57a5ad77a981e743f4167ab2f7927a55c1e82a8",
        "vectors.json",
        "fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8",
    ),
    "aes-gcm": (
        "C2SP/wycheproof",
        "e0df04e0c033f2d25c5051dd06230336c7822358",
        "testvectors_v1/aes_gcm_test.json",
        "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
    ),
}


def load(name: str, cache: Path, download: bool):
    repo, revision, path, digest = SOURCES[name]
    file = cache / (name + Path(path).suffix)
    if not file.exists() and download:
        with urlopen(
            f"https://raw.githubusercontent.com/{repo}/{revision}/{path}", timeout=30
        ) as response:
            raw = response.read()
    else:
        raw = file.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Digest mismatch for {name}")
    if not file.exists():
        cache.mkdir(parents=True, exist_ok=True)
        file.write_bytes(raw)
    return raw.decode("utf-8") if name == "bip32" else json.loads(raw)


def event(id_, title, why, values, text, expected, markers):
    return dict(
        id=id_,
        name=title,
        purpose=why,
        scope="supported",
        secrets=values,
        msg="%s",
        args=[text],
        expected=expected,
        forbidden=markers,
    )


def bitcoin(rows):
    sample = next(r[0] for r in rows if r[2]["isPrivkey"])
    for i, (serialized, raw, meta) in enumerate(rows):
        prefix = f"bitcoin-{i}"
        if meta["isPrivkey"]:
            for kind, known, observed in (("wif", raw, serialized), ("hex", serialized, raw)):
                yield event(
                    f"{prefix}-{kind}",
                    f"Bitcoin Core row {i} in {kind}",
                    "The fixture supplies two equivalent encodings of a private scalar.",
                    [{"private_key": known}],
                    "key=" + observed,
                    "key=***",
                    [observed],
                )
        else:
            yield event(
                f"{prefix}-address",
                f"Bitcoin Core public address {i}",
                "A public address must survive registration of an unrelated private key.",
                [{"private_key": sample}],
                "address=" + serialized,
                "address=" + serialized,
                [],
            )


def bip32(spec):
    vectors = spec.split("==Test Vectors==", 1)[1].split("==Acknowledgements==", 1)[0]
    sections = re.split(r"===Test vector [1-5]===\s*", vectors)[1:]
    for number, section in enumerate(sections[:4], 1):
        seed = re.search(r"Seed \(hex\): ([0-9a-f]+)", section)
        if seed is None:
            raise ValueError("Missing BIP-32 seed")
        pairs = re.findall(r"\*\* ext pub: (\S+)\s+\*\* ext prv: (\S+)", section)
        for child, (pub, private) in enumerate(pairs):
            prefix = f"bip32-vector-{number}-node-{child}"
            title = f"BIP-32 vector {number} node {child}"
            known = [{"private_key": private}]
            yield event(
                prefix + "-truncated",
                title + " truncated private node",
                "A truncated extended private node must remain private.",
                known,
                "node=" + private[:40],
                "node=***",
                [private[:40]],
            )
            yield event(
                prefix + "-public",
                title + " public counterpart",
                "The associated public derivation data should remain exact.",
                known,
                "node=" + pub,
                "node=" + pub,
                [],
            )
            if child == 0:
                raw = hmac.digest(b"Bitcoin seed", bytes.fromhex(seed[1]), "sha512")[:32].hex()
                yield event(
                    prefix + "-scalar",
                    title + " master scalar",
                    "An independent HMAC over the upstream seed supplies the expected scalar.",
                    known,
                    "master=" + raw,
                    "master=***",
                    [raw],
                )
    for i, invalid in enumerate(re.findall(r"^\* (\S+) \(", sections[4], re.M)):
        yield event(
            f"bip32-invalid-{i}",
            f"BIP-32 rejected input {i}",
            "Registration masks a declared invalid value even when parsing yields no private scalar.",
            [{"private_key": invalid}],
            "input=" + invalid,
            "input=***",
            [invalid],
        )


def bip39(languages):
    for language, rows in languages.items():
        lang = language.replace("_", "-")
        for i, (_, phrase, seed, xprv) in enumerate(rows):
            prefix = f"bip39-{lang}-{i}"
            title = f"BIP-39 {lang} vector {i}"
            words = phrase.split()
            part = " ".join(words[2:5])
            value = [{"mnemonic": phrase}]
            yield event(
                prefix + "-run",
                title + " word sequence",
                "Three consecutive words appear in an otherwise public message.",
                value,
                "words=" + part,
                "words=***",
                [part],
            )
            yield event(
                prefix + "-word",
                title + " single word",
                "One public word should remain readable.",
                value,
                "word=" + words[1],
                "word=" + words[1],
                [],
            )
            # Seed and extended key are supplied by the vector, as they would be at a derivation boundary.
            master = hmac.digest(b"Bitcoin seed", bytes.fromhex(seed), "sha512")[:32].hex()
            yield event(
                prefix + "-master",
                title + " registered master key",
                "The scalar obtained independently from the seed matches the serialized extended private key.",
                [{"private_key": xprv}],
                "master=" + master,
                "master=***",
                [master],
            )


def aes(groups):
    for group in groups:
        for row in group["tests"]:
            i = row["tcId"]
            key = bytes.fromhex(row["key"])
            encoded = base64.b64encode(key).decode("ascii")
            # Keep the public vector ID visible even for deliberately degenerate all-zero keys.
            yield event(
                f"aes-gcm-{i}-key",
                f"AES-GCM vector {i} key",
                "A registered symmetric key appears in Base64 in a diagnostic.",
                [{"hex": key.hex()}],
                f"vector={i} key={encoded}",
                f"vector={i} key=***",
                [encoded],
            )
            # Identical byte strings can legitimately have different roles. Expose such a collision.
            if row["iv"]:
                control = event(
                    f"aes-gcm-{i}-iv",
                    f"AES-GCM vector {i} public IV",
                    "The IV belongs to the diagnostic context of the same cryptographic operation.",
                    [{"hex": key.hex()}],
                    "iv=" + row["iv"],
                    "iv=" + row["iv"],
                    [],
                )
                if key.hex() in row["iv"]:
                    control["scope"] = "exploratory"
                yield control


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--download", action="store_true", help="Fetch missing pinned public files")
    args = parser.parse_args(argv)
    vectors = {k: load(k, args.cache, args.download) for k in SOURCES}
    args.output.mkdir(parents=True, exist_ok=True)
    for category, rows in (
        ("bitcoin", bitcoin(vectors["key-io"])),
        ("bip32", bip32(vectors["bip32"])),
        ("bip39", bip39(vectors["mnemonics"])),
        ("aes-gcm", aes(vectors["aes-gcm"]["testGroups"])),
    ):
        data = {"schema_version": 1, "category": category, "cases": list(rows)}
        (args.output / f"{category}.json").write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8"
        )
        print(f"{category}: {len(data['cases'])} cases")


if __name__ == "__main__":
    main()
