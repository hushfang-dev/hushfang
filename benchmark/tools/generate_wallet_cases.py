# /// script
# requires-python = ">=3.11"
# dependencies = ["base58==2.1.1", "ecdsa==0.19.1", "mnemonic==0.21"]
# ///
"""Regenerate synthetic wallet fixtures using independent encoders, without importing Hushfang."""

import base64
import hashlib
import hmac
import json
import unicodedata
from pathlib import Path
from urllib.parse import quote

import base58
from ecdsa import SECP256k1, SigningKey
from mnemonic import Mnemonic

OUT = Path(__file__).resolve().parents[1] / "supplemental-wallet" / "wallet.json"
rows = []


def case(slug, name, purpose, known, value, *, public=False, markers=None):
    rows.append(
        dict(
            id="wallet-" + slug,
            name=name,
            purpose=purpose,
            scope="supported",
            secrets=known,
            msg="event=%s",
            args=[value],
            expected="event=" + (value if public else "***"),
            forbidden=[] if public else (markers or [value]),
        )
    )


def key(value):
    return [{"private_key": value}]


def words(value):
    return [{"mnemonic": value}]


def b58(value):
    return base58.b58encode(value).decode()


def checked(value):
    return base58.b58encode_check(value).decode()


def main():
    seed = hashlib.sha256(b"hushbench public synthetic wallet fixture v1").digest()
    master = hmac.digest(b"Bitcoin seed", seed, "sha512")
    raw, chain = master[:32], master[32:]
    hexkey = raw.hex()
    for prefix in (0x80, 0xEF, 0xB0, 0x9E, 0xCC, 0xF1):
        for compressed in (False, True):
            payload = bytes([prefix]) + raw + (b"\x01" if compressed else b"")
            wif = checked(payload)
            label = f"{prefix:02x}-" + ("compressed" if compressed else "uncompressed")
            case(
                "wif-" + label,
                "WIF serialization " + label,
                "A registered scalar is printed in a checksummed wallet format.",
                key(hexkey),
                wif,
            )
            case(
                "wif-reverse-" + label,
                "WIF scalar recovery " + label,
                "The client prints a prefixed scalar after importing its wallet encoding.",
                key(wif),
                "0x" + hexkey,
            )
    pubkey = SigningKey.from_string(raw, curve=SECP256k1).verifying_key.to_string("compressed")
    for network, private, public in (
        ("main", "0488ade4", "0488b21e"),
        ("test", "04358394", "043587cf"),
    ):
        data = bytes(9) + chain
        xprv = checked(bytes.fromhex(private) + data + b"\x00" + raw)
        xpub = checked(bytes.fromhex(public) + data + pubkey)
        case(
            network + "-extended-scalar",
            "Scalar inside " + network + " extended private key",
            "The chain code and node metadata are independent from the private scalar.",
            key(xprv),
            hexkey,
        )
        case(
            network + "-extended-truncation",
            "Truncated " + network + " extended private key",
            "A diagnostic logs the first forty characters.",
            key(xprv),
            xprv[:40],
        )
        case(
            network + "-extended-public",
            "Public counterpart of " + network + " extended private key",
            "The related public node remains observable.",
            key(xprv),
            xpub,
            public=True,
        )
    broken = checked(bytes.fromhex("0488ade4") + bytes(9) + chain + bytes(33))
    case(
        "invalid-scalar",
        "Invalid extended key literal",
        "An invalid scalar cannot authorize releasing the input text.",
        key(broken),
        broken,
    )
    case(
        "zero-public",
        "Public zero counter beside invalid extended key",
        "Invalid key material must not invent a private scalar of zero.",
        key(broken),
        "fee=100000000",
        public=True,
    )

    for label, form in {
        "base58": b58(raw),
        "base32": base64.b32encode(raw).decode(),
        "base64-unpadded": base64.b64encode(raw).decode().rstrip("="),
        "base64url-unpadded": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "decimal": str(int.from_bytes(raw)),
        "hex-spaced": raw.hex(" "),
        "hex-colons": raw.hex(":").upper(),
        "python-byte-escape": repr(raw)[2:-1],
        "json-array": json.dumps(list(raw)),
        "compact-array": json.dumps(list(raw), separators=(",", ":")),
        "middle-hex": hexkey[11:37],
        "middle-base58": b58(raw)[10:32],
        "suffix-base64": base64.b64encode(raw).decode()[19:39],
    }.items():
        case(
            label,
            "Private key in " + label + " form",
            "An independent encoding of the registered bytes appears in the event.",
            key(hexkey),
            form,
        )
    ed_seed = hashlib.sha256(b"public synthetic Ed25519 seed").digest()
    from ecdsa import Ed25519

    ed_public = SigningKey.from_string(ed_seed, curve=Ed25519).verifying_key.to_string()
    pair = ed_seed + ed_public
    for name, value in (
        ("base58", b58(pair)),
        ("json", json.dumps(list(pair))),
        ("hex", pair.hex()),
    ):
        case(
            "ed25519-" + name,
            "Ed25519 seed from a " + name + " keypair",
            "The SDK exposes only the private seed half.",
            key(value),
            ed_seed.hex(),
        )
        case(
            "ed25519-public-" + name,
            "Ed25519 public half of a " + name + " keypair",
            "The public bytes of this same keypair are diagnostic context.",
            key(value),
            ed_public.hex(),
            public=True,
        )
    engine = Mnemonic("english")
    phrase = engine.to_mnemonic(seed[:16])
    parts = phrase.split()
    cases = [
        ("separators", "Consecutive words separated by punctuation", " / ".join(parts[2:6])),
        (
            "numbering",
            "Numbered mnemonic words",
            " ".join(f"Word {i}: {v}" for i, v in enumerate(parts[1:4], 1)),
        ),
    ]
    for slug, title, value in cases:
        if slug == "numbering":
            # The first public label is outside the span.
            value = value.removeprefix("Word 1: ")
        case(
            "mnemonic-" + slug,
            title,
            "Log formatting changes the separators between consecutive words.",
            words(phrase),
            value,
            markers=parts[2:4],
        )
    case(
        "mnemonic-two",
        "Two ordinary words from a recovery phrase",
        "Two common words are insufficient evidence of a leaked phrase.",
        words(phrase),
        " ".join(parts[4:6]),
        public=True,
    )
    for language in ("french", "japanese", "chinese_simplified", "korean", "spanish", "turkish"):
        m = Mnemonic(language)
        # Pick an accented triple where this language and wordlist provide one.
        for i in range(64):
            sample = m.to_mnemonic(
                hashlib.sha256(f"hushbench:{language}:{i}".encode()).digest()[:16]
            )
            items = sample.split()
            window = next(
                (
                    " ".join(items[j : j + 3])
                    for j in range(len(items) - 2)
                    if not " ".join(items[j : j + 3]).isascii()
                ),
                " ".join(items[:3]),
            )
            if not window.isascii():
                break
        lang = language.replace("_", "-")
        for dialect, text in (
            ("nfc", unicodedata.normalize("NFC", window)),
            ("json", json.dumps(window)[1:-1]),
            ("url", quote(window, safe="")),
        ):
            case(
                f"mnemonic-{lang}-{dialect}",
                f"{lang} word sequence in {dialect} form",
                "The original output spans must survive Unicode normalization or escape decoding.",
                words(sample),
                text,
            )
        if language == "chinese_simplified":
            case(
                "mnemonic-unspaced-han",
                "Chinese recovery words without spaces",
                "The word list uses single Han characters.",
                words(sample),
                window.replace(" ", ""),
            )
        if language in ("french", "spanish", "turkish"):
            plain = "".join(
                c for c in unicodedata.normalize("NFKD", window) if not unicodedata.combining(c)
            )
            case(
                f"mnemonic-{lang}-accents",
                f"{lang} words with accents removed",
                "An input method may omit combining marks.",
                words(sample),
                plain,
            )
    seed64 = Mnemonic.to_seed(phrase, passphrase="PUBLIC-FIXTURE")
    case(
        "seed-tail",
        "Trailing half of a BIP-39 seed",
        "Unlike a keypair, the second half of a seed is also private.",
        [{"seed": seed64.hex()}],
        seed64[32:].hex(),
    )
    master_xprv = Mnemonic.to_hd_master_key(seed64)
    master_hex = hmac.digest(b"Bitcoin seed", seed64, "sha512")[:32].hex()
    case(
        "derived-master",
        "Separately registered mnemonic and derived key",
        "At the wallet boundary, register outputs alongside the phrase.",
        words(phrase) + [{"seed": seed64.hex()}] + key(master_xprv),
        master_hex,
    )
    # Without a passphrase the seed and master key follow from the phrase alone.
    open_seed = Mnemonic.to_seed(phrase, passphrase="")
    open_master = hmac.digest(b"Bitcoin seed", open_seed, "sha512")
    open_xprv = Mnemonic.to_hd_master_key(open_seed)
    open_pub = SigningKey.from_string(open_master[:32], curve=SECP256k1).verifying_key
    open_xpub = checked(
        bytes.fromhex("0488b21e") + bytes(9) + open_master[32:] + open_pub.to_string("compressed")
    )
    for slug, name, value, public in (
        ("phrase-seed", "Seed derived from a registered phrase", open_seed.hex(), False),
        ("phrase-master", "Master xprv derived from a registered phrase", open_xprv, False),
        (
            "phrase-master-hex",
            "Master key derived from a registered phrase",
            open_master[:32].hex(),
            False,
        ),
        ("phrase-master-public", "Master xpub of a registered phrase", open_xpub, True),
    ):
        case(
            slug,
            name,
            "Register only the phrase: the BIP-39 seed and the master key follow from it, the xpub stays public.",
            words(phrase),
            value,
            public=public,
        )
    OUT.write_text(
        json.dumps(
            dict(schema_version=1, category="wallet", cases=rows), indent=2, ensure_ascii=True
        )
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
