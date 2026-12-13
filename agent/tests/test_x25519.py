import base64

from mtagent.x25519 import public_from_private, x25519_base


def test_rfc7748_vectors():
    # RFC 7748 §6.1 (Alice and Bob)
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    assert x25519_base(a).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    assert x25519_base(b).hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"


def test_routeros_key_pair():
    # pair read from RouterOS 7.24.8 (CHR lab): /interface wireguard print
    priv = "kHbfbELS2kADawUa7bWmBCMp3pKJyRcVWRp3UqCTNms="
    assert public_from_private(priv) == "5FH5lNI7gldscBNCX3de85Jn6H92J94WclEg2fmucW4="


def test_not_a_key():
    assert public_from_private("nope") is None
    assert public_from_private(base64.b64encode(b"short").decode()) is None
