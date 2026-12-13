"""Minimal ASN.1 DER reading and writing for the Kerberos messages the Live service exchanges."""

from __future__ import annotations

from dataclasses import dataclass, field

UNIVERSAL, APPLICATION, CONTEXT, PRIVATE = 0, 1, 2, 3
CLASS_NAMES = {UNIVERSAL: "U", APPLICATION: "APP", CONTEXT: "CTX", PRIVATE: "PRIV"}
UNIVERSAL_NAMES = {
    1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL", 6: "OID",
    16: "SEQUENCE", 17: "SET", 24: "GeneralizedTime", 27: "GeneralString",
}


@dataclass
class Node:
    cls: int
    constructed: bool
    tag: int
    value: bytes = b""
    children: list["Node"] = field(default_factory=list)

    def child(self, tag: int) -> "Node | None":
        """The [tag] context child of a SEQUENCE, unwrapped to its single inner value."""
        for c in self.children:
            if c.cls == CONTEXT and c.tag == tag:
                return c.children[0] if c.constructed and c.children else c
        return None

    def int(self) -> int:
        return int.from_bytes(self.value, "big", signed=True) if self.value else 0

    def text(self) -> str:
        return self.value.decode("latin-1")


class DerError(ValueError):
    pass


def _read(data: bytes, at: int) -> tuple[Node, int]:
    if at + 2 > len(data):
        raise DerError("truncated header")
    first = data[at]
    cls, constructed, tag = first >> 6, bool(first & 0x20), first & 0x1F
    at += 1
    if tag == 0x1F:
        tag = 0
        while True:
            b = data[at]
            at += 1
            tag = tag << 7 | (b & 0x7F)
            if not b & 0x80:
                break
    length = data[at]
    at += 1
    if length & 0x80:
        n = length & 0x7F
        if not n or n > 4 or at + n > len(data):
            raise DerError("bad length")
        length = int.from_bytes(data[at:at + n], "big")
        at += n
    end = at + length
    if end > len(data):
        raise DerError("truncated value")
    node = Node(cls, constructed, tag, data[at:end])
    if constructed:
        inner = at
        while inner < end:
            child, inner = _read(data, inner)
            node.children.append(child)
    return node, end


def decode(data: bytes) -> Node:
    node, end = _read(data, 0)
    if end != len(data):
        raise DerError(f"{len(data) - end} trailing bytes")
    return node


def decode_prefix(data: bytes) -> tuple[Node, int]:
    """The first DER value in data and the length it takes; trailing bytes are allowed."""
    return _read(data, 0)


def dump(node: Node, indent: int = 0) -> str:
    pad = "  " * indent
    name = UNIVERSAL_NAMES.get(node.tag, str(node.tag)) if node.cls == UNIVERSAL else \
        f"[{CLASS_NAMES[node.cls]} {node.tag}]"
    if node.constructed:
        lines = [f"{pad}{name}"]
        lines += [dump(c, indent + 1) for c in node.children]
        return "\n".join(lines)
    v = node.value
    if node.cls == UNIVERSAL and node.tag == 2:
        shown = str(node.int())
    elif node.cls == UNIVERSAL and node.tag in (24, 27) or (v and all(32 <= b < 127 for b in v)):
        shown = repr(v.decode("latin-1"))
    else:
        shown = v[:64].hex() + ("..." if len(v) > 64 else "") + f" ({len(v)} bytes)"
    return f"{pad}{name} {shown}"


# Writing.

def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(first: int, body: bytes) -> bytes:
    return bytes([first]) + _length(len(body)) + body


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def ctx(tag: int, body: bytes) -> bytes:
    return tlv(0xA0 | tag, body)


def app(tag: int, body: bytes) -> bytes:
    return tlv(0x60 | tag, body)


def integer(value: int) -> bytes:
    n = max(1, (value.bit_length() + 8) // 8)
    return tlv(0x02, value.to_bytes(n, "big", signed=True))


def octets(value: bytes) -> bytes:
    return tlv(0x04, value)


def general_string(value: str) -> bytes:
    return tlv(0x1B, value.encode("latin-1"))


def generalized_time(value: str) -> bytes:
    return tlv(0x18, value.encode("ascii"))


def bit_string(value: int, bits: int = 32) -> bytes:
    return tlv(0x03, b"\x00" + value.to_bytes(bits // 8, "big"))
