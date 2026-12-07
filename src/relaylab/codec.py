import hashlib
import hmac
import struct
from aioice import stun


for entry in [(0x0013, "DATA", stun.pack_bytes, stun.unpack_bytes),
              (0x8023, "ALTERNATE-SERVER", stun.pack_address, stun.unpack_address)]:
    stun.ATTRIBUTES_BY_TYPE[entry[0]] = entry
    stun.ATTRIBUTES_BY_NAME[entry[1]] = entry


def key_for(username, realm, password):

    return hashlib.md5(f"{username}:{realm}:{password}".encode("ascii")).digest()


def decode(data, key=None):
    if len(data) < 20 or len(data) + 28 > 1200:
        raise ValueError("invalid STUN size")
    typ, length, cookie = struct.unpack("!HHI", data[:8])
    if typ & 0xC000 or cookie != stun.COOKIE or length % 4 or length + 20 != len(data):
        raise ValueError("invalid STUN header")
    pos, seen, mi, error_code = 20, set(), None, None
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError("truncated TLV")
        attr, size = struct.unpack("!HH", data[pos:pos + 4])
        end = pos + 4 + size
        padded_end = end + (-size % 4)
        if padded_end > len(data):
            raise ValueError("truncated TLV/padding")
        if attr in seen:
            raise ValueError("duplicate attribute in lab response")
        if mi is not None and attr != 0x8028:
            raise ValueError("unprotected attribute after integrity")
        if attr < 0x8000 and attr not in stun.ATTRIBUTES_BY_TYPE:
            raise ValueError("unknown comprehension-required attribute")
        if attr == 0x0008:
            if size != 20:
                raise ValueError("invalid integrity length")
            mi = pos
            if key is not None and not hmac.compare_digest(
                    data[pos + 4:end], stun.message_integrity(data[:pos], key)):
                raise ValueError("bad integrity")
        if attr == 0x8028 and (size != 4 or padded_end != len(data)):
            raise ValueError("fingerprint must be last")
        if attr in (0x0012, 0x0016, 0x0020):
            if size != 8 or data[pos + 4:pos + 6] != b"\x00\x01":
                raise ValueError("only valid IPv4 XOR addresses are supported")
        if attr == 0x0009:
            if size < 4:
                raise ValueError("invalid error")
            high, low = data[pos + 6] & 7, data[pos + 7]
            if not 3 <= high <= 6 or low > 99:
                raise ValueError("invalid error code")
            error_code = high * 100 + low
        seen.add(attr)
        pos = padded_end
    if key is not None and mi is None:
        raise ValueError("missing integrity")
    result = stun.parse_message(data)
    if error_code is not None:
        result.attributes["ERROR-CODE"] = (error_code, result.attributes["ERROR-CODE"][1])
    return result


def message(method, cls=stun.Class.REQUEST, attrs=None, key=None, tid=None):
    msg = stun.Message(method, cls, transaction_id=tid, attributes=dict(attrs or {}))
    if key is not None:
        msg.add_message_integrity(key)
    return msg
