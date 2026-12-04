#!/usr/bin/env python3
"""
Lab 18 - LFSR Cracking (CSS-style divide-and-conquer attack)

Model (from the lab diagram):
  - Reg1: 12 bits, taps at bits 2 and 7   (bits numbered 1..N from the LEFT)
  - Reg2: 19 bits, taps at bits 5 and 11
  - Each clock: output the rightmost bit, shift right,
                new leftmost bit = bit[tapA] XOR bit[tapB]
  - 8 output bits -> 1 byte from each register
  - keystream byte = (byte1 + byte2) mod 255
  - flag.enc = flag.png XOR keystream

Usage:
  python3 lfsr_crack.py crack flag.enc            # try all conventions, write flag_dec.png
  python3 lfsr_crack.py selftest                  # generate a fake PNG, encrypt, crack it
"""
import sys, os, zlib, struct, itertools

PNG_HEADER = bytes.fromhex("89504E470D0A1A0A0000000D49484452")  # 16 known bytes

R1_LEN, R1_TAPS = 12, (2, 7)
R2_LEN, R2_TAPS = 19, (5, 11)


class LFSR:
    def __init__(self, length, taps, state_bits):
        # state_bits: list of 0/1, index 0 = leftmost bit (bit 1 in the diagram)
        assert len(state_bits) == length
        self.n = length
        self.taps = [t - 1 for t in taps]       # convert to 0-indexed
        self.s = list(state_bits)

    def clock(self):
        out = self.s[-1]                         # rightmost bit leaves
        fb = self.s[self.taps[0]] ^ self.s[self.taps[1]]
        self.s = [fb] + self.s[:-1]              # shift right, feedback enters on the left
        return out

    def next_byte(self, bit_order):
        bits = [self.clock() for _ in range(8)]
        if bit_order == "lsb":                   # first output bit -> bit 0 of the byte
            return sum(b << i for i, b in enumerate(bits))
        else:                                    # first output bit -> bit 7 of the byte
            return sum(b << (7 - i) for i, b in enumerate(bits))


def int_to_bits(x, n):
    """Integer -> list of bits, leftmost (index 0) = MSB."""
    return [(x >> (n - 1 - i)) & 1 for i in range(n)]


def keystream(s1, s2, n, bit_order="lsb", mod=255):
    r1 = LFSR(R1_LEN, R1_TAPS, int_to_bits(s1, R1_LEN))
    r2 = LFSR(R2_LEN, R2_TAPS, int_to_bits(s2, R2_LEN))
    return bytes((r1.next_byte(bit_order) + r2.next_byte(bit_order)) % mod for _ in range(n))


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def byte_to_outbits(v, bit_order):
    """Inverse of next_byte: byte value -> the 8 output bits in clock order."""
    if bit_order == "lsb":
        return [(v >> i) & 1 for i in range(8)]
    return [(v >> (7 - i)) & 1 for i in range(8)]


def crack(ct, bit_order="lsb", mod=255):
    """Return list of (s1, s2) candidates consistent with the 16 known PNG bytes."""
    ks = xor(ct[:16], PNG_HEADER)                # known keystream bytes
    found = []
    for s1 in range(1 << R1_LEN):                # 4096 guesses for Reg1
        r1 = LFSR(R1_LEN, R1_TAPS, int_to_bits(s1, R1_LEN))
        a = [r1.next_byte(bit_order) for _ in range(16)]

        # Reg2's first 3 output bytes follow from k = a + b (mod m)
        cands = []
        for i in range(3):
            b = (ks[i] - a[i]) % mod
            opts = [b]
            if mod == 255 and b == 0:
                opts.append(255)                 # 0 and 255 are the same mod 255
            if mod == 256:
                pass
            cands.append(opts)

        for b0, b1, b2 in itertools.product(*cands):
            outbits = byte_to_outbits(b0, bit_order) + byte_to_outbits(b1, bit_order) \
                      + byte_to_outbits(b2, bit_order)
            # First 19 output bits are the initial Reg2 bits, rightmost first
            state = list(reversed(outbits[:R2_LEN]))
            s2 = int("".join(map(str, state)), 2)
            if keystream(s1, s2, 16, bit_order, mod) == ks:
                found.append((s1, s2))
    return found


def looks_like_png(data):
    """Check that the IHDR chunk CRC is valid."""
    if data[:8] != PNG_HEADER[:8]:
        return False
    length = struct.unpack(">I", data[8:12])[0]
    chunk = data[12:16 + length]
    crc = struct.unpack(">I", data[16 + length:20 + length])[0]
    return zlib.crc32(chunk) & 0xffffffff == crc


def cmd_crack(path):
    ct = open(path, "rb").read()
    for bit_order, mod in itertools.product(("lsb", "msb"), (255, 256)):
        print(f"[*] bit_order={bit_order} mod={mod}")
        success = False
        for s1, s2 in crack(ct, bit_order, mod):
            pt = xor(ct, keystream(s1, s2, len(ct), bit_order, mod))
            ok = looks_like_png(pt)
            print(f"    candidate Reg1={s1:012b} Reg2={s2:019b}  IHDR CRC ok={ok}")
            if ok and not success:
                out = os.path.splitext(path)[0] + "_dec.png"
                open(out, "wb").write(pt)
                print(f"[+] Key found. Decrypted image written to {out}")
                success = True
        if success:
            return   # all equivalent keys for this convention were listed above
    print("[-] No key found - check tap numbering / bit order / output conventions.")


def make_fake_png():
    w = h = 4
    raw = b"".join(b"\x00" + bytes([255, 0, 0] * w) for _ in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (PNG_HEADER[:8] + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def cmd_selftest():
    import random
    png = make_fake_png()
    s1, s2 = random.randrange(1, 1 << 12), random.randrange(1, 1 << 19)
    ct = xor(png, keystream(s1, s2, len(png)))
    open("test.enc", "wb").write(ct)
    print(f"[*] secret key: Reg1={s1:012b} Reg2={s2:019b}")
    cmd_crack("test.enc")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "crack":
        cmd_crack(sys.argv[2])
    elif len(sys.argv) >= 2 and sys.argv[1] == "selftest":
        cmd_selftest()
    else:
        print(__doc__)
