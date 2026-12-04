# LFSR Cracking – Breaking a Dual-LFSR PRNG

Python tool that cracks a 31-bit dual-LFSR PRNG in under a second using PNG header known-plaintext and a 2^12 brute force.

Lab 18 for *Secure Communication and Cryptography*.

## The Cipher

An image (`flag.png`) is encrypted by XOR-ing it with a keystream from two linear-feedback shift registers:

| | Register 1 | Register 2 |
|---|---|---|
| Length | 12 bits | 19 bits |
| Taps (numbered from the left, starting at 1) | bits 2 and 7 | bits 5 and 11 |

- Each clock, the rightmost bit is output. The register then shifts right, and the XOR of the two tap bits enters on the left.
- Every 8 clocks, each register produces one byte: `a` from Register 1 and `b` from Register 2.
- Keystream byte = `(a + b) mod 255`
- `flag.enc = flag.png XOR keystream`

The key is the initial state of both registers: 12 + 19 = 31 bits.

## The Attack

The attack uses the same divide-and-conquer approach that broke the DVD Content Scramble System (CSS) in 1999.

1. **Known plaintext.** Every PNG file starts with the same 16 bytes: the signature plus the IHDR chunk header. XOR-ing these with the first 16 bytes of `flag.enc` gives the first 16 keystream bytes.
2. **Brute-force Register 1 only.** There are just 2^12 = 4096 possible states.
3. **Derive Register 2's output.** For each guess, compute `b = (k - a) mod 255`. Because `0` and `255` are equal mod 255, both values are tried when `b = 0`.
4. **Recover Register 2's state directly.** Register 2 outputs its rightmost bit first, so its first 19 output bits are its initial state in reverse order.
5. **Verify.** Regenerate 16 keystream bytes from the candidate key and compare them with the known keystream.
6. **Decrypt and check.** Decrypt the whole file and confirm that the PNG chunk CRCs are valid.

This reduces the work from 2^31 guesses to 2^12.

## Usage

Requires Python 3. No external packages are needed.

```bash
# Crack the challenge file and write flag_dec.png
python3 lfsr_crack.py crack flag.enc

# Self-test: build a random PNG, encrypt it with a random key, then crack it
python3 lfsr_crack.py selftest
```

The script tries both bit orders (LSB-first and MSB-first) and both moduli (255 and 256), in case the conventions differ.

## Results

- Key recovered in about 0.5 seconds.
- The decrypted image is a valid 300×30 PNG. The CRCs of all its chunks match.
- **32 different keys produce an identical keystream.** Register 1's bits 8–12 and Register 2's bits 12–19 never reach a tap. They are shifted out within the first output byte and only affect the sum `a + b` there, so changes in one register can be cancelled by changes in the other. The effective key space is therefore smaller than 31 bits.

## Takeaway

LFSRs are linear, and their output directly exposes their internal state. Combining two of them by addition does not help much when each can be attacked separately. File formats with fixed headers supply all the known plaintext an attacker needs. Use a vetted stream cipher such as ChaCha20 instead.
