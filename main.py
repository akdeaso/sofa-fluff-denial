"""Entry gambar Sofa Fluff Denial.

Artwork: golden retriever duduk tegak bangga di tengah ledakan fluff
bantal sofa rust-oranye, dagu naik, tatapan polos ke samping. Bukti
menempel di pelaku: wig fluff di kepala, kumis fluff besar di moncong,
gumpalan fluff di dada dan kaki depan, potongan kain bantal robek
tersangkut di kalungnya. Di belakangnya sofa menganga dengan celah
kosong bekas bantal, dan cangkang bantal yang robek tergeletak di
kedua sisi titik duduknya. Judul alibinya: "The Cushion Sneezed,
Margaret. I Said Bless You."

Program ini memeriksa entry.png di sampingnya (PNG utuh 1024x1024,
maks 1 MiB, CRC tiap chunk valid) lalu menyalinnya apa adanya ke
$MAKEFUN_OUTPUT_DIR/entry.png (default /output/entry.png) secara
atomik, dan memverifikasi byte hasil salinan identik dengan sumber.
"""

import os
import struct
import sys
import zlib
from pathlib import Path

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 1_048_576
EXPECTED = (1024, 1024)
# Kombinasi bit depth yang sah per color type menurut spek PNG.
VALID_BIT_DEPTHS = {
    0: (1, 2, 4, 8, 16),  # grayscale
    2: (8, 16),  # truecolour
    3: (1, 2, 4, 8),  # indexed-colour
    4: (8, 16),  # grayscale + alpha
    6: (8, 16),  # truecolour + alpha
}


class EntryError(Exception):
    pass


def check_png(data):
    if len(data) > MAX_BYTES:
        raise EntryError(f"entry.png {len(data)} byte, melebihi {MAX_BYTES}")
    if not data.startswith(PNG_SIGNATURE):
        raise EntryError("entry.png bukan PNG (signature salah)")
    pos = len(PNG_SIGNATURE)
    dims = None
    seen_ihdr = False
    seen_idat = False
    seen_iend = False
    while pos < len(data):
        if pos + 8 > len(data):
            raise EntryError(f"chunk PNG terpotong di offset {pos}")
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        if not ctype.isalpha():
            raise EntryError(f"tipe chunk tidak valid {ctype!r} di offset {pos}")
        end = pos + 8 + length
        if end + 4 > len(data):
            raise EntryError(
                f"chunk {ctype!r} di offset {pos} melewati akhir berkas"
            )
        payload = data[pos + 8:end]
        (crc_stored,) = struct.unpack(">I", data[end:end + 4])
        if zlib.crc32(ctype + payload) & 0xFFFFFFFF != crc_stored:
            raise EntryError(f"CRC chunk {ctype!r} di offset {pos} tidak cocok")
        if not seen_ihdr and ctype != b"IHDR":
            raise EntryError(
                f"IHDR harus chunk pertama, ditemukan {ctype!r} di offset {pos}"
            )
        if ctype == b"IHDR":
            if seen_ihdr:
                raise EntryError(f"IHDR ganda di offset {pos}")
            if length != 13:
                raise EntryError(
                    f"panjang IHDR {length} di offset {pos}, harus 13"
                )
            seen_ihdr = True
            width, height, bit_depth, color_type, compression, filtering, interlace = (
                struct.unpack(">IIBBBBB", payload)
            )
            dims = (width, height)
            if bit_depth not in VALID_BIT_DEPTHS.get(color_type, ()):
                raise EntryError(
                    f"bit depth {bit_depth} tidak sah untuk color type "
                    f"{color_type} di offset {pos}"
                )
            if compression != 0 or filtering != 0:
                raise EntryError(
                    f"compression/filter IHDR {compression}/{filtering} "
                    f"di offset {pos}, harus 0/0"
                )
            if interlace not in (0, 1):
                raise EntryError(
                    f"interlace IHDR {interlace} di offset {pos}, harus 0 atau 1"
                )
        elif ctype == b"IDAT":
            seen_idat = True
        elif ctype == b"IEND":
            if length != 0:
                raise EntryError(f"panjang IEND {length} di offset {pos}, harus 0")
            seen_iend = True
            pos = end + 4
            break
        pos = end + 4
    if dims != EXPECTED:
        raise EntryError(f"dimensi {dims}, harus {EXPECTED}")
    if not seen_idat or not seen_iend:
        raise EntryError("PNG tidak lengkap (IDAT/IEND hilang)")
    if pos != len(data):
        raise EntryError(f"ada byte sisa setelah IEND di offset {pos}")


def main():
    src = Path(__file__).resolve().parent / "entry.png"
    data = src.read_bytes()
    check_png(data)
    out_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = out_dir / ".entry.png.tmp"
    try:
        with tmp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, out_dir / "entry.png")
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    if (out_dir / "entry.png").read_bytes() != data:
        raise EntryError("hasil salinan tidak identik dengan sumber")
    print(f"entry.png OK: {len(data)} byte, 1024x1024 -> {out_dir / 'entry.png'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EntryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
