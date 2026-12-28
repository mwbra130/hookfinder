import binascii, os, re, shutil, subprocess, time, zlib
from pathlib import Path

from .export_patch import _classify as _export_classify

AD_SIGNALS = ("adview", "interstitialad", "admob", "applovin", "unityads", "ironsource",
              "chartboost", "vungle", "pangle", "mintegral", "adrequest", "loadad", "showad")
TELEMETRY_SIGNALS = ("firebaseanalytics", "logevent", "crashlytics", "sentry", "amplitude",
                     "mixpanel", "appsflyer", "adjust", "segment", "posthog", "telemetry", "analytics")
UPDATE_SIGNALS = ("updateavailable", "checkforupdate", "forcedupdate", "forceupdate",
                  "appupdate", "inappupdate", "versioncheck", "pleaseupdate", "updateprompt")
SIGNIN_SIGNALS = ("signin", "sign-in", "login", "log-in", "oauth", "credentialmanager",
                  "googlesignin", "accountpicker")
CATEGORY_SIGNALS = {
    "ads": AD_SIGNALS,
    "telemetry": TELEMETRY_SIGNALS,
    "update": UPDATE_SIGNALS,
    "signin": SIGNIN_SIGNALS,
    "all": AD_SIGNALS + TELEMETRY_SIGNALS + UPDATE_SIGNALS + SIGNIN_SIGNALS,
}
UI_DUMP_PATH = "/sdcard/hookfinder_ui.xml"
# Android application IDs are ASCII-only; \w would accept "com.exämple".
PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+")
MAX_FLIP = 2**31 - 1
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

def _png_pass_dims(width, height, interlace):
    """(pass_width, pass_height) per pass: one full-size pass when
    non-interlaced, else the seven Adam7 passes (zero width/height
    passes contribute no rows)."""
    if interlace == 0:
        return [(width, height)]
    dims = []
    for x0, y0, dx, dy in ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8),
                           (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2),
                           (0, 1, 1, 2)):
        pw = (width - x0 + dx - 1) // dx if width > x0 else 0
        ph = (height - y0 + dy - 1) // dy if height > y0 else 0
        dims.append((pw, ph))
    return dims

def _valid_png_idat(idat_parts, width, height, bit_depth, color_type,
                    interlace, palette_entries=None, used_indices=None):
    """The concatenated IDAT payload must be exactly one zlib stream
    decompressing to exactly the scanline bytes IHDR implies, with a
    filter byte 0-4 at the start of every row. Sub-byte depths
    (grayscale/palette at 1/2/4 bits) pack pixels, so row bytes
    round up. Palette indices (including sub-byte and Adam7 rows,
    ignoring padding bits at each row end) must name a PLTE entry.
    Decompression is streamed in bounded chunks and capped at
    expected+1 bytes, so a huge IHDR or a zip-bomb IDAT cannot force
    a huge allocation: output past the expected size fails as soon
    as it appears."""
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    bits_per_pixel = channels * bit_depth
    dims = _png_pass_dims(width, height, interlace)
    def row_len(pw):
        return 1 + (pw * bits_per_pixel + 7) // 8
    expected = sum(ph * row_len(pw) for pw, ph in dims if pw and ph)
    if expected <= 0:
        return False
    if color_type == 3 and not palette_entries:
        return False
    # When PLTE holds every index the depth can encode, the range
    # check below can never fail; skip the per-pixel walk then
    # (unless the caller needs the used-index set for hIST).
    check_palette = color_type == 3 \
        and palette_entries < 2 ** bit_depth
    walk_palette = color_type == 3 \
        and (check_palette or used_indices is not None)
    def rows():
        for pw, ph in dims:
            if pw and ph:
                for _ in range(ph):
                    yield pw, row_len(pw)
    row_iter = rows()
    decomp = zlib.decompressobj()
    total = 0
    cur = next(row_iter, None)
    cur_pw, cur_row = cur if cur else (0, None)
    row_pos = 0  # bytes consumed within the current row
    pixels_seen = 0  # palette pixels consumed within the current row
    try:
        for part in idat_parts:
            data = bytes(part)
            while data:
                if decomp.eof:
                    return False  # bytes after the zlib stream ended
                # Cap output at expected+1 overall: one byte past the
                # exact scanline size already proves it wrong.
                cap = min(1 << 20, expected + 1 - total)
                if cap <= 0:
                    return False
                chunk = decomp.decompress(data, cap)
                data = decomp.unconsumed_tail
                if not chunk:
                    break
                total += len(chunk)
                if total > expected:
                    return False
                off = 0
                while off < len(chunk):
                    if cur_row is None:
                        return False
                    if row_pos == 0 and chunk[off] > 4:
                        return False  # filter byte must be 0-4
                    take = min(cur_row - row_pos, len(chunk) - off)
                    if walk_palette:
                        # Walk this row segment byte by byte: the
                        # first byte of a row is the filter, the rest
                        # pack palette indices MSB-first. Padding
                        # bits past the pass width are ignored.
                        mask = (1 << bit_depth) - 1
                        for byte in chunk[off:off + take]:
                            if row_pos == 0:
                                row_pos = 1
                                continue
                            if bit_depth == 8:
                                if byte >= palette_entries:
                                    return False
                                if used_indices is not None:
                                    used_indices.add(byte)
                                pixels_seen += 1
                            else:
                                for shift in range(8 - bit_depth, -1,
                                                   -bit_depth):
                                    if pixels_seen >= cur_pw:
                                        break
                                    index = (byte >> shift) & mask
                                    if index >= palette_entries:
                                        return False
                                    if used_indices is not None:
                                        used_indices.add(index)
                                    pixels_seen += 1
                            row_pos += 1
                    else:
                        row_pos += take
                    off += take
                    if row_pos == cur_row:
                        cur = next(row_iter, None)
                        cur_pw, cur_row = cur if cur else (0, None)
                        row_pos = 0
                        pixels_seen = 0
            if decomp.unused_data:
                return False  # trailing garbage after the zlib stream
    except zlib.error:
        return False
    return decomp.eof and total == expected and cur_row is None

_PNG_CRITICAL = {b"IHDR", b"PLTE", b"IDAT", b"IEND"}
_PNG_SINGLETONS = {b"PLTE", b"gAMA", b"cHRM", b"sRGB", b"iCCP",
                   b"sBIT", b"bKGD", b"hIST", b"tRNS", b"pHYs", b"tIME",
                   # PNG Third Edition / APNG singletons.
                   b"acTL", b"cICP", b"mDCV", b"cLLI", b"eXIf"}
# Must precede PLTE (and therefore IDAT) when present.
_PNG_BEFORE_PLTE = {b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT",
                    b"cICP", b"mDCV", b"cLLI"}
# Must follow PLTE when one is present, and precede IDAT.
_PNG_AFTER_PLTE = {b"bKGD", b"hIST", b"tRNS"}
_PNG_BEFORE_IDAT = (_PNG_BEFORE_PLTE | _PNG_AFTER_PLTE
                    | {b"PLTE", b"pHYs", b"sPLT", b"eXIf", b"acTL"})
_PNG_FIXED_LENGTHS = {b"gAMA": 4, b"cHRM": 32, b"sRGB": 1,
                      b"pHYs": 9, b"tIME": 7, b"acTL": 8, b"cICP": 4,
                      b"mDCV": 24, b"cLLI": 8, b"fcTL": 26}

def _valid_png_keyword(keyword):
    """Text/profile keywords (tEXt/zTXt/iTXt/iCCP/sPLT names) are
    printable Latin-1: 32-126 and 161-255, so C1 controls and the
    non-breaking space (160) are out, with no leading/trailing or
    doubled spaces."""
    return 1 <= len(keyword) <= 79 \
        and keyword[:1] != b" " and keyword[-1:] != b" " \
        and b"  " not in keyword \
        and all(32 <= b <= 126 or 161 <= b <= 255 for b in keyword)

def _valid_png_latin1_text(text):
    """tEXt/zTXt text: printable Latin-1 plus newline, no NUL.
    Empty text is legal."""
    return all(b == 10 or 32 <= b <= 126 or 161 <= b <= 255
               for b in text)

def _valid_png_utf8_text(text):
    """iTXt translated keyword / text: UTF-8, no zero bytes, no
    C0/C1 controls (newline allowed in text). Empty is legal."""
    if b"\x00" in text:
        return False
    try:
        decoded = bytes(text).decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch == "\n" or not (ord(ch) < 32 or 127 <= ord(ch) <= 159)
               for ch in decoded)

def _png_inflate_capped(payload):
    """One complete zlib stream, decompressed under a cap, or None.
    Trailing bytes after the stream end reject."""
    try:
        decomp = zlib.decompressobj()
        out = decomp.decompress(payload, (32 << 20) + 1)
    except zlib.error:
        return None
    if not decomp.eof or decomp.unused_data or len(out) > 32 << 20:
        return None
    return out

_BCP47_GRANDFATHERED = {
    "en-gb-oed", "i-ami", "i-bnn", "i-default", "i-enochian",
    "i-hak", "i-klingon", "i-lux", "i-mingo", "i-navajo", "i-pwn",
    "i-tao", "i-tay", "i-tsu", "sgn-be-fr", "sgn-be-nl",
    "sgn-ch-de", "art-lojban", "cel-gaulish", "no-bok", "no-nyn",
    "zh-guoyu", "zh-hakka", "zh-min", "zh-min-nan", "zh-xiang",
}

def _valid_bcp47(tag):
    """Well-formed BCP 47 language tag (grammar only, no registry
    lookup): langtag / privateuse / grandfathered per RFC 5646.
    A bare singleton (``x``, ``en-u``), a numeric or one-letter
    primary language (``123``, ``e``), or a subtag over 8 chars
    is not well-formed."""
    if not tag or not tag.isascii():
        return False
    try:
        text = bytes(tag).decode("ascii")
    except UnicodeDecodeError:
        return False
    if text.lower() in _BCP47_GRANDFATHERED:
        return True
    parts = text.split("-")
    if any(not 1 <= len(part) <= 8 or not part.isalnum()
           for part in parts):
        return False
    if parts[0].lower() == "x":
        return len(parts) >= 2  # privateuse needs a subtag
    pos = 0
    language = parts[pos]
    if not language.isalpha() or len(language) == 1:
        return False
    pos += 1
    if len(language) <= 3:
        # Optional extlang: up to three 3-letter subtags.
        extlang = 0
        while pos < len(parts) and extlang < 3 \
                and len(parts[pos]) == 3 and parts[pos].isalpha():
            pos += 1
            extlang += 1
    # Optional script: 4 letters.
    if pos < len(parts) and len(parts[pos]) == 4 \
            and parts[pos].isalpha():
        pos += 1
    # Optional region: 2 letters or 3 digits.
    if pos < len(parts) and ((len(parts[pos]) == 2
                              and parts[pos].isalpha())
                             or (len(parts[pos]) == 3
                                 and parts[pos].isdigit())):
        pos += 1
    # Variants: 5-8 alphanumerics, or a digit plus 3.
    variants = set()
    while pos < len(parts) and (5 <= len(parts[pos]) <= 8
                                or (len(parts[pos]) == 4
                                    and parts[pos][0].isdigit())):
        variant = parts[pos].lower()
        if variant in variants:
            return False
        variants.add(variant)
        pos += 1
    # Extensions: a singleton (not x) plus 2-8 char subtags.
    singletons = set()
    while pos < len(parts) and len(parts[pos]) == 1 \
            and parts[pos].lower() != "x":
        singleton = parts[pos].lower()
        if singleton in singletons:
            return False
        singletons.add(singleton)
        pos += 1
        start = pos
        while pos < len(parts) and 2 <= len(parts[pos]) <= 8:
            pos += 1
        if pos == start:
            return False  # extension with no subtag, e.g. en-u
    # Optional private use at the end.
    if pos < len(parts) and parts[pos].lower() == "x":
        pos += 1
        if pos >= len(parts):
            return False
        while pos < len(parts):
            pos += 1  # each already checked 1-8 alphanumerics
    return pos == len(parts)

def _valid_png_text(ctype, data, color_type=None):
    """Keyword/text chunk structure (tEXt/zTXt/iTXt/iCCP/sPLT):
    a 1-79 byte printable-Latin-1 keyword, NUL separator, then the
    payload the type promises. Unknown ancillary chunks are not
    checked here."""
    nul = data.find(b"\x00")
    if nul < 0 or not _valid_png_keyword(bytes(data[:nul])):
        return False
    rest = bytes(data[nul + 1:])
    if ctype == b"tEXt":
        return _valid_png_latin1_text(rest)
    if ctype == b"zTXt":
        if len(rest) < 2 or rest[0] != 0:
            return False  # compression method must be deflate (0)
        out = _png_inflate_capped(rest[1:])
        # Empty text is legal; non-empty must pass the same
        # Latin-1 rules as tEXt.
        return out is not None and _valid_png_latin1_text(out)
    if ctype == b"iCCP":
        if len(rest) < 2 or rest[0] != 0:
            return False
        out = _png_inflate_capped(rest[1:])
        if out is None:
            return False
        # Basic ICC profile structure: 128-byte header whose size
        # field is the profile length, with the 'acsp' signature
        # at offset 36. Empty or arbitrary bytes are not a profile.
        # The header colour-space signature (offset 16) must match
        # the image: RGB for colour types 2/3/6, GRAY for 0/4.
        if len(out) < 128 \
                or int.from_bytes(out[0:4], "big") != len(out) \
                or out[36:40] != b"acsp":
            return False
        if color_type is not None:
            want = b"GRAY" if color_type in (0, 4) else b"RGB "
            if out[16:20] != want:
                return False
        return True
    if ctype == b"sPLT":
        if len(rest) < 1 or rest[0] not in (8, 16):
            return False
        entry = 6 if rest[0] == 8 else 10
        # Zero entries is legal: the remaining length (0) is
        # divisible by the entry size.
        if (len(rest) - 1) % entry:
            return False
        # Entries appear in decreasing frequency order; the
        # frequency is the last 2 bytes of each entry.
        frequencies = [int.from_bytes(
            rest[1 + i + entry - 2:1 + i + entry], "big")
            for i in range(0, len(rest) - 1, entry)]
        return all(a >= b for a, b in zip(frequencies,
                                          frequencies[1:]))
    if ctype == b"iTXt":
        # Compression flag 0/1; the method byte must be 0 only when
        # compressed -- decoders ignore it for uncompressed text.
        if len(rest) < 2 or rest[0] not in (0, 1) \
                or (rest[0] == 1 and rest[1] != 0):
            return False
        lang_end = rest.find(b"\x00", 2)
        if lang_end < 0:
            return False
        # Language tag: empty, or a well-formed BCP 47 tag.
        lang = rest[2:lang_end]
        if lang and not _valid_bcp47(lang):
            return False
        trans_end = rest.find(b"\x00", lang_end + 1)
        if trans_end < 0:
            return False
        if not _valid_png_utf8_text(rest[lang_end + 1:trans_end]):
            return False
        text = rest[trans_end + 1:]
        if rest[0] == 1:
            text = _png_inflate_capped(text)
            if text is None:
                return False
        return _valid_png_utf8_text(text)
    return True


def _png_samples_in_range(data, bit_depth):
    """bKGD/tRNS sample values are stored in 2 bytes each but must
    lie in 0 .. 2**bit_depth - 1 for the image bit depth."""
    limit = (1 << bit_depth) - 1
    return all(int.from_bytes(data[i:i + 2], "big") <= limit
               for i in range(0, len(data) - 1, 2))

def _valid_png_exif(data):
    """eXIf payload is a TIFF stream: byte-order mark, magic 42,
    then an IFD chain that actually walks. Every IFD (the chain
    via next-IFD offsets, plus Exif/GPS/Interoperability/SubIFD
    pointer tags) must land inside the payload on a word boundary
    with room for its entry count, entries, and next offset; every
    entry must carry a known TIFF type whose value either fits the
    inline 4-byte field or points inside the payload; and no IFD
    may be visited twice, so a cyclic chain rejects instead of
    looping."""
    if len(data) < 8:
        return False
    if data[:2] == b"II":
        endian = "little"
    elif data[:2] == b"MM":
        endian = "big"
    else:
        return False
    if int.from_bytes(data[2:4], endian) != 42:
        return False
    first = int.from_bytes(data[4:8], endian)
    if first == 0:
        return False  # an Exif profile carries an IFD0
    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1,
                  8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
    visited = set()
    stack = [first]
    while stack:
        ifd = stack.pop()
        if ifd in visited or len(visited) >= 32 \
                or ifd % 2 or not 8 <= ifd <= len(data) - 2:
            return False
        visited.add(ifd)
        count = int.from_bytes(data[ifd:ifd + 2], endian)
        entries = ifd + 2
        entries_end = entries + count * 12
        if entries_end + 4 > len(data):
            return False
        for i in range(count):
            entry = entries + i * 12
            tag = int.from_bytes(data[entry:entry + 2], endian)
            etype = int.from_bytes(data[entry + 2:entry + 4], endian)
            ecount = int.from_bytes(data[entry + 4:entry + 8], endian)
            if etype not in type_sizes:
                return False
            total = type_sizes[etype] * ecount
            if total <= 4:
                raw = bytes(data[entry + 8:entry + 8 + total])
            else:
                offset = int.from_bytes(
                    data[entry + 8:entry + 12], endian)
                if offset < 8 or offset + total > len(data):
                    return False
                raw = bytes(data[offset:offset + total])
            if tag in (34665, 34853, 40965):
                # Exif / GPS / Interoperability IFD pointer: one
                # LONG (or IFD-type) offset.
                if etype not in (4, 13) or ecount != 1:
                    return False
                stack.append(int.from_bytes(raw, endian))
            elif tag == 330:
                # SubIFDs: an array of LONG/IFD offsets.
                if etype not in (4, 13):
                    return False
                for j in range(ecount):
                    stack.append(int.from_bytes(
                        raw[j * 4:j * 4 + 4], endian))
        next_ifd = int.from_bytes(
            data[entries_end:entries_end + 4], endian)
        if next_ifd:
            stack.append(next_ifd)
    return True

def _valid_png(png):
    """Magic/IHDR/IEND markers alone are not a screenshot: a screencap
    stream corrupted mid-transfer can keep head and tail bytes while
    losing the image. Walk the chunk structure instead: every chunk
    length must fit, every CRC must match, the first chunk must be a
    complete IHDR with dimensions within the PNG limit (2**31-1),
    IDAT chunks must be consecutive and hold a zlib stream that
    decompresses to exactly the implied scanlines (filter bytes
    0-4), and IEND must be the final chunk with nothing after it.
    Chunk-level spec rules also hold: PLTE required before IDAT for
    palette images (forbidden for grayscale), no unknown critical
    chunks, reserved bit (third type letter) uppercase, singleton
    chunks at most once, and known ancillary chunks in their
    required order with their required lengths."""
    if not isinstance(png, (bytes, bytearray)) or len(png) <= 100 \
            or not png.startswith(PNG_MAGIC):
        return False
    view = memoryview(png)
    pos = len(PNG_MAGIC)
    first = True
    ihdr_fields = None
    idat_parts = []
    idat_bytes = 0
    idat_ended = False
    seen = set()
    palette_entries = None
    after_plte_seen = False  # bKGD/hIST/tRNS before any PLTE
    deferred = {}  # chunk type -> data, checked once PLTE is known
    splt_names = set()  # sPLT palette names must be distinct
    actl_frames = None  # APNG frame count once acTL is seen
    fctl_count = 0
    apng_sequence = 0  # next fcTL/fdAT sequence number
    apng_frames = []  # frame dicts in fcTL order
    current_frame = None  # frame awaiting / receiving its data
    pre_idat_fctl = 0  # fcTL chunks before IDAT (at most one)
    gama_value = None  # checked against sRGB at IEND
    chrm_values = None  # ditto
    while pos < len(png):
        # Smallest chunk: 4 length + 4 type + 0 data + 4 CRC.
        if len(png) - pos < 12:
            return False
        length = int.from_bytes(png[pos:pos + 4], "big")
        ctype = bytes(png[pos + 4:pos + 8])
        if length > 0x7fffffff or not ctype.isalpha() \
                or not ctype.isascii() \
                or not 65 <= ctype[2] <= 90:
            return False  # reserved bit: third letter must be uppercase
        if 65 <= ctype[0] <= 90 and ctype not in _PNG_CRITICAL:
            return False  # unknown critical chunk: spec says reject
        if ctype in _PNG_SINGLETONS:
            if ctype in seen:
                return False
            seen.add(ctype)
        if ctype in _PNG_FIXED_LENGTHS \
                and length != _PNG_FIXED_LENGTHS[ctype]:
            return False
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(png):
            return False
        stored_crc = int.from_bytes(png[data_end:crc_end], "big")
        if binascii.crc32(ctype + bytes(png[data_start:data_end])) \
                & 0xffffffff != stored_crc:
            return False
        data = png[data_start:data_end]
        if first:
            if ctype != b"IHDR" or length != 13:
                return False
            ihdr = data
            width = int.from_bytes(ihdr[0:4], "big")
            height = int.from_bytes(ihdr[4:8], "big")
            bit_depth, color_type = ihdr[8], ihdr[9]
            valid_depths = {0: (1, 2, 4, 8, 16), 2: (8, 16),
                            3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
            if not 1 <= width <= 0x7fffffff \
                    or not 1 <= height <= 0x7fffffff \
                    or bit_depth not in valid_depths.get(color_type, ()) \
                    or ihdr[10] != 0 or ihdr[11] != 0 \
                    or ihdr[12] not in (0, 1):
                return False
            ihdr_fields = (width, height, bit_depth, color_type, ihdr[12])
            pos = crc_end
            first = False
            continue
        if ctype == b"IHDR" or ihdr_fields is None:
            return False
        _w, _h, bit_depth, color_type, _interlace = ihdr_fields
        if idat_parts and ctype in _PNG_BEFORE_IDAT:
            return False  # these chunks must precede IDAT
        if palette_entries is not None and ctype in _PNG_BEFORE_PLTE:
            return False  # these chunks must precede PLTE
        if ctype == b"PLTE":
            if color_type in (0, 4) or after_plte_seen \
                    or length == 0 or length % 3:
                return False
            palette_entries = length // 3
            if palette_entries > 256 or (
                    color_type == 3
                    and palette_entries > 2 ** bit_depth):
                return False
        elif ctype in _PNG_AFTER_PLTE:
            if palette_entries is None:
                after_plte_seen = True
            deferred[ctype] = bytes(data)
            if ctype == b"tRNS":
                if color_type in (4, 6) or length == 0:
                    return False
                if color_type == 0 and length != 2:
                    return False
                if color_type == 2 and length != 6:
                    return False
                if color_type in (0, 2) and not _png_samples_in_range(
                        bytes(data), bit_depth):
                    return False
            elif ctype == b"bKGD":
                want = {0: 2, 2: 6, 3: 1, 4: 2, 6: 6}[color_type]
                if length != want:
                    return False
                if color_type != 3 and not _png_samples_in_range(
                        bytes(data), bit_depth):
                    return False
            elif ctype == b"hIST" and length % 2:
                return False
        elif ctype == b"sBIT":
            want = {0: 1, 2: 3, 3: 3, 4: 2, 6: 4}[color_type]
            limit = 8 if color_type == 3 else bit_depth
            if length != want or any(
                    not 1 <= b <= limit for b in data):
                return False
        elif ctype == b"sRGB":
            if data[0] > 3:
                return False
        elif ctype == b"gAMA":
            # PNG four-byte unsigned integer, and gamma is positive.
            gama_value = int.from_bytes(data, "big")
            if not 1 <= gama_value <= 0x7fffffff:
                return False
        elif ctype == b"cHRM":
            # Chromaticities are stored times 100000, so each
            # coordinate is at most 100000 and each x+y pair sums
            # to at most 100000 (CIE xy lies in the unit triangle).
            chrm_values = tuple(
                int.from_bytes(data[i:i + 4], "big")
                for i in range(0, 32, 4))
            if any(v > 100000 for v in chrm_values) or any(
                    chrm_values[i] + chrm_values[i + 1] > 100000
                    for i in range(0, 8, 2)):
                return False
        elif ctype == b"pHYs":
            # Pixels-per-unit are PNG four-byte unsigned integers.
            if data[8] > 1 or not 1 <= int.from_bytes(
                    data[0:4], "big") <= 0x7fffffff \
                    or not 1 <= int.from_bytes(
                        data[4:8], "big") <= 0x7fffffff:
                return False
        elif ctype == b"tIME":
            _year, month, day, hour, minute, second = \
                int.from_bytes(data[0:2], "big"), *data[2:7]
            if not 1 <= month <= 12 or not 1 <= day <= 31 \
                    or hour > 23 or minute > 59 or second > 60:
                return False
        elif ctype == b"acTL":
            actl_frames = int.from_bytes(data[0:4], "big")
            num_plays = int.from_bytes(data[4:8], "big")
            if not 1 <= actl_frames <= 0x7fffffff \
                    or num_plays > 0x7fffffff:
                return False  # PNG unsigned ints cap at 2**31-1
        elif ctype == b"cICP":
            primaries, transfer, matrix, full_range = data
            # H.273 code point 2 is "unspecified" for both
            # primaries and transfer function, and is legal.
            if primaries not in (1, 2, 4, 5, 6, 7, 8, 9, 10, 11,
                                 12, 22) \
                    or transfer not in (1, 2, 4, 5, 6, 7, 8, 9, 10,
                                        11, 12, 13, 14, 15, 16, 17,
                                        18) \
                    or matrix != 0 or full_range not in (0, 1):
                return False
        elif ctype == b"mDCV":
            coords = [int.from_bytes(data[i:i + 2], "big")
                      for i in range(0, 16, 2)]
            max_lum = int.from_bytes(data[16:20], "big")
            min_lum = int.from_bytes(data[20:24], "big")
            # Luminances are PNG four-byte unsigned integers.
            if any(c > 50000 for c in coords) \
                    or max_lum > 0x7fffffff or min_lum > 0x7fffffff \
                    or max_lum < min_lum:
                return False
        elif ctype == b"cLLI":
            max_cll = int.from_bytes(data[0:4], "big")
            max_fall = int.from_bytes(data[4:8], "big")
            # PNG four-byte unsigned integers; a zero value means
            # unknown, so the maxFALL <= maxCLL relation only
            # binds when both are actually known.
            if max_cll > 0x7fffffff or max_fall > 0x7fffffff \
                    or (max_cll and max_fall and max_fall > max_cll):
                return False
        elif ctype == b"eXIf":
            if not _valid_png_exif(bytes(data)):
                return False
        elif ctype == b"fcTL":
            # acTL need only precede IDAT (it may follow PLTE, and
            # a pre-IDAT fcTL may precede it), so a missing acTL is
            # judged at IEND, not here.
            if current_frame is not None \
                    and not current_frame["data_seen"]:
                return False  # previous frame never got its data
            seq = int.from_bytes(data[0:4], "big")
            fw = int.from_bytes(data[4:8], "big")
            fh = int.from_bytes(data[8:12], "big")
            fx = int.from_bytes(data[12:16], "big")
            fy = int.from_bytes(data[16:20], "big")
            if seq != apng_sequence or fw == 0 or fh == 0 \
                    or fx + fw > _w or fy + fh > _h \
                    or data[24] > 2 or data[25] > 1:
                return False
            before_idat = not idat_parts
            if before_idat:
                # The default image is the first frame: at most one
                # fcTL before IDAT, and it must cover the whole
                # IHDR image at offset (0, 0).
                if pre_idat_fctl or fctl_count \
                        or fw != _w or fh != _h or fx or fy:
                    return False
                pre_idat_fctl += 1
            current_frame = {"width": fw, "height": fh,
                             "before_idat": before_idat,
                             "data_seen": False, "parts": []}
            apng_frames.append(current_frame)
            apng_sequence += 1
            fctl_count += 1
        elif ctype == b"fdAT":
            # Sequence number plus frame data; the frame data may
            # be zero-length in one fdAT as long as the frame's
            # concatenated stream validates (like zero-length IDAT).
            if length < 4 or not idat_parts:
                return False  # APNG frame data without IDAT
            if current_frame is None or current_frame["before_idat"]:
                # fdAT before any fcTL, or for the default-image
                # frame (whose data is the IDAT stream).
                return False
            if int.from_bytes(data[0:4], "big") != apng_sequence:
                return False
            current_frame["parts"].append(
                view[data_start + 4:data_end])
            current_frame["data_seen"] = True
            apng_sequence += 1
        elif ctype in (b"tEXt", b"zTXt", b"iTXt", b"iCCP", b"sPLT"):
            if not _valid_png_text(ctype, data, color_type):
                return False
            if ctype == b"sPLT":
                name = bytes(data[:data.find(b"\x00")])
                if name in splt_names:
                    return False  # palette names must be distinct
                splt_names.add(name)
        if ctype == b"IDAT":
            if idat_ended:
                return False  # IDAT chunks must be consecutive
            if color_type == 3 and palette_entries is None:
                return False  # palette image without PLTE
            idat_parts.append(view[data_start:data_end])
            idat_bytes += length
            if current_frame is not None \
                    and current_frame["before_idat"]:
                current_frame["data_seen"] = True
        elif ctype == b"IEND":
            if length != 0 or crc_end != len(png) \
                    or idat_bytes == 0:
                return False
            if color_type == 3 and palette_entries is None:
                return False
            # Palette-relative checks deferred until PLTE was known
            # (ordering already guarantees PLTE came first if present).
            trns = deferred.get(b"tRNS")
            if trns is not None and color_type == 3 \
                    and len(trns) > palette_entries:
                return False
            bkgd = deferred.get(b"bKGD")
            if bkgd is not None and color_type == 3 \
                    and bkgd[0] >= palette_entries:
                return False
            hist = deferred.get(b"hIST")
            if hist is not None and (
                    palette_entries is None
                    or len(hist) != 2 * palette_entries):
                return False
            if b"mDCV" in seen and b"cICP" not in seen:
                # mDCV is supplemental metadata: a cICP chunk must
                # accompany it to establish the content colour space.
                return False
            if b"sRGB" in seen and (
                    gama_value not in (None, 45455)
                    or chrm_values not in (None, (
                        31270, 32900, 64000, 33000,
                        30000, 60000, 15000, 6000))):
                # With sRGB, companion gAMA/cHRM chunks shall carry
                # exactly the sRGB gamma/chromaticity values.
                return False
            if fctl_count and actl_frames is None:
                return False  # APNG frames but no acTL before IDAT
            if actl_frames is not None and (
                    fctl_count != actl_frames
                    or any(not frame["data_seen"]
                           for frame in apng_frames)):
                # Frame count must match acTL, and every frame
                # needs its data (IDAT for a default-image first
                # frame, fdAT for every other frame).
                return False
            used_indices = set() if color_type == 3 else None
            if not _valid_png_idat(
                    idat_parts, *ihdr_fields,
                    palette_entries=palette_entries,
                    used_indices=used_indices):
                return False
            # Each fdAT frame is the same zlib/filtered-scanline
            # stream as IDAT, at the fcTL dimensions with the
            # static image's depth/colour/interlace/palette.
            for frame in apng_frames:
                if frame["parts"] and not _valid_png_idat(
                        frame["parts"], frame["width"],
                        frame["height"], bit_depth, color_type,
                        _interlace,
                        palette_entries=palette_entries,
                        used_indices=used_indices):
                    return False
            if hist is not None and color_type == 3:
                # A histogram entry is nonzero for every palette
                # index the image data actually uses.
                for index in used_indices:
                    if int.from_bytes(
                            hist[2 * index:2 * index + 2],
                            "big") == 0:
                        return False
            return True
        elif idat_parts:
            idat_ended = True
        pos = crc_end
    return False
TESTABLE_ACTIONS = ("return-early", "return-void", "return-true",
                    "return-false", "return-null")

def valid_package(package):
    # fullmatch, not match+$: $ also matches before a trailing newline,
    # which would smuggle a line break into adb shell arguments.
    return isinstance(package, str) and bool(PACKAGE_RE.fullmatch(package))

def find_adb(settings=None):
    settings = settings or {}
    emu = settings.get("emulator", {}) if isinstance(settings, dict) else {}
    if emu.get("adb_path") and Path(str(emu["adb_path"])).exists():
        return str(emu["adb_path"])
    found = shutil.which("adb")
    if found: return found
    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    home = Path.home()
    roots += [str(home / "AppData/Local/Android/Sdk"), str(home / "Android/Sdk"),
              "C:/Android/Sdk", "/opt/android-sdk", "/usr/lib/android-sdk"]
    for r in roots:
        if not r: continue
        for cand in (Path(r) / "platform-tools" / "adb.exe", Path(r) / "platform-tools" / "adb"):
            if cand.exists(): return str(cand)
    return None

def find_emulator_bin(adb_path):
    if not adb_path: return None
    sdk = Path(adb_path).resolve().parent.parent
    for cand in (sdk / "emulator" / "emulator.exe", sdk / "emulator" / "emulator"):
        if cand.exists(): return str(cand)
    return shutil.which("emulator")

class Adb:
    """adb wrapper. When serial is set, every device command carries
    -s <serial> (devices/version are host commands and stay bare)."""
    def __init__(self, adb_path, timeout=30, serial=None):
        self.adb = adb_path; self.timeout = timeout; self.calls = []
        self.serial = serial
    def _argv(self, args):
        args = list(args)
        if self.serial and args and args[0] not in ("devices", "version", "connect", "disconnect", "kill-server", "start-server"):
            return ["-s", self.serial] + args
        return args
    def run(self, args, timeout=None, binary=False):
        argv = self._argv(args)
        self.calls.append(list(argv))
        try:
            proc = subprocess.run([self.adb] + argv, capture_output=True,
                                  timeout=timeout or self.timeout)
            out = proc.stdout if binary else proc.stdout.decode("utf-8", "replace")
            err = proc.stderr.decode("utf-8", "replace")
            return proc.returncode, out, err
        except subprocess.TimeoutExpired:
            return -1, b"" if binary else "", "timeout"
        except OSError as e:
            return -1, b"" if binary else "", str(e)
    def shell(self, *args, **kw):
        return self.run(["shell"] + list(args), **kw)

def signal_words(category, keywords=None):
    if isinstance(keywords, str):
        keywords = [keywords]  # never iterate a string per-character
    if keywords:
        words = tuple(dict.fromkeys(
            str(k).strip().lower().replace(" ", "") for k in keywords if str(k).strip()))
        if words:
            return words
    return CATEGORY_SIGNALS.get(category, ())

def signal_counts(text, category, keywords=None):
    low = (text or "").lower().replace(" ", "")
    return {w: low.count(w) for w in signal_words(category, keywords) if low.count(w)}

def verdict_for(baseline, run, category="ads"):
    """baseline/run: dicts with crashed, capture_ok/error, signals.

    worked requires baseline >= 3 and signals gone (0), or baseline >= 6
    cut to <=50% with a drop of at least 3. A small decrease is noise, not proof -> failed.
    Crashed/capture-broken baseline or capture-broken run -> inconclusive,
    never a false worked/failed."""
    if baseline.get("crashed"):
        return "inconclusive", "baseline run crashed; nothing to compare against"
    if baseline.get("capture_ok") is False:
        return "inconclusive", "baseline capture failed: " + str(baseline.get("capture_error", "unknown"))
    if run.get("capture_ok") is False:
        return "inconclusive", "capture failed: " + str(run.get("capture_error", "unknown"))
    if run.get("crashed"):
        return "crashed", "app crashed with this flip on"
    base_total = sum(baseline.get("signals", {}).values())
    run_total = sum(run.get("signals", {}).values())
    if base_total < 3:
        return "inconclusive", f"baseline signal too small to compare ({base_total} < 3)"
    if run_total == 0:
        return "worked", f"signals {base_total} -> 0"
    if base_total >= 6 and run_total * 2 <= base_total and base_total - run_total >= 3:
        return "worked", f"signals cut {base_total} -> {run_total} (<=50%, drop >=3)"
    if run_total < base_total:
        return "failed", f"signals only dipped {base_total} -> {run_total}; not a substantial cut"
    return "failed", f"signals unchanged {base_total} -> {run_total}"

def _clamp_int(value, lo, hi, default):
    try:
        if isinstance(value, bool):
            raise ValueError("bool")
        return max(lo, min(hi, int(value))), True
    except (TypeError, ValueError, OverflowError):
        return default, False

class EmulatorTester:
    def __init__(self, settings, category="ads", progress=None, adb_obj=None,
                 keywords=None, output_dir=None):
        self.settings = settings if isinstance(settings, dict) else {}
        self.category = category
        self.keywords = keywords
        self.progress = progress or (lambda stage, msg: None)
        emu = self.settings.get("emulator", {})
        self.emu = emu if isinstance(emu, dict) else {}
        self.adb = adb_obj
        self.adb_path = getattr(adb_obj, "adb", None) if adb_obj else find_adb(self.settings)
        if self.adb is None and self.adb_path:
            self.adb = Adb(self.adb_path)
        wait, wait_ok = _clamp_int(self.emu.get("wait_seconds", 6), 1, 60, 6)
        max_tier, tier_ok = _clamp_int(self.emu.get("max_tier", 3), 1, 5, 3)
        self.wait = wait
        self.max_tier = max_tier
        self.settings_error = None
        if not wait_ok or not tier_ok:
            self.settings_error = ("invalid emulator numeric settings "
                                   "(wait_seconds/max_tier must be numbers)")
        self.screenshots = bool(self.emu.get("screenshots", True))
        self.output_dir = str(self.emu.get("output_dir") or "").strip() or output_dir or None
        self._run_dir = None
        self.device_serial = None
        self.started_avd = None

    # -- device handling -------------------------------------------------
    def _online_devices(self):
        _rc, devices, _e = self.adb.run(["devices"], timeout=15)
        online = []
        for line in (devices or "").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                online.append(parts[0])
        return online, devices or ""

    def _wait_boot(self, timeout=180):
        deadline = time.time() + timeout
        while time.time() < deadline:
            rc, out, _e = self.adb.shell("getprop", "sys.boot_completed", timeout=15)
            if rc == 0 and (out or "").strip() == "1":
                return True
            time.sleep(2)
        return False

    def _ensure_device(self):
        """Return (serial, error). Reuses an online device; starts the AVD
        only when nothing is online, then waits for boot_completed."""
        online, devices = self._online_devices()
        wanted = str(self.emu.get("serial") or "").strip()
        if not online:
            avd = str(self.emu.get("avd_name") or "").strip()
            if avd:
                emu_bin = find_emulator_bin(self.adb_path)
                if not emu_bin:
                    return None, f"emulator binary not found to start AVD {avd}"
                args = [emu_bin, "-avd", avd, "-no-snapshot-save"]
                if self.emu.get("headless", True):
                    args += ["-no-window", "-no-audio"]
                try:
                    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL)
                except OSError as e:
                    return None, f"could not start AVD {avd}: {e}"
                self.started_avd = avd
                if wanted:
                    self._set_serial(wanted)  # wait-for-device carries -s
                deadline = time.time() + 180
                while time.time() < deadline:
                    if proc.poll() is not None:
                        return None, (f"AVD {avd} emulator process exited "
                                      f"(rc={proc.returncode}) before coming online")
                    online, devices = self._online_devices()
                    if online:
                        break
                    self.adb.run(["wait-for-device"], timeout=5)
                if online:
                    if wanted and wanted not in online:
                        return None, (f"AVD {avd} came online as {', '.join(online)}, "
                                      f"not configured serial {wanted}")
                    serial = wanted or online[0]
                    self._set_serial(serial)
                    if not self._wait_boot():
                        return None, f"AVD {avd} did not finish booting (sys.boot_completed)"
                    return serial, None
                return None, f"AVD {avd} did not come online within 180s"
        if not online:
            state = "unauthorized" if "unauthorized" in devices else "offline/none"
            return None, f"no online device/emulator ({state})"
        if wanted and wanted not in online:
            return None, f"configured device serial {wanted} is not online (online: {', '.join(online)})"
        serial = wanted or online[0]
        self._set_serial(serial)
        return serial, None

    def _set_serial(self, serial):
        self.device_serial = serial
        try:
            self.adb.serial = serial
        except Exception:
            pass

    # -- capture ---------------------------------------------------------
    def _screenshot_path(self, label):
        if self._run_dir is None:
            base = Path(self.output_dir) if self.output_dir else Path.cwd() / "output"
            stamp = time.strftime("%Y%m%d-%H%M%S")
            run_dir = base / f"emulator-run-{stamp}"
            n = 2
            while run_dir.exists():
                run_dir = base / f"emulator-run-{stamp}-{n}"
                n += 1
            run_dir.mkdir(parents=True)
            self._run_dir = run_dir
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(label))
        return self._run_dir / f"{safe}.png"

    def _capture(self, package, label):
        adb = self.adb
        errors = []
        rc, _out, err = adb.shell("rm", "-f", UI_DUMP_PATH, timeout=10)
        if rc != 0:
            errors.append(f"ui dump rm failed rc={rc} {(err or '').strip()[:120]}")
        rc, _out, err = adb.shell("logcat", "-c", timeout=10)
        if rc != 0:
            # Stale logcat would pollute signals/crash detection and
            # verdict baseline against itself.
            errors.append(f"logcat clear failed rc={rc} {(err or '').strip()[:120]}")
        rc, _out, err = adb.shell("monkey", "-p", package, "-c",
                                  "android.intent.category.LAUNCHER", "1", timeout=30)
        if rc != 0:
            errors.append(f"launch failed rc={rc} {err.strip()[:120]}")
        time.sleep(self.wait)
        rc, _out, err = adb.shell("uiautomator", "dump", UI_DUMP_PATH, timeout=30)
        if rc != 0:
            errors.append(f"ui dump failed rc={rc} {err.strip()[:120]}")
        rc, ui_text, err = adb.shell("cat", UI_DUMP_PATH, timeout=15)
        if rc != 0 or not (ui_text or "").strip():
            errors.append(f"ui dump unreadable rc={rc}")
            ui_text = ""
        def focus_lines_of(text):
            return [ln for ln in (text or "").splitlines()
                    if any(k in ln for k in ("mCurrentFocus", "mFocusedApp",
                                              "mResumedActivity", "topResumedActivity",
                                              "ResumedActivity"))]
        pkg_re = r"([A-Za-z][\w]*(?:\.[A-Za-z][\w]*)+)(?:/|\s|[})\],;:']|$)"
        rc, focus, _e = adb.shell("dumpsys", "window", "windows", timeout=20)
        focus_text = focus or ""
        all_focus = focus_lines_of(focus_text)
        # Window dumpsys can succeed yet carry no focus line (or only a
        # popup line with no package); activity dumpsys is the fallback
        # in both cases, not only on empty/failed window output. A
        # current-focus naming a package still wins and skips this.
        if rc != 0 or not focus_text.strip() or not all_focus or \
                not any(re.search(pkg_re, ln) for ln in all_focus):
            rc2, focus2, _e2 = adb.shell("dumpsys", "activity", "activities", timeout=20)
            if rc2 == 0 and (focus2 or "").strip():
                if not focus_text.strip():
                    focus_text = focus2
                for ln in focus_lines_of(focus2):
                    if ln not in all_focus:
                        all_focus.append(ln)
            if rc != 0 and (rc2 != 0 or not (focus2 or "").strip()):
                errors.append("foreground check failed (dumpsys empty)")
                focus_text = ""
        # mCurrentFocus is the actual foreground window; resumed-activity
        # lines from other displays/stacks must not override it. Only
        # fall back to them when no current-focus line exists.
        current = [ln for ln in all_focus if "mCurrentFocus" in ln]
        # A popup/dialog current-focus line may carry no package
        # component at all; only then fall back to resumed-activity
        # lines. A current-focus naming another package still wins.
        if current and any(re.search(pkg_re, ln) for ln in current):
            focus_lines = current
        else:
            focus_lines = all_focus
        if focus_text.strip() and not focus_lines:
            errors.append("foreground package unknown (no focus line in dumpsys)")
        elif focus_lines and not any(
                m.group(1) == package
                for ln in focus_lines
                for m in re.finditer(pkg_re, ln)):
            # Exact package segment of the focused component; com.x must
            # not pass when the foreground app is com.x2.
            errors.append(f"foreground package is not {package}")
        rc, logcat, err = adb.shell("logcat", "-d", "-t", "800", timeout=20)
        if rc != 0:
            # Verdicts/crash detection without logcat are silently
            # missing half the evidence; treat like logcat -c failure.
            errors.append(f"logcat read failed rc={rc} {(err or '').strip()[:120]}")
            logcat = ""
        logcat = logcat or ""
        shot = None
        shot_path = None
        shot_warning = None
        if self.screenshots:
            rc, png, err = adb.run(["exec-out", "screencap", "-p"],
                                   timeout=20, binary=True)
            # A failed screencap can still emit >100 bytes of error text,
            # and a truncated one keeps the PNG magic; only a successful
            # run with a fully valid PNG (chunk CRCs, consecutive IDAT
            # zlib stream matching IHDR scanlines, IEND last) counts.
            # This is a warning, not a capture error: UI/logcat evidence
            # still supports a verdict without the image.
            if rc != 0:
                shot_warning = (f"screenshot failed rc={rc} "
                                f"{(err or '').strip()[:120]}").strip()
            elif not _valid_png(png):
                shot_warning = "screenshot failed: screencap did not return a PNG"
            else:
                try:
                    path = self._screenshot_path(label)
                    path.write_bytes(png)
                    shot = bytes(png)
                    shot_path = str(path)
                except OSError as e:
                    shot_warning = f"screenshot could not be saved: {e}"
        crashed = ("FATAL EXCEPTION" in logcat and package in logcat) or \
                  ("Process " + package + " has died") in logcat
        signals = signal_counts((ui_text or "") + "\n" + logcat,
                                self.category, self.keywords)
        return {"label": label, "ui_text": (ui_text or "")[:20000],
                "logcat": logcat[-20000:], "signals": signals,
                "crashed": crashed, "capture_ok": not errors,
                "capture_error": "; ".join(errors),
                "screenshot_bytes": len(shot) if shot else 0,
                "screenshot_path": shot_path,
                "screenshot_warning": shot_warning, "_screenshot": shot}

    def _flip_and_capture(self, package, value, label):
        # value is the string-list form: "0", "5", "1,5,9", "all".
        # If the flip write or force-stop fails, no verdict is possible:
        # comparing would be baseline against itself.
        errors = []
        rc, _o, err = self.adb.shell("settings", "put", "global",
                                     "hookfinder_test", str(value), timeout=15)
        if rc != 0:
            errors.append(f"settings put hookfinder_test={value} failed rc={rc} "
                          f"{(err or '').strip()[:120]}")
        rc, _o, err = self.adb.shell("am", "force-stop", package, timeout=15)
        if rc != 0:
            errors.append(f"force-stop {package} failed rc={rc} "
                          f"{(err or '').strip()[:120]}")
        if errors:
            return {"label": label, "ui_text": "", "logcat": "", "signals": {},
                    "crashed": False, "capture_ok": False,
                    "capture_error": "; ".join(errors),
                    "screenshot_bytes": 0, "screenshot_path": None,
                    "screenshot_warning": None, "_screenshot": None}
        return self._capture(package, label)

    @staticmethod
    def _flip_of(c):
        """Permanent flip index or None; never invented from list position
        (subset vs full-list numbering would diverge from export)."""
        idx = c.get("flip_index") if isinstance(c, dict) else None
        if isinstance(idx, int) and not isinstance(idx, bool) \
                and 1 <= idx <= MAX_FLIP:
            return idx
        return None

    def _testable(self, candidates):
        """Split candidates into (indexed, skipped) within max_tier.
        Uses export's own _classify usable set: census/unknown/invalid/
        weak/unsafe-register rows have no exported hook guard, so
        flip-testing them would verdict a flip that does nothing; they
        are recorded as skipped instead. Duplicate flips are all
        rejected, matching export."""
        indexed, skipped = [], []
        if not isinstance(candidates, (list, tuple)):
            candidates = []
        # Duplicate flips rejected outright (all rows sharing the
        # number), counted over the whole handed list including
        # out-of-tier rows, matching export: first-usable ownership
        # depends on subset/tier scope and can attribute one flip to
        # different candidates on each side.
        flip_counts = {}
        for c in candidates:
            flip_n = self._flip_of(c)
            if flip_n is not None:
                flip_counts[flip_n] = flip_counts.get(flip_n, 0) + 1
        for c in candidates:
            if not isinstance(c, dict):
                skipped.append({"id": None, "tier": None,
                                "reason": "malformed-candidate"})
                continue
            tier = c.get("tier", 5)
            if not isinstance(tier, int) or isinstance(tier, bool) \
                    or not 1 <= tier <= 5:
                skipped.append({"id": c.get("id"), "tier": tier,
                                "flip": self._flip_of(c),
                                "reason": "invalid-tier"})
                continue
            if tier > self.max_tier:
                continue  # valid tier, just outside the test depth
            # Census/unknown action wins the reason even if other fields
            # are malformed; the rest of export's usable set decides
            # invalid/weak/unsafe-register.
            action = c.get("action")
            if (flip_n := self._flip_of(c)) is not None \
                    and flip_counts.get(flip_n, 0) > 1:
                reason = "duplicate-flip"
            elif action == "census-only":
                reason = "census-only"
            elif action not in TESTABLE_ACTIONS:
                reason = "unknown-action"
            elif (skip := _export_classify(c)):
                reason = skip  # invalid / weak / unsafe-register
            else:
                flip_n = self._flip_of(c)
                if flip_n is None:
                    reason = "missing-flip"
                else:
                    indexed.append((flip_n, c))
                    continue
            skipped.append({"id": c.get("id"), "tier": tier,
                            "flip": self._flip_of(c), "reason": reason})
        return indexed, skipped

    def _reset_flips(self, package):
        """Reset hookfinder_test to 0 and force-stop, retrying each
        once. Returns an error string or None. A silent failure here
        leaves the device with hooks active after testing."""
        errors = []
        for args, what in ((("settings", "put", "global",
                             "hookfinder_test", "0"), "flip reset"),
                           (("am", "force-stop", package), "force-stop")):
            last = None
            for _attempt in range(2):
                try:
                    rc, _o, err = self.adb.shell(*args, timeout=15)
                except Exception as e:  # fake/odd adb objects
                    rc, err = -1, str(e)
                if rc == 0:
                    last = None
                    break
                last = f"{what} failed rc={rc} {(err or '').strip()[:120]}"
            if last:
                errors.append(last)
        return "; ".join(errors) if errors else None

    def test(self, candidates, package):
        """candidates: scored list with tier/id/flip_index. Never raises for
        missing device/settings; testing is marked not-run instead."""
        indexed, skipped = self._testable(candidates)
        if self.settings_error:
            return {"status": "not-run", "reason": self.settings_error,
                    "results": [], "skipped": skipped}
        if not package:
            return {"status": "not-run", "reason": "no package name known",
                    "results": [], "skipped": skipped}
        if not valid_package(package):
            # Package goes into adb shell arguments, where the device
            # shell re-parses it; refuse anything that is not a plain
            # dotted package name.
            return {"status": "not-run",
                    "reason": "invalid package name; refusing to pass it to adb shell",
                    "results": [], "skipped": skipped}
        if self.category == "custom" and not signal_words("custom", self.keywords):
            return {"status": "not-run",
                    "reason": "custom category needs profile keywords for signal comparison; none supplied",
                    "results": [], "skipped": skipped}
        if not self.adb_path or self.adb is None:
            return {"status": "not-run", "reason": "adb not found (install Android SDK platform-tools or set adb_path in Settings)",
                    "results": [], "skipped": skipped}
        if not indexed:
            return {"status": "not-run",
                    "reason": "no flip-testable candidates in tiers <= "
                              f"{self.max_tier} (census/unknown/weak/unsafe/invalid/missing-flip rows have no exported hook)",
                    "results": [], "skipped": skipped}
        serial, error = self._ensure_device()
        if error:
            return {"status": "not-run", "reason": error, "results": [],
                    "skipped": skipped,
                    "device_serial": self.device_serial}
        auto = bool(self.emu.get("auto_advance", True))
        results = []
        outcome = None
        try:
            self.progress("emulator", f"baseline run on {serial} (all flips off)")
            baseline = self._flip_and_capture(package, "0", "baseline")
            base_pub = {k: v for k, v in baseline.items() if not k.startswith("_")}
            if baseline.get("capture_ok") is False:
                outcome = {"status": "not-run",
                        "reason": "baseline flip reset/capture failed: "
                                  + str(baseline.get("capture_error", "unknown")),
                        "baseline": base_pub, "results": [], "skipped": skipped,
                        "device_serial": serial, "started_avd": self.started_avd,
                        "screenshot_dir": str(self._run_dir) if self._run_dir else None}
                return outcome
            tiers = sorted({c.get("tier", 5) for _f, c in indexed
                            if isinstance(c.get("tier", 5), int) and c.get("tier", 5) <= self.max_tier})
            winner = None

            def record(flip_value, flips, cand_id, tier, run, verdict, why):
                rec = {"id": cand_id, "tier": tier, "flip": flip_value,
                       "flips": flips, "verdict": verdict, "why": why,
                       "signals": run["signals"], "crashed": run["crashed"],
                       "capture_ok": run["capture_ok"],
                       "screenshot_bytes": run["screenshot_bytes"],
                       "screenshot_path": run["screenshot_path"],
                       "screenshot_warning": run.get("screenshot_warning")}
                results.append(rec)
                return rec

            def confirm(flip_value, label):
                """Re-run a worked flip once; only a repeat counts as winner."""
                self.progress("emulator", f"confirming winner {label}")
                run = self._flip_and_capture(package, flip_value, label + "-confirm")
                verdict, why = verdict_for(baseline, run, self.category)
                return verdict == "worked", verdict, why, run

            for tier in tiers:
                tier_items = [(f, c) for f, c in indexed if c.get("tier") == tier]
                for flip_n, c in tier_items:
                    self.progress("emulator", f"tier {tier} flip {flip_n}: {c.get('id', '')}")
                    run = self._flip_and_capture(package, str(flip_n), f"flip-{flip_n}")
                    verdict, why = verdict_for(baseline, run, self.category)
                    rec = record(flip_n, [flip_n], c.get("id"), tier, run, verdict, why)
                    if verdict == "worked":
                        ok, cverdict, cwhy, crun = confirm(str(flip_n), f"flip-{flip_n}")
                        rec["confirm_verdict"] = cverdict
                        rec["confirm_why"] = cwhy
                        rec["confirm_screenshot_path"] = crun["screenshot_path"]
                        rec["confirm_screenshot_warning"] = crun.get("screenshot_warning")
                        if ok:
                            rec["confirmed"] = True
                            winner = rec
                            break
                        rec["confirmed"] = False
                        rec["verdict"] = "inconclusive"
                        rec["why"] = "worked once but confirmation run did not repeat"
                if winner:
                    break
                if len(tier_items) > 1:
                    flips = [f for f, _c in tier_items]
                    value = ",".join(str(f) for f in flips)
                    self.progress("emulator", f"tier {tier} combined flips {value}")
                    run = self._flip_and_capture(package, value, f"tier{tier}-combined")
                    verdict, why = verdict_for(baseline, run, self.category)
                    rec = record(value, flips, f"tier{tier}-combined", tier,
                                 run, verdict, why)
                    if verdict == "worked":
                        ok, cverdict, cwhy, crun = confirm(value, f"tier{tier}-combined")
                        rec["confirm_verdict"] = cverdict
                        rec["confirm_why"] = cwhy
                        rec["confirm_screenshot_path"] = crun["screenshot_path"]
                        rec["confirm_screenshot_warning"] = crun.get("screenshot_warning")
                        if ok:
                            rec["confirmed"] = True
                            winner = rec
                            break
                        rec["confirmed"] = False
                        rec["verdict"] = "inconclusive"
                        rec["why"] = "combined worked once but confirmation did not repeat"
                if not auto:
                    break
            outcome = {"status": "done", "baseline": base_pub, "results": results,
                    "skipped": skipped,
                    "winner": winner, "device_serial": serial,
                    "started_avd": self.started_avd,
                    "screenshot_dir": str(self._run_dir) if self._run_dir else None}
            return outcome
        finally:
            reset_error = self._reset_flips(package)
            if reset_error and isinstance(outcome, dict):
                outcome["reset_error"] = (
                    reset_error + "; device may still have hooks active -- "
                    "run: adb shell settings put global hookfinder_test 0")
