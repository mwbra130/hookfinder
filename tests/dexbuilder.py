import struct

def _uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return bytes(out)

def build_dex():
    """Minimal dex: Main.onCreate -> InterstitialAd.show(Activity), const-string ad_unit_id.
    Also Ads.canShowAd()Z branched by caller, and a dead telemetry method."""
    strings = ["Lcom/example/Main;", "Lcom/example/Ads;",
               "Lcom/google/android/gms/ads/interstitial/InterstitialAd;",
               "Landroid/app/Activity;", "Ljava/lang/Object;", "V", "Z",
               "onCreate", "show", "canShowAd", "trackTelemetry", "ad_unit_id", "<init>"]
    sidx = {s: i for i, s in enumerate(strings)}
    types = ["Lcom/example/Main;", "Lcom/example/Ads;",
             "Lcom/google/android/gms/ads/interstitial/InterstitialAd;",
             "Landroid/app/Activity;", "Ljava/lang/Object;", "V", "Z"]
    tidx = {t: i for i, t in enumerate(types)}
    # protos: (return, params)
    protos = [("V", []), ("V", ["Landroid/app/Activity;"]), ("Z", [])]
    # methods: (class, proto_idx, name)
    methods = [("Lcom/example/Main;", 0, "onCreate"),
               ("Lcom/google/android/gms/ads/interstitial/InterstitialAd;", 1, "show"),
               ("Lcom/example/Ads;", 2, "canShowAd"),
               ("Lcom/example/Ads;", 0, "trackTelemetry")]
    # code units per method index
    # onCreate: const-string v0, "ad_unit_id" (0x1a); invoke-virtual show (0x6e, idx1); invoke-static canShowAd(0x71 idx2); move-result v0 (0x0a); if-eqz v0,+3 (0x38); return-void
    code = {
        0: [0x001A, sidx["ad_unit_id"], 0x106E, 1, 0x0000, 0x0071, 2, 0x0000, 0x000A, 0x0038, 0x0003, 0x000E],
        1: [0x000E],
        2: [0x100C, 0x0001, 0x000F],  # const/4 v0,1 ; return v0  (0x0c const/4, 0x0f return)
        3: [0x000E],
    }
    # fix const/4 encoding: op 0x0c, A=0,B=1 -> 0x100c correct
    classes = [("Lcom/example/Main;", "Landroid/app/Activity;", [(0, 0x1)]),
               ("Lcom/google/android/gms/ads/interstitial/InterstitialAd;", "Ljava/lang/Object;", [(1, 0x1)]),
               ("Lcom/example/Ads;", "Ljava/lang/Object;", [(2, 0x9), (3, 0x9)])]
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    proto_ids_off = type_ids_off + 4 * len(types)
    field_ids_off = proto_ids_off + 12 * len(protos)
    method_ids_off = field_ids_off
    class_defs_off = method_ids_off + 8 * len(methods)
    data_off = class_defs_off + 32 * len(classes)
    data = bytearray()
    def align4():
        while (data_off + len(data)) % 4: data.append(0)
    string_offsets = []
    for s in strings:
        string_offsets.append(data_off + len(data))
        raw = s.encode()
        data += _uleb(len(s)) + raw + b"\x00"
    align4()
    proto_param_offsets = []
    for ret, params in protos:
        if not params:
            proto_param_offsets.append(0)
        else:
            proto_param_offsets.append(data_off + len(data))
            data += struct.pack("<I", len(params))
            for p in params: data += struct.pack("<H", tidx[p])
            align4()
    code_offsets = {}
    for midx, units in code.items():
        align4()
        code_offsets[midx] = data_off + len(data)
        data += struct.pack("<HHHHII", 2, 1, 1, 0, 0, len(units))
        for u in units: data += struct.pack("<H", u)
    class_data_offsets = []
    for cls, sup, defined in classes:
        class_data_offsets.append(data_off + len(data))
        direct = [(i, a) for i, a in defined if a & 0x8]
        virtual = [(i, a) for i, a in defined if not a & 0x8]
        data += _uleb(0) + _uleb(0) + _uleb(len(direct)) + _uleb(len(virtual))
        for group in (direct, virtual):
            prev = 0
            for midx, access in group:
                data += _uleb(midx - prev) + _uleb(access) + _uleb(code_offsets[midx])
                prev = midx
    out = bytearray()
    out += b"dex\n035\x00" + b"\x00" * 24  # magic + checksum + signature(20) = 32
    out += struct.pack("<IIIIIIIIIIIIIIIIIIII",
                       0, header_size, 0x12345678, 0, 0, 0,
                       len(strings), string_ids_off, len(types), type_ids_off,
                       len(protos), proto_ids_off, 0, field_ids_off,
                       len(methods), method_ids_off, len(classes), class_defs_off, 0, 0)
    assert len(out) == header_size, len(out)
    for off in string_offsets: out += struct.pack("<I", off)
    for t in types: out += struct.pack("<I", sidx[t])
    for i, (ret, params) in enumerate(protos):
        out += struct.pack("<III", 0, tidx[ret], proto_param_offsets[i])
    for cls, pidx, name in methods:
        out += struct.pack("<HHI", tidx[cls], pidx, sidx[name])
    for i, (cls, sup, defined) in enumerate(classes):
        out += struct.pack("<IIIIIIII", tidx[cls], 0x1, tidx[sup], 0, 0xFFFFFFFF, 0, class_data_offsets[i], 0)
    assert len(out) == data_off
    out += data
    # patch file size
    struct.pack_into("<I", out, 0x20, len(out))
    return bytes(out)
