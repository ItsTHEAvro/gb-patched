#!/usr/bin/env python3
"""Apply the TruSleep download fixes to a Gadgetbridge source tree."""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "gb")
base = root / "app/src/main/java/nodomain/freeyourgadget/gadgetbridge"
F0A = "devices/huawei/packets/FileDownloadService0A.java"
MGR = "service/devices/huawei/HuaweiFileDownloadManager.java"
ok = True


def patch(path, desc, fn, expect=1):
    global ok
    p = base / path
    src = p.read_text(encoding="utf-8")
    new, n = fn(src)
    if n < expect:
        print(f"FAILED: {desc} ({path}): matched {n}, expected {expect}")
        ok = False
    else:
        p.write_text(new, encoding="utf-8")
        print(f"ok: {desc} ({n}x)")


def literal(old, new):
    return lambda src: (src.replace(old, new, 1), min(src.count(old), 1))


def regex(pattern, repl, count=0):
    return lambda src: re.subn(pattern, repl, src, count=count)


# 1. Root cause: only decrypt packets that really are encrypted envelopes.
#    Throwing AIOOBE falls into the existing catch -> raw data path.
patch(F0A, "only decrypt real encrypted packets", literal(
    "this.payload = tlv.decryptRaw(paramsProvider);",
    "if (!(tlv.contains(0x7c) && tlv.contains(0x7d) && tlv.contains(0x7e)))\n"
    "                    throw new ArrayIndexOutOfBoundsException(\"not an encrypted packet\");\n"
    "                this.payload = tlv.decryptRaw(paramsProvider);"))

# 2. Ignore stray data packets that arrive when no download is active.
patch(MGR, "ignore stray data packets", regex(
    r"(public void call\(\) \{)(\s*// Reset timeout)",
    "\\1\n                    if (currentFileRequest == null) return;\\2"), expect=2)

# 3. After a data parse error: guard against null and reset properly.
patch(MGR, "reset after data parse error", regex(
    r"currentFileRequest\.fileDownloadCallback\.downloadException\("
    r"new HuaweiFileDownloadRequestException\(null, this\.getClass\(\), e\)\);",
    "if (currentFileRequest == null) return;\n"
    "                    currentFileRequest.fileDownloadCallback.downloadException("
    "new HuaweiFileDownloadRequestException(currentFileRequest, this.getClass(), e));\n"
    "                    reset();", count=1))

# 4. Ignore late download-init responses.
patch(MGR, "ignore late init responses", literal(
    "// For multi-download, match to file instead of assuming current",
    "if (currentFileRequest == null) return;\n"
    "                // For multi-download, match to file instead of assuming current"))

# 5. Timeout firing with no active download.
patch(MGR, "safe timeout", literal(
    "timeout = () -> {",
    "timeout = () -> {\n            if (this.currentFileRequest == null) return;"))

# 6. Always ask the watch for 14 days of TruSleep history
HSP = "service/devices/huawei/HuaweiSupportProvider.java"
patch(HSP, "TruSleep 14-day lookback", literal(
    "downloadTruSleepData(start, end)",
    "downloadTruSleepData(Math.min(start, end - 14 * 86400), end)"))

sys.exit(0 if ok else 1)
