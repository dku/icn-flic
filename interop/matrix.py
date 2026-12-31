#!/usr/bin/env python3
"""Parameter-matrix and negative interop tests for ndn-cxx <-> ndnd FLIC."""
import hashlib
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CPP = ROOT / "build" / "cpp" / "bin"
BIN = ROOT / "build" / "bin"
WORK = ROOT / "interop" / "work" / "matrix"
KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

CASES = [
    # name, size, chunk, data_ptr, mfst_ptr, naming, sizes, digests
    ("empty",            0,      4096, 32, 8, "segmented", True,  True),
    ("one-byte",         1,      1,     1, 2, "segmented", True,  True),
    ("tiny-chain",       1000,   1,     2, 2, "segmented", True,  True),
    ("small-fanout",     1000,   7,     5, 3, "segmented", True,  True),
    ("cross-chunk",      65537, 1024,   2, 2, "segmented", True,  True),
    ("deep-chain",       65537, 1024,   3, 2, "segmented", True,  True),
    ("prefix-default",   65537, 4096,  32, 8, "prefix",    True,  True),
    ("prefix-tiny",      65537,  300,   1, 2, "prefix",    True,  True),
    ("no-metadata",      100000, 4096,  32, 8, "segmented", False, False),
    ("big-chunks",       262144, 65536,  4, 3, "segmented", True,  True),
    ("megabyte",         1048576, 8192, 16, 4, "segmented", True,  True),
]


def run(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)


def expect_ok(cmd, what):
    proc = run(cmd)
    if proc.returncode != 0:
        print(f"FAIL: {what}\n  cmd: {' '.join(map(str, cmd))}\n  rc={proc.returncode}\n  stderr={proc.stderr.strip()}")
        sys.exit(1)
    return proc


def expect_fail(cmd, what):
    proc = run(cmd)
    if proc.returncode == 0:
        print(f"FAIL: {what} unexpectedly succeeded\n  cmd: {' '.join(map(str, cmd))}")
        sys.exit(1)
    return proc


def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            result[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def write_input(path, size, seed):
    rng = random.Random(seed)
    path.write_bytes(bytes(rng.randrange(256) for _ in range(size)))


def cpp_put(case, inp, store):
    name, size, chunk, dp, mp, naming, sizes, digests = case
    cmd = [CPP / "flic-put", "--chunk", chunk, "--data-ptrs", dp, "--manifest-ptrs", mp,
           "--data-prefix", "/mx/d", "--manifest-prefix", "/mx/m"]
    if naming == "prefix":
        cmd += ["--naming", "prefix"]
    if not sizes:
        cmd += ["--no-sizes"]
    if not digests:
        cmd += ["--no-digests"]
    cmd += [inp, store]
    return expect_ok(cmd, f"{name}: C++ put")


def go_put(case, inp, store):
    name, size, chunk, dp, mp, naming, sizes, digests = case
    cmd = [BIN / "flic-put", "-chunk", chunk, "-data-ptrs", dp, "-manifest-ptrs", mp,
           "-data-prefix", "/mx/d", "-manifest-prefix", "/mx/m"]
    if naming == "prefix":
        cmd += ["-naming", "prefix"]
    if not sizes:
        cmd += ["-sizes=false"]
    if not digests:
        cmd += ["-digests=false"]
    cmd += [inp, store]
    return expect_ok(cmd, f"{name}: Go put")


def check_case(case):
    name, size, *_ = case
    print(f"[{name}] size={size} chunk={case[2]} fanout={case[3]}/{case[4]} "
          f"naming={case[5]} sizes={case[6]} digests={case[7]}")
    base = WORK / name
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    inp = base / "input.bin"
    write_input(inp, size, int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big"))

    cpp_store = base / "store_cpp"
    go_store = base / "store_go"
    cpp_put(case, inp, cpp_store)
    go_put(case, inp, go_store)

    a, b = snapshot(cpp_store), snapshot(go_store)
    if a != b:
        missing = sorted(set(a) ^ set(b))
        differing = sorted(k for k in set(a) & set(b) if a[k] != b[k])
        print(f"FAIL: {name}: stores differ; missing={missing[:5]} differing={differing[:5]}")
        return False

    out1 = base / "cpp_from_go.bin"
    out2 = base / "go_from_cpp.bin"
    expect_ok([CPP / "flic-get", go_store, out1], f"{name}: C++ get Go store")
    expect_ok([BIN / "flic-get", cpp_store, out2], f"{name}: Go get C++ store")
    if out1.read_bytes() != inp.read_bytes():
        print(f"FAIL: {name}: C++ output mismatch")
        return False
    if out2.read_bytes() != inp.read_bytes():
        print(f"FAIL: {name}: Go output mismatch")
        return False

    print(f"  PASS: {len(a)} files identical; cross-fetch OK")
    return True


def invalid_fanout():
    print("[invalid-fanout] manifest pointers per node = 1 must be rejected")
    base = WORK / "invalid"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    inp = base / "input.bin"
    write_input(inp, 1000, 7)
    p1 = expect_fail([CPP / "flic-put", "--chunk", 256, "--data-ptrs", 2,
                      "--manifest-ptrs", 1, "--data-prefix", "/mx/d",
                      "--manifest-prefix", "/mx/m", inp, base / "cpp"],
                     "invalid-fanout: C++ put")
    p2 = expect_fail([BIN / "flic-put", "-chunk", 256, "-data-ptrs", 2,
                      "-manifest-ptrs", 1, "-data-prefix", "/mx/d",
                      "-manifest-prefix", "/mx/m", inp, base / "go"],
                     "invalid-fanout: Go put")
    if "at least 2" not in (p1.stderr + p1.stdout) or "at least 2" not in (p2.stderr + p2.stdout):
        print("FAIL: invalid-fanout: error message is not explicit")
        return False
    print("  PASS: both builders reject fanout 1 with an explicit error")
    return True


def encryption_case():
    print("[encrypted] segmented and prefix, cross-decrypt + wrong key")
    base = WORK / "encrypted"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    inp = base / "input.bin"
    write_input(inp, 100_000, 123456)

    for naming in ("segmented", "prefix"):
        cpp_store = base / f"cpp_{naming}"
        go_store = base / f"go_{naming}"
        cmd = [CPP / "flic-put", "--chunk", 2048, "--data-ptrs", 4, "--manifest-ptrs", 3,
               "--data-prefix", "/mx/d", "--manifest-prefix", "/mx/m",
               "--key", KEY, "--key-num", 7]
        if naming == "prefix":
            cmd += ["--naming", "prefix"]
        expect_ok(cmd + [inp, cpp_store], f"encrypted-{naming}: C++ put")

        cmd = [BIN / "flic-put", "-chunk", 2048, "-data-ptrs", 4, "-manifest-ptrs", 3,
               "-data-prefix", "/mx/d", "-manifest-prefix", "/mx/m",
               "-key", KEY, "-key-num", 7]
        if naming == "prefix":
            cmd += ["-naming", "prefix"]
        expect_ok(cmd + [inp, go_store], f"encrypted-{naming}: Go put")

        out1 = base / f"go_from_cpp_{naming}.bin"
        out2 = base / f"cpp_from_go_{naming}.bin"
        expect_ok([BIN / "flic-get", "-key", KEY, cpp_store, out1],
                  f"encrypted-{naming}: Go decrypts C++")
        expect_ok([CPP / "flic-get", "--key", KEY, "--key-num", 7, go_store, out2],
                  f"encrypted-{naming}: C++ decrypts Go")
        if out1.read_bytes() != inp.read_bytes() or out2.read_bytes() != inp.read_bytes():
            print(f"FAIL: encrypted-{naming}: output mismatch")
            return False

        wrong = "ff" * 32
        expect_fail([BIN / "flic-get", "-key", wrong, cpp_store, base / "bad1.bin"],
                    f"encrypted-{naming}: Go wrong key")
        expect_fail([CPP / "flic-get", "--key", wrong, "--key-num", 7, go_store, base / "bad2.bin"],
                    f"encrypted-{naming}: C++ wrong key")
        print(f"  PASS: {naming} cross-decrypt; wrong key rejected by both")

    return True


def tamper_case():
    print("[tamper] corrupted data object, corrupted manifest, truncated object")
    base = WORK / "tamper"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    inp = base / "input.bin"
    write_input(inp, 65_536, 999)
    store = base / "store"
    case = ("tamper", 65_536, 1024, 8, 4, "segmented", True, True)
    cpp_put(case, inp, store)

    objects = sorted((store / "objects").glob("*.data"), key=lambda p: p.stat().st_size)
    if len(objects) < 3:
        print("FAIL: tamper: too few objects")
        return False
    data_obj = max(objects, key=lambda p: p.stat().st_size)
    manifest_obj = min(objects, key=lambda p: p.stat().st_size)

    variants = []
    for label, source, mode in (
        ("corrupt-data", data_obj, "flip"),
        ("corrupt-manifest", manifest_obj, "flip"),
        ("truncate-data", data_obj, "truncate"),
    ):
        variant = base / label
        shutil.copytree(store, variant)
        target = variant / "objects" / source.name
        raw = bytearray(target.read_bytes())
        if mode == "flip":
            raw[len(raw) // 2] ^= 0x01
            target.write_bytes(bytes(raw))
        else:
            target.write_bytes(bytes(raw[: max(0, len(raw) - 10)]))
        variants.append((label, variant))

    for label, variant in variants:
        p1 = expect_fail([BIN / "flic-get", variant, base / f"{label}-go.bin"],
                         f"tamper: Go should reject {label}")
        p2 = expect_fail([CPP / "flic-get", variant, base / f"{label}-cpp.bin"],
                         f"tamper: C++ should reject {label}")
        msg1 = (p1.stderr + p1.stdout).strip().splitlines()[-1]
        msg2 = (p2.stderr + p2.stdout).strip().splitlines()[-1]
        print(f"  PASS: {label} rejected (Go: {msg1[:70]})")
        print(f"        {label} rejected (C++: {msg2[:70]})")
    return True


def main():
    if not (CPP / "flic-put").exists() or not (BIN / "flic-put").exists():
        print("Build first: make")
        return 2
    WORK.mkdir(parents=True, exist_ok=True)
    ok = all(check_case(case) for case in CASES)
    ok = invalid_fanout() and ok
    ok = encryption_case() and ok
    ok = tamper_case() and ok
    print("MATRIX PASSED" if ok else "MATRIX FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
