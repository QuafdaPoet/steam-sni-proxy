"""Build and verify an x64 package from the checked-out commit."""

from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import tomllib
from zipfile import ZipFile, ZipInfo

root = Path(__file__).resolve().parents[1]
os.chdir(root)


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


if git("status", "--porcelain"):
    raise SystemExit("Package a clean commit only")
sha = git("rev-parse", "HEAD")
version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
target = root / "target" / "package-build"
env = dict(os.environ, BUILD_SHA=sha, CARGO_TARGET_DIR=str(target))
subprocess.run(
    ["cargo", "build", "--release", "--locked", "--target", "x86_64-pc-windows-msvc"],
    env=env,
    check=True,
)
out = root / "target" / "dist" / sha
out.mkdir(parents=True, exist_ok=True)
exe = out / "steam-sni-proxy.exe"
binary = (target / "x86_64-pc-windows-msvc" / "release" / exe.name).read_bytes()
off = struct.unpack_from("<I", binary, 60)[0]
if (
    binary[:2] != b"MZ"
    or binary[off : off + 6] != b"PE\0\0\x64\x86"
    or struct.unpack_from("<H", binary, off + 24)[0] != 0x20B
    or struct.unpack_from("<H", binary, off + 24 + 68)[0] != 2
    or sha.encode() not in binary
):
    raise SystemExit(
        "Expected a Windows GUI x64 PE32+ executable containing the commit"
    )
exe.write_bytes(binary)
zip_path = out / f"steam-sni-proxy-v{version}-windows-x64.zip"
with ZipFile(zip_path, "w") as archive:
    for path in [exe, Path("README.md"), Path("CHANGELOG.md"), Path("LICENSE")]:
        data = path.read_bytes()
        if path != exe:
            data = data.replace(b"\r\n", b"\n")
        archive.writestr(ZipInfo(path.name), data)
with ZipFile(zip_path) as archive:
    if archive.testzip() or archive.read(exe.name) != binary:
        raise SystemExit("Package verification failed")
sums = "".join(
    f"{sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in [exe, zip_path]
)
(out / "SHA256SUMS.txt").write_text(sums, encoding="ascii", newline="\n")
print(out, exe.stat().st_size, sums, sep="\n")
