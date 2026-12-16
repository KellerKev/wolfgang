"""Refresh the vendored OAA verifier and the OAA vectors from an OAA checkout.

    pixi run oaa-sync <path to an OAA checkout>

Copies `verifier/oaa_verify.py` to `wolfgang/plugins/malgra/oaa_verify.py` and `vectors/` (without the
generator `make_vectors.py`) to `tests/data/oaa/`, unchanged, then prints what to run next.
Nothing is edited: Wolfgang's audit delegates to the verifier, and its tests read the vectors'
own `expected.json` files.
"""
import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(argv) -> int:
    if len(argv) != 1:
        print(__doc__.strip())
        return 2
    src = Path(argv[0]).expanduser().resolve()
    verifier, vectors = src / "verifier" / "oaa_verify.py", src / "vectors"
    if not verifier.is_file() or not vectors.is_dir():
        print(f"{src} is not an OAA checkout (no verifier/oaa_verify.py or vectors/)")
        return 2
    shutil.copyfile(verifier, ROOT / "wolfgang" / "plugins" / "malgra" / "oaa_verify.py")
    dest = ROOT / "tests" / "data" / "oaa"
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(vectors, dest, ignore=shutil.ignore_patterns("make_vectors.py", "__pycache__"))
    digest = hashlib.sha256(verifier.read_bytes()).hexdigest()
    print(f"oaa_verify.py  sha256 {digest}")
    print(f"vectors        {sum(1 for p in dest.rglob('*') if p.is_file())} files")
    print(f"next: OAA_DIR={src} pixi run test")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
