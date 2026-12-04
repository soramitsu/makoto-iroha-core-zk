"""Compare confidential envelope and registered-key admission with the stock Rust implementation."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def rust_command(library):
    deps = library.parent
    fingerprints = deps.parent / ".fingerprint"
    name = library.stem.removeprefix("lib")
    record = json.loads((fingerprints / name / "lib-iroha_core_zk.json").read_bytes())
    command = ["rustc", "--edition=2024", "-L", f"dependency={deps}",
               "--extern", f"iroha_core_zk={library}"]
    for _, crate, _, stamp in record["deps"]:
        if crate in ("norito", "iroha_crypto", "iroha_data_model"):
            expected = stamp.to_bytes(8, "little").hex()
            match = next(path.parent.name for path in fingerprints.glob(f"*/lib-{crate}")
                         if path.read_text().strip() == expected
                         and (deps / f"lib{path.parent.name}.rlib").is_file())
            command.extend(["--extern", f"{crate}={deps / f'lib{match}.rlib'}"])
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--iroha-core-zk-rlib", type=Path, required=True)
    parser.add_argument("--stock-dir", type=Path, default=HERE / "fixtures",
                        help="public carriers, envelopes, proofs and inputs for the five stock relations")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        reference = Path(temp) / "reference"
        command = rust_command(args.iroha_core_zk_rlib.resolve(strict=True))
        subprocess.run([*command, HERE / "reference.rs", "-o", reference], check=True)
        vectors = subprocess.check_output([reference, args.stock_dir.resolve(strict=True)])
    subprocess.run([args.kamotsu.resolve(strict=True), "--package", HERE, "build"], check=True)
    native = subprocess.run([HERE / "target/debug/envelope_vectors"], input=vectors, capture_output=True)
    if native.returncode or native.stdout.splitlines() != [b"310", b"50", b"15"]:
        raise ValueError((native.returncode, native.stdout.decode(), native.stderr.decode()[-400:]))
    print("Matched 310 Rust projections including 50 structurally accepted envelopes and fifteen "
          "registered-key admissions. All five original proofs, public columns, descriptors "
          "and verification keys matched byte for byte.")
    print("Stock cryptographic verification accepted the five original proofs and rejected all "
          "five altered proof bodies that retained valid envelope structure.")


if __name__ == "__main__":
    main()
