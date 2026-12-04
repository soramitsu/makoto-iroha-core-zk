"""Compare the registry-bound verifier with each stock Rust PIPA-R relation."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "envelope"))
from compare import rust_command


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kamotsu", required=True, type=Path)
    p.add_argument("--iroha-core-zk-rlib", required=True, type=Path)
    p.add_argument("--params-dir", required=True, type=Path, help="contains vesta-k12.params and vesta-k13.params")
    p.add_argument("--fixtures", type=Path, default=HERE.parent / "envelope/fixtures")
    args = p.parse_args()
    subprocess.run([args.kamotsu, "--package", HERE, "build"], check=True)
    native = HERE / "target/debug/registered_vectors"
    fixtures = args.fixtures.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        rust = work / "reference"
        command = rust_command(args.iroha_core_zk_rlib.resolve())
        subprocess.run([*command, HERE / "reference.rs", "-o", rust], check=True)
        subprocess.run([rust, fixtures, work], check=True)
        zero = work / "zero"
        zero.write_bytes(bytes(32))
        names = ("transfer", "full", "change", "authorization", "usage")
        for i, name in enumerate(names):
            other = names[(i + 1) % len(names)]
            circuit = (work / f"{name}.circuit").read_text()
            other_circuit = (work / f"{other}.circuit").read_text()
            schema = work / f"{name}.schema"
            envelope = fixtures / f"{name}.envelope"
            key = fixtures / f"{name}.carrier"
            cases = [(circuit, schema, envelope, 0), (circuit, schema, work / f"{name}.changed", 2),
                     (circuit, zero, envelope, 3), (circuit, work / f"{other}.schema", envelope, 3),
                     (other_circuit, schema, envelope, 3)]
            for label, digest, proof, code in cases:
                setup = args.params_dir / ("vesta-k12.params" if label.endswith(("authorization-v1", "usage-v1"))
                                           else "vesta-k13.params")
                got = subprocess.run([native, label, digest, proof, key, setup], env={**os.environ, "PATH": ""}, timeout=300)
                if got.returncode != code:
                    raise ValueError((name, label, digest.name, proof.name, got.returncode, code))
    print("Matched five stock Rust proofs, five cryptographic refusals and 15 registry metadata controls.")


if __name__ == "__main__":
    main()
