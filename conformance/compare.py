"""Compare every frontier slot, prefix root, recovery decision and path against Iroha."""
import argparse
from pathlib import Path
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu",type=Path,required=True)
    parser.add_argument("--iroha-core-zk-rlib",type=Path,required=True)
    args=parser.parse_args()
    lib=args.iroha_core_zk_rlib.resolve(strict=True)
    compiler=args.kamotsu.resolve(strict=True)
    with tempfile.TemporaryDirectory() as d:
        rust=Path(d)/"reference"
        subprocess.run(["rustc","--edition=2024","-L",f"dependency={lib.parent}","--extern",
                        f"iroha_core_zk={lib}",HERE/"reference.rs","-o",rust],check=True)
        corpus=subprocess.check_output([rust])
    subprocess.run([compiler,"--package",HERE,"build"],check=True)
    got=subprocess.check_output([HERE/"target/debug/tree_vectors"],input=corpus)
    if got.strip()!=b"109":
        raise ValueError(f"incomplete frontier comparison: {got!r}")
    print("Matched 109 Rust root, append, frontier recovery and Merkle path cases.")
if __name__=="__main__":
    main()
