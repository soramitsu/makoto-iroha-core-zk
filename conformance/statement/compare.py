"""Compare independently reconstructed retained statements with three Rust proofs and V3 domains."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ZERO = bytes(32)


def rust_reference(library, output):
    deps = library.parent
    fingerprints = deps.parent / ".fingerprint"
    record = json.loads((fingerprints / library.stem.removeprefix("lib") / "lib-iroha_core_zk.json").read_bytes())
    args = ["rustc", "--edition=2024", "-L", f"dependency={deps}", "--extern", f"iroha_core_zk={library}"]
    for _, crate, _, stamp in record["deps"]:
        if crate in ("iroha_data_model", "iroha_crypto"):
            signature = stamp.to_bytes(8, "little").hex()
            f = next(p for p in fingerprints.glob(f"*/lib-{crate}") if p.read_text().strip() == signature)
            args.extend(["--extern", f"{crate}={deps / ('lib'+f.parent.name+'.rlib')}"])
    subprocess.run([*args, HERE / "reference.rs", "-o", output], check=True)
    return output


def compare(native, reference, stock):
    prefix = subprocess.run([reference], input=b"\xff\xff", capture_output=True, check=True).stdout
    n = prefix[0]
    asset, network = prefix[1:1+n], prefix[1+n:]
    assert len(network) == 32
    def words(kind):
        data = (stock / f"{kind}.inputs").read_bytes()
        assert len(data) == (256 if kind == "full" else 288)
        return [data[i:i+32] for i in range(0, len(data), 32)]
    transfer, full, change = map(words, ("transfer", "full", "change"))
    assert transfer[:4] == full[:4] == change[:4]
    assert transfer[6] == full[4] == change[5]
    assert transfer[-2:] == full[-2:] == change[-2:]
    original = [transfer, full, change]
    # Use the separate full redemption for the common public commitments, nullifiers and root.
    base = [(*full[:4], transfer[4], transfer[5], full[4], bytes(16)),
            (*full[:4], ZERO, ZERO, full[4], full[5][:16]),
            (*full[:4], change[4], ZERO, full[4], change[6][:16])]
    cases = []
    def add(kind, label, net, fields, want):
        cases.append((kind, label, net, fields, want))
    for kind in range(3):
        add(kind, asset, network, base[kind], b"".join(original[kind]))
    labels = [asset, b"rose#wonderland", b"case-H", b"case-h", "métal".encode(),
              b"a\x00b", b"a"*1024, b" a", b"a\t", b"", b"\xff", b"\xc0\xaf"]
    for space in (0x9, 0xd, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000):
        c = chr(space).encode()
        labels.extend([c+b"x", b"x"+c])
    labels.extend([b"x\xe2\x80\x8bx", b"x"+chr(0xfeff).encode()])
    tags = {}
    originals = []
    for i, label in enumerate(labels):
        net = bytearray(hashlib.sha256(f"Makoto V3 statement {i}".encode()).digest())
        net[-1] |= 1
        originals.append((label, bytes(net)))
    originals.append((asset, network))
    folded = b"".join(len(label).to_bytes(2, "little")+label+net for label,net in originals)
    result = subprocess.run([reference], input=folded+b"\xff\xff", capture_output=True, check=True).stdout
    assert result.startswith(prefix)
    at = len(prefix)
    for label, net in originals:
        valid = result[at]
        at += 1
        pair = result[at:at+64] if valid else None
        at += 64 if valid else 0
        tags[(label, net)] = pair
        for kind in range(3):
            expected = b"".join(original[kind][:-2])+pair if valid else None
            add(kind, label, net, base[kind], expected)
    assert at == len(result) and tags[(asset,network)] == b"".join(full[-2:])
    # One and two inputs, transferred outputs, zero change and 128-bit amounts.
    for kind in range(3):
        vals = list(base[kind]); vals[1] = bytes([9])+bytes(31); vals[3] = bytes([7])+bytes(31)
        if kind == 0:
            vals[5] = bytes([4])+bytes(31)
            wanted = [*vals[:4], *vals[4:7], *full[-2:]]
        else:
            vals[7] = b"\xff"*16
            if kind == 2: vals[4]=ZERO
            wanted = [*vals[:4], *([vals[4]] if kind == 2 else []), vals[6], vals[7]+bytes(16), *full[-2:]]
        add(kind, asset, network, vals, b"".join(wanted))
        for index, wrong in [(0,ZERO),(2,ZERO),(1,ZERO),(3,ZERO),(0,b"\xff"*32),(6,b"\xff"*32)]:
            changed = vals.copy(); changed[index] = wrong
            add(kind,asset,network,changed,None)
        if kind == 0:
            for index,value in [(4,ZERO),(7,bytes([1])+bytes(15))]:
                changed = vals.copy();changed[index]=value;add(kind,asset,network,changed,None)
        else:
            changed = vals.copy();changed[5]=vals[0];add(kind,asset,network,changed,None)
        if kind == 1:
            for index,value in [(4,vals[0]),(7,bytes(16))]:
                changed = vals.copy();changed[index]=value;add(kind,asset,network,changed,None)
    data = bytearray()
    for kind,label,net,vals,want in cases:
        data.extend(bytes([kind])+len(label).to_bytes(2,"little")+label+net+b"".join(vals))
        data.append(len(want)//32 if want is not None else 0)
        if want is not None:data.extend(want)
    run = subprocess.run([native],input=data+b"\xff",capture_output=True)
    assert run.returncode==0,(run.returncode,run.stdout,run.stderr[-300:])
    print(f"Matched {len(cases)} public statement cases, including the three complete original proof columns, 128-bit amounts and the original Rust V3 domain derivations.")


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kamotsu",type=Path,required=True)
    p.add_argument("--iroha-core-zk-rlib",type=lambda s: Path(s).resolve(),required=True)
    p.add_argument("--native",type=Path)
    p.add_argument("--stock-dir",type=Path,default=HERE.parent/"envelope/fixtures")
    opts=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        rust=rust_reference(opts.iroha_core_zk_rlib,Path(tmp)/"reference")
        if opts.native is None:
            subprocess.run([opts.kamotsu,"--package",HERE,"build"],check=True)
        compare(opts.native or HERE/"target/debug/statement_vectors",rust,opts.stock_dir)
