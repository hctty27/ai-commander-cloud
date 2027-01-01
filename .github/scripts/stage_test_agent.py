#!/usr/bin/env python3
"""Stage a byte-pinned public Agent archive for Cloud integration, no compilation."""
import hashlib, pathlib, re, subprocess, sys, tarfile, tempfile
PINS = {
    "v0.3.9": ("v0.3.9", "c0262938861a9d2cebc67cfdf68602484fb8521d07b75453827bf9dc55b6ee2b", 6945876),
    "v0.3.10": ("linux-agent-v0.3.10", "fb77359732a9aeaf99ed07875141314b3258986e71283ea4d25888f18e43612e", 6949059),
    "v0.5.0": ("linux-agent-v0.5.0", "9a412a7ab47f2c2d4533b9f4b89eda163dda3f54c7856425fc49cb7d14c7240c", 7693331),
    "v0.5.1": ("linux-agent-v0.5.1", "0876ae608d1af50608ede2e5afbe2b77bcb42f7e5bed6165299e47949f37f078", 7691502),
    "v0.5.2": ("linux-agent-v0.5.2", "63761fb030c9ef04612c1eebc0bbd9decd19ec5e3da7f34be3e59ba93be9c40a", 7699822),
    "v0.6.0": ("linux-agent-v0.6.0", "18136abc37b787dcda52d4fa5010a1bae09c575a7dec490d078d6d5080bb0462", 7696368),
}
version, output = sys.argv[1:]
tag, digest, size = PINS[version]
output = pathlib.Path(output)
with tempfile.TemporaryDirectory() as td:
    archive=pathlib.Path(td)/"agent.tar.gz"
    url=f"https://github.com/hctty27/ai-commander/releases/download/{tag}/ai-commander-{version}-linux-x86_64-agent.tar.gz"
    subprocess.run(["curl","-fsSL","--proto","=https","--proto-redir","=https","--retry","3","--max-time","180",url,"-o",str(archive)],check=True)
    assert archive.stat().st_size==size and hashlib.sha256(archive.read_bytes()).hexdigest()==digest
    signed_agent=None
    if version=="v0.6.0":
        # Published immutable channel from the same release: verify its
        # pinned bundle, official publisher signatures and exact archive.
        # Public archive alone is never enough for the split migration test.
        from activate_agent import PUBLISHER,parse_release,verify_channel
        bundle=pathlib.Path(td)/"component-channel.tar.gz"
        channel_url=f"https://github.com/hctty27/ai-commander/releases/download/{tag}/component-channel.tar.gz"
        subprocess.run(["curl","-fsSL","--proto","=https","--proto-redir","=https","--retry","3","--max-time","180",channel_url,"-o",str(bundle)],check=True)
        assert bundle.stat().st_size==7684099 and hashlib.sha256(bundle.read_bytes()).hexdigest()=="be77b4938e9591aad7760569f3756fff04ce838dae00d2b17d72b66cee291fe3"
        verified=verify_channel(bundle,"linux",version)
        assert verified[f"packages/ai-commander-{version}-linux-x86_64-agent.tar.gz"]==archive.read_bytes()
        signed_agent=parse_release(verified["official-release.json"],PUBLISHER,version,("linux",))["linux"]["agent"]
    with tarfile.open(archive,"r:gz") as t:
        files=[m for m in t.getmembers() if m.name=="agent" and m.isfile()]
        assert len(files)==1 and 0<files[0].size<128*1024*1024
        b=t.extractfile(files[0]).read()
    if signed_agent is not None:
        assert signed_agent=={"size":len(b),"sha256":hashlib.sha256(b).hexdigest()}
        print("Verified official publisher-signed Linux Agent v0.6.0 archive and executable",flush=True)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(b);output.chmod(0o755)
assert subprocess.check_output([str(output.resolve()),"version"],text=True).strip()=="AI Commander "+version
