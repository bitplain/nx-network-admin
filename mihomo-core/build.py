#!/usr/bin/env python3
"""Build and package the pinned NX-managed Mihomo core."""

import argparse
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


UPSTREAM = "https://github.com/MetaCubeX/mihomo.git"
COMMIT = "0455d0d28c4526937380505153e65a843d8612e8"
SOURCE_EPOCH = 1794376419
HERE = Path(__file__).resolve().parent
SOURCE_NAME = "mihomo-ha-source-v1.19.34"


def run(*command, cwd=None, env=None):
    subprocess.run(command, cwd=cwd, env=env, check=True)


def prepare_checkout(workspace, checkout):
    if checkout is None:
        checkout = workspace / "pinned"
        run("git", "init", "-q", str(checkout))
        run("git", "fetch", "-q", "--depth=1", "--no-tags", UPSTREAM, COMMIT, cwd=checkout)
        run("git", "checkout", "-q", "--detach", COMMIT, cwd=checkout)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    if actual != COMMIT:
        raise SystemExit("The Mihomo checkout does not match the pinned upstream commit")
    return checkout


def pristine_copy(checkout, workspace):
    source = workspace / SOURCE_NAME
    source.mkdir()
    archive = workspace / "upstream-source.tar"
    with archive.open("wb") as stream:
        subprocess.run(["git", "archive", "--format=tar", COMMIT], cwd=checkout, stdout=stream, check=True)
    run("tar", "-xf", str(archive), "-C", str(source))
    run("git", "apply", "--check", "--whitespace=error-all", str(HERE / "nx-fakeip-broker.patch"), cwd=source)
    run("git", "apply", "--whitespace=error-all", str(HERE / "nx-fakeip-broker.patch"), cwd=source)
    return source


def normalize_member(entry):
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = "root"
    entry.mtime = SOURCE_EPOCH
    if entry.isdir() or entry.mode & 0o111:
        entry.mode = 0o755
    elif entry.isfile():
        entry.mode = 0o644
    return entry


def source_archive(source, output):
    target = output / "mihomo-ha-source.tar.gz"
    with tempfile.NamedTemporaryFile(dir=output, prefix=".mihomo-source-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=SOURCE_EPOCH) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    archive.add(source, arcname=SOURCE_NAME, filter=normalize_member)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--checkout", type=Path, help="reuse a verified checkout at the exact upstream commit")
    parser.add_argument("--output", type=Path, default=HERE.parent / "dist" / "mihomo-ha")
    parser.add_argument("--arch", choices=("arm64", "amd64"), action="append",
                        help="repeat to select targets; default builds both")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GOENV": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "", "GOEXPERIMENT": ""}
    go = env.get("GO", "go")
    with tempfile.TemporaryDirectory(prefix="nx-mihomo-ha-") as directory:
        workspace = Path(directory).resolve()
        checkout = prepare_checkout(workspace, args.checkout)
        source = pristine_copy(checkout, workspace)
        run(go, "mod", "download", cwd=source, env=env)
        run(go, "mod", "verify", cwd=source, env=env)
        run(go, "mod", "vendor", cwd=source, env=env)
        shutil.copy2(HERE / "build-from-source.sh", source)
        shutil.copyfile(HERE / "nx-fakeip-broker.patch", source / "nx-fakeip-broker.patch")
        shutil.copyfile(HERE / "README.md", source / "NX-HA-BUILD.md")
        for arch in args.arch or ("arm64", "amd64"):
            name = f"mihomo-linux-{arch}"
            binary = workspace / name
            run("sh", str(source / "build-from-source.sh"), arch, str(binary), cwd=source, env=env)
            shutil.copy2(binary, output / name)
        source_archive(source, output)


if __name__ == "__main__":
    main()
