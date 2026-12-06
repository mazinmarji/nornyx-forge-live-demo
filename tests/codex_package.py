"""The public Codex package the hosted Windows job runs, pinned by digest.

Two archives from the public npm registry: the Windows x64 platform package
that holds Codex's own executable, and the package that holds the Node
bootstrap script. Each is refused unless its SHA-256 is the pinned one, and
both are unpacked into ONE tree, so the bootstrap finds the executable where
it looks when no platform package is installed beside it
(`<tree>/bin/codex.js` and `<tree>/vendor/<target>/bin/codex.exe`). The two
files a run starts are then checked against their own pinned digests.

No credential is fetched, held or passed. The job runs `python -m
tests.codex_package <tree>` to fetch and place the package; the tests read
the tree from NORNYX_FORGE_CODEX_PACKAGE and run Codex only on a
GitHub-hosted runner (`refusal` says why not otherwise).
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
import tarfile
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath

VERSION = "0.169.0"
TARGET = "x86_64-pc-windows-msvc"

#: The archives, in placing order, each with the SHA-256 it must have. The
#: platform package first, so that where both hold a file (`package.json`,
#: `README.md`) the tree keeps the bootstrap package's.
ARCHIVES: tuple[tuple[str, str], ...] = (
    (f"https://registry.npmjs.org/@openai/codex/-/codex-{VERSION}-win32-x64.tgz",
     "c48d07b46034d2b0a6c091227993c50e19c389680169244d0dcbb96c4ebc429f"),
    (f"https://registry.npmjs.org/@openai/codex/-/codex-{VERSION}.tgz",
     "5928066ef039439ee241552ef071434925a9c4471ed579bb72caabc6e4a02280"),
)

EXECUTABLE = f"vendor/{TARGET}/bin/codex.exe"
BOOTSTRAP = "bin/codex.js"

#: The files a run starts, under the tree, each with the SHA-256 it must have.
FILES: Mapping[str, str] = {
    EXECUTABLE: "ce1945eb440b5481ed1233ebaf32b7056ee7e4e452fa62ffe1cbfb26103cdee0",
    BOOTSTRAP: "e14fc83739c13c1074b12bd1acce4010c893c7f6fbfc1593b4a31d74cabb57af",
}

GATE = "NORNYX_FORGE_CODEX_PACKAGE"


class NotThePinnedPackage(ValueError):
    """An archive or a placed file is not the pinned one."""


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def place(blobs: Sequence[bytes], tree: Path, *,
          archives: Sequence[tuple[str, str]] = ARCHIVES,
          files: Mapping[str, str] = FILES) -> None:
    """Check each archive's digest, unpack every one into `tree` with its
    leading `package/` removed, then check each file a run starts. Nothing
    is unpacked unless every archive is the pinned one; a member that would
    leave the tree, a link or a device is refused by the data filter."""
    if len(blobs) != len(archives):
        raise NotThePinnedPackage(f"{len(blobs)} archives for {len(archives)} pins")
    for blob, (url, pinned) in zip(blobs, archives):
        actual = hashlib.sha256(blob).hexdigest()
        if actual != pinned:
            raise NotThePinnedPackage(f"{url}: sha256 {actual}, not the pinned {pinned}")
    tree.mkdir(parents=True, exist_ok=False)
    for blob in blobs:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            members = []
            for member in archive.getmembers():
                parts = PurePosixPath(member.name).parts
                if not parts or parts[0] != "package":
                    raise NotThePinnedPackage(f"{member.name!r} is outside package/")
                member.name = str(PurePosixPath(*parts[1:])) if len(parts) > 1 else "."
                members.append(member)
            archive.extractall(tree, members=members, filter="data")
    for relative, pinned in files.items():
        path = tree / relative
        actual = sha256_of(path) if path.is_file() else "absent"
        if actual != pinned:
            raise NotThePinnedPackage(f"{relative}: sha256 {actual}, not the pinned {pinned}")


def refusal() -> str | None:
    """Why the pinned Codex package may not run here, or None where it may."""
    if sys.platform != "win32":
        return "the pinned Codex package runs only on Windows"
    if not os.environ.get(GATE):
        return f"only a CI job that sets {GATE} runs the pinned Codex package"
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get(
            "RUNNER_ENVIRONMENT") != "github-hosted":
        return "the pinned Codex package runs only on a GitHub-hosted runner"
    return None


def tree() -> Path:
    """The placed tree, resolved, its files checked again."""
    root = Path(os.environ[GATE]).resolve()
    for relative, pinned in FILES.items():
        actual = sha256_of(root / relative)
        if actual != pinned:
            raise NotThePinnedPackage(f"{relative}: sha256 {actual}, not the pinned {pinned}")
    return root


def _fetch(url: str) -> bytes:
    import urllib.request  # noqa: PLC0415 - only the job's fetch reaches the network

    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310 - pinned https URL
        return response.read()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m tests.codex_package <tree>")
    target = Path(sys.argv[1])
    place([_fetch(url) for url, _ in ARCHIVES], target)
    for relative, pinned in FILES.items():
        print(f"{relative}: sha256 {pinned}")
    print(f"codex {VERSION} placed at {target.resolve()}")
