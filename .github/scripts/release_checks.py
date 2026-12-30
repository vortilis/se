#!/usr/bin/env python3
"""Checks of a VorPilot Server release: what is in the images and charts before they
are published. The standard library only, straight from the files.

A release is a directory:

  scout/, frontend/        the images as OCI layouts, every platform and its SBOM
  charts/<chart>-<version>.tgz
  third-party-images.txt   the other images the hub's chart runs, by digest
  scout.json, …            of each image its version and digest, as it was built

  inspect            one image: platforms, SBOM, labels, licenses, and what its files say
                     of themselves (version, license server, modules, the web UI's parts)
  record             write <component>.json over a layout
  checked-runs       of the runs GitHub lists, on stdin, those that built and checked this
                     commit on its release branch, the newest first
  fresh-artifacts    of a run's artifacts, on stdin, the names of those still kept and not
                     older than a day
  check-publishable  the images are of this version and commit, and the recorded ones;
                     prints "<component> <digest> <digest of each platform>…"
  third-party        the third-party images of the hub's chart, fully qualified
  yaml-set           set scalars in a YAML file in place, keeping its comments
  check-chart        name, version and appVersion of a chart package and of every
                     bundled subchart, and the license in it
  check-rendered     the release's own images in a rendered chart are exactly
                     <repository>:<version>, and every other is in the list third-party
                     prints
  file-digest        sha256 of a file, as a registry names a layer
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ".github/workflows/release.yml"
COMPONENTS = ("scout", "frontend")
# What goes with every copy: the license, and whose it is.
OWN_TERMS = ("LICENSE", "NOTICE")

SCOUT = "usr/local/bin/scout"
WEB_ROOT = "usr/share/nginx/html"
# What a published build of each component talks to: the license server compiled into
# Scout, and the tier the web UI names, beside no other.
LICENSE_SERVER = b"https://api.vortilis.com/license"
WEB_TIER = re.compile(rb"vorpilot-tier:([a-z]+)")
# Scout with this repository's scout/ compiled in, not the open core's own; and a module
# every Scout links: with it there, a vulnerability scan reads the modules.
SCOUT_PACKAGE = "vortilis.com/vorpilot/internal/enterprise/cmd/scout"
SCOUT_MODULE = "k8s.io/client-go"
# The web UI with this repository's frontend/ laid in: its pages beside index.html, the
# name of its port-forward helper, and a style that nothing in the core uses.
WEB_PAGES = ("index.html", "kubectl-renew.html", "kubectl-approve.html")
WEB_HELPER = b"vorpf"
WEB_STYLE = rb".max-h-\[85vh\]{"
# ELF e_machine of each platform. On an arm64 machine an arm64 binary runs in an amd64
# container as well, so starting it proves nothing.
ELF_MACHINES = {"linux/arm64": 183, "linux/amd64": 62}

LABEL = "org.opencontainers.image."
CORE_LABEL = "com.vortilis.vorpilot.core"
REF_NAME = "org.opencontainers.image.ref.name"
SPDX_PREDICATE = "https://spdx.dev/Document"


class CheckError(Exception):
    """A check that could not go on; the message says why."""


# ---- images -----------------------------------------------------------------------

class Layout:
    """An OCI image layout directory with one tagged image."""

    def __init__(self, root: Path, tag: str):
        self.root = root
        if not (root / "index.json").is_file():
            raise CheckError(f"{root}: not an OCI image layout (no index.json)")
        entries = [entry for entry in json.loads((root / "index.json").read_text()).get("manifests", [])
                   if entry.get("annotations", {}).get(REF_NAME) == tag]
        if len(entries) != 1:
            raise CheckError(f"{root}: expected one image tagged {tag}, found {len(entries)}")
        self.digest = entries[0]["digest"]
        self.index = self.json_blob(self.digest)
        if "manifests" not in self.index:
            raise CheckError(f"{root}: not an image index — built without attestations?")

    def blob(self, digest: str) -> Path:
        return self.root / "blobs" / digest.replace(":", "/", 1)

    def json_blob(self, digest: str) -> dict:
        return json.loads(self.blob(digest).read_text())

    def platforms(self) -> dict[str, str]:
        """Platform → digest of its manifest, the attestations left out."""
        found = {}
        for entry in self.index["manifests"]:
            platform = entry.get("platform", {})
            if platform.get("os") != "unknown":
                name = "/".join(platform[key] for key in ("os", "architecture", "variant") if platform.get(key))
                found[name] = entry["digest"]
        return found

    def has_sbom(self, manifest: str) -> bool:
        for entry in self.index["manifests"]:
            notes = entry.get("annotations", {})
            if (notes.get("vnd.docker.reference.type") == "attestation-manifest"
                    and notes.get("vnd.docker.reference.digest") == manifest):
                return any(layer.get("annotations", {}).get("in-toto.io/predicate-type") == SPDX_PREDICATE
                           for layer in self.json_blob(entry["digest"]).get("layers", []))
        return False

    def labels(self, manifest: str) -> dict:
        config = self.json_blob(self.json_blob(manifest)["config"]["digest"])
        return config.get("config", {}).get("Labels") or {}

    def files(self, manifest: str, patterns: tuple[str, ...]) -> dict[str, bytes]:
        """The files that match, as the image presents them: of the last layer that has
        them, without those a layer above removes."""
        found: dict[str, bytes] = {}
        for layer in self.json_blob(manifest)["layers"]:
            added, removed = {}, []
            with tarfile.open(self.blob(layer["digest"])) as archive:
                for member in archive:
                    path = PurePosixPath("/", member.name).relative_to("/")
                    if path.name == ".wh..wh..opq":  # the whole directory below
                        removed.append(f"{path.parent}/")
                    elif path.name.startswith(".wh."):
                        removed.append(str(path.with_name(path.name[4:])))
                    elif member.isfile() and any(fnmatch.fnmatchcase(str(path), pattern) for pattern in patterns):
                        added[str(path)] = archive.extractfile(member).read()
            gone = tuple(name if name.endswith("/") else name + "/" for name in removed)
            found = {path: content for path, content in found.items()
                     if path not in removed and not path.startswith(gone)} | added
        return found


def build_info(binary: bytes) -> tuple[str, set[str], str]:
    """Main package, modules and Go tags from a Go binary's build info."""
    match = re.search(rb"path\t([^\n]+)\n((?:(?:mod|dep|=>|build)\t[^\n]*\n)+)", binary)
    if match is None:
        return "", set(), ""
    lines = match.group(2).decode(errors="replace").splitlines()
    tags = [line.removeprefix("build\t-tags=") for line in lines if line.startswith("build\t-tags=")]
    return (match.group(1).decode(errors="replace"),
            {line.split("\t")[1] for line in lines if line.startswith("dep\t")}, ",".join(tags))


def scout_failures(files: dict[str, bytes], version: str, platform: str) -> list[str]:
    binary = files.get(SCOUT, b"")
    if binary[:6] != b"\x7fELF\x02\x01" or int.from_bytes(binary[18:20], "little") != ELF_MACHINES[platform]:
        return [f"{SCOUT} is no {platform} binary"]
    failures = []
    # Not after a "v" or a digit: that is a module's version.
    if not re.search(rb"(?<![v\d.])" + re.escape(version.encode()) + rb"(?![\d.+-])", binary):
        failures.append(f"Scout does not say version {version}")
    if LICENSE_SERVER not in binary:
        failures.append(f"Scout does not name {LICENSE_SERVER.decode()}")
    package, modules, tags = build_info(binary)
    if package != SCOUT_PACKAGE:
        failures.append(f"Scout is built from {package or 'an unknown package'}, not {SCOUT_PACKAGE}")
    if SCOUT_MODULE not in modules:
        failures.append("Scout does not list its modules: a vulnerability scan would find nothing in it")
    if tags:
        failures.append(f"Scout is built with the Go tags {tags}; a published build has none")
    if "licenses/third-party/go/LICENSE" not in files:
        failures.append("the licenses of Scout's modules are missing")
    return failures


def frontend_failures(files: dict[str, bytes], version: str, platform: str) -> list[str]:
    assets = b"\0".join(content for path, content in files.items() if path.startswith(f"{WEB_ROOT}/assets/"))
    # Pages of ours: nginx's image brings an index.html of its own.
    failures = [f"the web UI has no {page}" for page in WEB_PAGES
                if b"/assets/" not in files.get(f"{WEB_ROOT}/{page}", b"")]
    if not re.search(rb"[\"'`]" + re.escape(version.encode()) + rb"[\"'`]", assets):
        failures.append(f"the web UI does not say version {version}")
    tiers = sorted({tier.decode() for tier in WEB_TIER.findall(assets)})
    if tiers != ["production"]:
        failures.append(f"the web UI is of the tiers {tiers}, expected production alone")
    if WEB_HELPER not in assets:
        failures.append("the web UI is the open core's alone: frontend/ is not in it")
    if WEB_STYLE not in assets:
        failures.append("the web UI lacks the styles that only frontend/ uses")
    if "licenses/third-party.json" not in files:
        failures.append("the list of the web UI's packages and their licenses is missing")
    return failures


def inspect(component: str, layout: Layout, version: str, revision: str, platforms: list[str]) -> list[str]:
    """Everything wrong with one image."""
    found = layout.platforms()
    if sorted(found) != sorted(platforms):
        return [f"{component}: built for {sorted(found)}, expected {sorted(platforms)}"]
    wanted = {LABEL + "version": version, LABEL + "revision": revision,
              CORE_LABEL: " ".join((ROOT / "core.version").read_text().split())}
    content, patterns = {"scout": (scout_failures, (SCOUT, "licenses/*")),
                         "frontend": (frontend_failures, (f"{WEB_ROOT}/*", "licenses/*"))}[component]
    failures = []
    for platform, manifest in sorted(found.items()):
        labels = layout.labels(manifest)
        wrong = [f"label {key} is {labels.get(key)!r}, expected {value!r}"
                 for key, value in wanted.items() if labels.get(key) != value]
        if not layout.has_sbom(manifest):
            wrong.append("no SBOM")
        files = layout.files(manifest, patterns)
        wrong += [f"/licenses/{name} is not this repository's" for name in OWN_TERMS
                  if files.get(f"licenses/{name}") != (ROOT / name).read_bytes()]
        if not {"licenses/vorpilot/LICENSE", "licenses/vorpilot/NOTICE"} <= set(files):
            wrong.append("the open core's LICENSE and NOTICE are missing")
        failures += [f"{component} {platform}: {failure}" for failure in wrong + content(files, version, platform)]
    return failures


def record(directory: Path, component: str, version: str) -> None:
    digest = Layout(directory / component, version).digest
    (directory / f"{component}.json").write_text(json.dumps({"version": version, "digest": digest}) + "\n")


def checked_runs(answer: str, repository: str, branch: str, commit: str) -> list[int]:
    """The runs of the release workflow that a push of the branch started for the commit
    and that passed. The answer is asked for by these terms; what is published hangs on
    them, so none is taken on trust."""
    wanted = {"path": WORKFLOW, "event": "push", "head_branch": branch, "head_sha": commit,
              "status": "completed", "conclusion": "success"}
    try:
        return sorted((run["id"] for run in json.loads(answer)["workflow_runs"]
                       if all(run[key] == value for key, value in wanted.items())
                       and run["head_repository"]["full_name"] == repository), reverse=True)
    except (ValueError, KeyError, TypeError) as error:
        raise CheckError(f"this is no list of runs: {error!r}") from None


def fresh_artifacts(answer: str) -> list[str]:
    """The names of a run's artifacts that are still there and not older than a day: an
    older image lacks the security fixes since then. Each by its own time, not the run's:
    when failed jobs run again, the run begins anew and what the others made does not. Of
    several with one name the newest counts, as for the action that downloads them."""
    # The answer's own form of a time; two of them compare as text.
    since = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        newest = {artifact["name"]: artifact
                  for artifact in sorted(json.loads(answer)["artifacts"], key=lambda artifact: artifact["id"])}
        return [name for name, artifact in newest.items()
                if artifact["expired"] is False and artifact["created_at"] >= since]
    except (ValueError, KeyError, TypeError) as error:
        raise CheckError(f"this is no list of artifacts: {error!r}") from None


def check_publishable(directory: Path, version: str, revision: str) -> list[list[str]]:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise CheckError(f"{version} is not X.Y.Z")
    # Every image before the first push: a missing one must not show after the others are out.
    rows = []
    for component in COMPONENTS:
        path = directory / f"{component}.json"
        if not path.is_file():
            raise CheckError(f"{path} missing")
        built = json.loads(path.read_text())
        if built["version"] != version:
            raise CheckError(f"{component} was built as {built['version']}, not {version}")
        layout = Layout(directory / component, version)
        if layout.digest != built["digest"]:
            raise CheckError(f"{component} is {layout.digest}, {path.name} says {built['digest']}")
        # Another run may have built it (checked-run.sh): of the very commit that is tagged.
        for platform, manifest in layout.platforms().items():
            commit = layout.labels(manifest).get(LABEL + "revision")
            if commit != revision:
                raise CheckError(f"{component} {platform} is built from {commit}, not from {revision}")
        rows.append([component, layout.digest, *layout.platforms().values()])
    return rows


# ---- YAML scalars, edited in place --------------------------------------------------
# A chart's files are documentation too (helm show values prints values.yaml), so they
# are edited line by line and every other line stays as it is. Only scalars of block
# mappings are addressed; anything else is refused.

_KEY = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z0-9_.-]+):(?P<rest>(?:\s.*)?)$")
_ITEM = re.compile(r"^ *- ")


def _split_comment(rest: str) -> tuple[str, str]:
    """Value and trailing comment of what follows "key:"."""
    quote = None
    for index, char in enumerate(rest):
        if quote:
            if char == quote and not (quote == '"' and rest[index - 1] == "\\"):
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or rest[index - 1] in " \t"):
            return rest[:index], rest[index:]
    return rest, ""


def _scalars(text: str):
    """(line number, path, value, column) of every entry of a block mapping with its value
    on the line; the value of a block scalar is None. A key inside a sequence has "[]" in
    its path, so no dotted path reaches into a list."""
    stack: list[tuple[int, str]] = []
    block_indent = None
    for number, line in enumerate(text.split("\n")):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        if _ITEM.match(line):
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, "[]"))
            # The item's first key sits two columns in; same length, same columns.
            line = " " * (indent + 2) + line[indent + 2:]
            indent += 2
        match = _KEY.match(line)
        if not match:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = [entry for _, entry in stack] + [match["key"]]
        value, _ = _split_comment(match["rest"])
        if not value.strip():
            stack.append((indent, match["key"]))
        elif value.strip()[0] in "|>":
            block_indent = indent
            yield number, path, None, match.start("rest")
        else:
            yield number, path, value, match.start("rest")


def _find_scalar(text: str, path: str) -> tuple[int, str, int]:
    hits = [hit for hit in _scalars(text) if hit[1] == path.split(".")]
    if len(hits) != 1:
        raise CheckError(f"{path}: {'not found' if not hits else f'found {len(hits)} times'}")
    number, _, value, column = hits[0]
    if value is None or value.strip()[0] in "{[&*!":
        raise CheckError(f"{path} does not hold a plain scalar")
    return number, value.strip(), column


def get_scalar(text: str, path: str) -> str:
    value = _find_scalar(text, path)[1]
    if value.startswith('"'):
        return json.loads(value)
    return value[1:-1].replace("''", "'") if value.startswith("'") else value


def set_scalar(text: str, path: str, value: str) -> str:
    """text with the scalar at the dotted path replaced by value (quoted)."""
    number, _, column = _find_scalar(text, path)
    lines = text.split("\n")
    _, comment = _split_comment(lines[number][column:])
    lines[number] = lines[number][:column] + " " + json.dumps(value) + (f"  {comment}" if comment else "")
    return "\n".join(lines)


# ---- charts -----------------------------------------------------------------------

def third_party(values: str) -> list[str]:
    """The images of the hub's chart that are not this release's, with their registry:
    a script that mirrors them never guesses it."""
    references = []
    for block in ("envoy.image", "oauth2Proxy.image"):
        reference = f"{get_scalar(values, block + '.repository')}:{get_scalar(values, block + '.tag')}"
        digest = get_scalar(values, block + ".digest")
        references.append(reference + (f"@{digest}" if digest else ""))
    references.append(get_scalar(values, "scout.kubeconfig.decompressImage"))
    return [qualified(reference) for reference in references]


def qualified(reference: str) -> str:
    """An image reference with its registry."""
    first, slash, _ = reference.partition("/")
    if not slash:
        return f"docker.io/library/{reference}"
    return reference if "." in first or ":" in first else f"docker.io/{reference}"


def check_chart(package: Path, name: str, version: str) -> list[str]:
    if not package.is_file():
        return [f"{package.name} missing"]
    files = {}
    with tarfile.open(package, mode="r:gz") as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if member.isdir():
                continue
            if not member.isfile() or parts[0] != name or ".." in parts:
                return [f"{package.name}: {member.name} is no plain file of the chart {name}"]
            files[member.name] = archive.extractfile(member).read()
    failures = [f"{package.name}: {term} is not this repository's" for term in OWN_TERMS
                if files.get(f"{name}/{term}") != (ROOT / term).read_bytes()]
    # <name>/Chart.yaml, <name>/charts/<subchart>/Chart.yaml, and so on down.
    charts = [path for path in files if re.fullmatch(rf"{re.escape(name)}(/charts/[^/]+)*/Chart\.yaml", path)]
    if f"{name}/Chart.yaml" not in charts:
        failures.append(f"{package.name}: no Chart.yaml")
    failures += [f"{package.name}: {path} is packed; subcharts are bundled as directories"
                 for path in files if path.endswith(".tgz")]
    for path in charts:
        text = files[path].decode()
        wanted = {"version": version, "appVersion": version} | ({"name": name} if path == f"{name}/Chart.yaml" else {})
        for key, value in wanted.items():
            try:
                actual = get_scalar(text, key)
            except CheckError:
                actual = None
            if actual != value:
                failures.append(f"{package.name}: {path} has {key} {actual!r}, expected {value!r}")
    return failures


_IMAGE = re.compile(r"""^\s*(?:-\s+)?image:\s*["']?([^"'\s]+)["']?\s*$""", re.M)


def rendered_failures(manifest: str, registry: str, version: str, names: list[str], others: list[str]) -> list[str]:
    """A chart of version X runs the images of X: every image of the registry in the
    rendered chart is one of the names, at this version, and each name is there. Any other
    image is one of the others: it is scanned and listed with the release."""
    images = {qualified(image) for image in _IMAGE.findall(manifest)}
    own = {image for image in images if image.startswith(registry + "/")}
    wanted = {f"{registry}/{name}:{version}" for name in names}
    return ([f"{image} is not in the rendered chart" for image in sorted(wanted - own)]
            + [f"{image} is in the rendered chart, expected {sorted(wanted)}" for image in sorted(own - wanted)]
            + [f"{image} is not among the third-party images" for image in sorted(images - own - set(others))])


# ---- command line -----------------------------------------------------------------

def report(failures: list[str], success: str) -> int:
    for failure in failures:
        print(f"   ✗ {failure}")
    if not failures:
        print(f"   ✓ {success}")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, *options: str) -> argparse.ArgumentParser:
        added = commands.add_parser(name)
        for option in options:
            added.add_argument(option, required=True)
        return added

    command("inspect", "--dir", "--version", "--revision", "--platforms").add_argument("component", choices=COMPONENTS)
    command("record", "--dir", "--version").add_argument("component", choices=COMPONENTS)
    command("checked-runs", "--repository", "--branch", "--commit")
    command("fresh-artifacts")
    command("check-publishable", "--dir", "--version", "--revision")
    command("third-party", "--values")
    command("yaml-set", "--file").add_argument("--set", action="append", required=True, help="path=value, repeated")
    command("check-chart", "--package", "--name", "--version")
    command("check-rendered", "--manifest", "--registry", "--version", "--third-party").add_argument("names", nargs="*")
    command("file-digest", "--file")

    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            failures = inspect(args.component, Layout(Path(args.dir) / args.component, args.version), args.version,
                               args.revision, args.platforms.split(","))
            return report(failures, f"{args.component} {args.version}: {args.platforms}, labels, licenses, SBOM, contents")
        if args.command == "record":
            record(Path(args.dir), args.component, args.version)
        elif args.command == "checked-runs":
            for run in checked_runs(sys.stdin.read(), args.repository, args.branch, args.commit):
                print(run)
        elif args.command == "fresh-artifacts":
            for name in fresh_artifacts(sys.stdin.read()):
                print(name)
        elif args.command == "check-publishable":
            for row in check_publishable(Path(args.dir), args.version, args.revision):
                print(*row)
        elif args.command == "third-party":
            print("\n".join(third_party(Path(args.values).read_text())))
        elif args.command == "yaml-set":
            text = Path(args.file).read_text()
            for item in args.set:
                text = set_scalar(text, *item.split("=", 1))
            Path(args.file).write_text(text)
        elif args.command == "check-chart":
            return report(check_chart(Path(args.package), args.name, args.version), f"{args.name} {args.version}")
        elif args.command == "check-rendered":
            failures = rendered_failures(Path(args.manifest).read_text(), args.registry, args.version, args.names,
                                         Path(args.third_party).read_text().split())
            return report(failures, f"{Path(args.manifest).stem} renders {' and '.join(args.names) or 'no image of ours'}")
        elif args.command == "file-digest":
            print("sha256:" + hashlib.sha256(Path(args.file).read_bytes()).hexdigest())
    except CheckError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
