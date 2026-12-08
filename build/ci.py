"""Build and publish the selected MTProxy without touching deployed servers.

Only the publish job needs a writable GitHub token. Upstream code executes in
the separate read-only build job. A failed build never advances build.json.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "Git-think/Salksd"
BRANCH = "unbound_m"
BINARY = "unbound_m"
ARCHIVE = BINARY + ".tar.gz"
ASSETS = (ARCHIVE, "SHA256SUMS", "info.json")
RECIPE_FILES = (
    ".github/workflows/build-unbound-m.yml",
    "build/ci.py", "build/smoke.py", "build/test_ci.py", "build/upstream.json",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def blob_sha(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def version(tag):
    require(isinstance(tag, str) and re.fullmatch(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", tag),
            "Only stable vMAJOR.MINOR.PATCH release tags are accepted")
    return tuple(map(int, tag[1:].split(".")))


def commit_sha(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value), "Invalid Git commit SHA")
    return value


def git(*args, cwd=ROOT):
    return subprocess.check_output(["git", *args], cwd=cwd, text=True, encoding="utf-8").strip()


class GitHub:
    def __init__(self):
        self.token = os.environ.get("GH_TOKEN", "")

    def request(self, path, method="GET", data=None, missing=False):
        require(path.startswith("/repos/") and "\n" not in path, "Invalid API path")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "Salksd-mtg-build",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        request = urllib.request.Request("https://api.github.com" + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                content = response.read()
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            # Do not dump request headers or raw server messages into build logs.
            raise RuntimeError(f"GitHub {method} failed with HTTP {error.code}: {path.split('?')[0]}") from None
        return json.loads(content) if content else None


def select_source(config, release, resolved_commit, previous):
    require(not release.get("draft") and not release.get("prerelease"), "Upstream release is not stable")
    tag = release["tag_name"]
    current = version(tag)
    minimum = version(config["minimum_tag"])
    commit_sha(resolved_commit)
    require(current >= minimum, "Upstream release is older than the reviewed baseline")
    if tag == config["minimum_tag"]:
        require(resolved_commit == config["minimum_commit"], "Reviewed upstream tag moved")
    if previous:
        old = previous["source"]
        require(current >= version(old["tag"]), "Refusing an automatic upstream downgrade")
        if tag == old["tag"]:
            require(resolved_commit == old["commit"], "Previously published upstream tag moved")
    return {"repository": config["repository"], "tag": tag, "commit": resolved_commit}


def recipe_sha():
    parts = []
    for name in RECIPE_FILES:
        parts.extend((name.encode(), b"\0", (ROOT / name).read_bytes().replace(b"\r\n", b"\n"), b"\0"))
    return sha256(b"".join(parts))


def build_key(source, recipe):
    return f"unbound-m-{source['tag']}-{source['commit'][:12]}-{recipe[:12]}"


def verify_tree(tree, expected):
    require(not tree.get("truncated"), "Artifact tree was truncated")
    assets = {asset["path"]: asset for asset in tree["tree"]}
    require(set(ASSETS).issubset(assets), "Build commit is missing required artifact files")
    for name in ASSETS:
        require(assets[name]["size"] > 0, f"Empty release asset: {name}")
        require(assets[name]["type"] == "blob" and assets[name]["mode"] == "100644", "Unexpected artifact entry")
        require(assets[name]["sha"] == expected[name]["git_blob_sha"], f"Published asset digest differs: {name}")
        require(assets[name]["size"] == expected[name]["size"], f"Published asset size differs: {name}")
    return assets


def plan(force=False):
    config = read_json(ROOT / "build/upstream.json")
    require(config["repository"] == "dolonet/mtg-multi", "Unexpected upstream repository")
    api = GitHub()
    release = api.request(f"/repos/{config['repository']}/releases/latest")
    # Validate before using a tag in a URL or workflow output.
    version(release["tag_name"])
    commit = api.request(f"/repos/{config['repository']}/commits/{release['tag_name']}")["sha"]
    state_path = ROOT / "build.json"
    previous = read_json(state_path) if state_path.exists() else None
    source = select_source(config, release, commit, previous)
    recipe = recipe_sha()
    key = build_key(source, recipe)
    needed = True
    if previous and previous["build"]["key"] == key and not force:
        published = api.request(f"/repos/{REPOSITORY}/git/commits/{commit_sha(previous['build']['commit'])}", missing=True)
        if published:
            tree = api.request(f"/repos/{REPOSITORY}/git/trees/{published['tree']['sha']}")
            verify_tree(tree, previous["assets"])
            needed = False
    result = {"schema": 1, "source": source, "recipe_sha256": recipe,
              "recipe_commit": commit_sha(git("rev-parse", "HEAD")),
              "build_key": key, "goos": config["goos"], "goarch": config["goarch"],
              "freebsd_test_release": config["freebsd_test_release"], "needed": needed}
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as target:
            for key, value in {"plan": json.dumps(result, separators=(",", ":")),
                               "needed": str(needed).lower(), "source_sha": source["commit"],
                               "recipe_commit": result["recipe_commit"]}.items():
                target.write(f"{key}={value}\n")
    print(json.dumps(result, indent=2))


def load_plan():
    data = json.loads(os.environ["MTG_PLAN"])
    require(data["source"]["repository"] == "dolonet/mtg-multi", "Unexpected build source")
    version(data["source"]["tag"])
    commit_sha(data["source"]["commit"])
    commit_sha(data["recipe_commit"])
    require(data["goos"] == "freebsd" and data["goarch"] == "amd64", "Unexpected build target")
    require(data["recipe_sha256"] == recipe_sha(), "Build recipe differs from selected recipe")
    require(data["build_key"] == build_key(data["source"], data["recipe_sha256"]), "Unexpected build key")
    return data


def verify_elf(data):
    require(len(data) >= 64 and data[:4] == b"\x7fELF", "Artifact is not ELF")
    require(data[4:6] == b"\x02\x01", "Artifact is not 64-bit little-endian ELF")
    require(data[7] == 9, "Artifact is not marked for FreeBSD")
    require(struct.unpack_from("<H", data, 18)[0] == 62, "Artifact is not amd64")


def build(source, output):
    selected = load_plan()
    source, output = Path(source).resolve(), Path(output).resolve()
    require(git("rev-parse", "HEAD", cwd=source) == selected["source"]["commit"], "Upstream checkout differs")
    output.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(GOOS="freebsd", GOARCH="amd64", CGO_ENABLED="0", GOAMD64="v1")
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags",
                    "-s -w -X main.version=" + selected["source"]["tag"][1:],
                    "-o", str(output / "unbound_m"), "."], cwd=source, env=env, check=True)
    verify_elf((output / "unbound_m").read_bytes())
    info = {key: value for key, value in selected.items() if key != "needed"}
    info["go_version"] = subprocess.check_output(["go", "version"], cwd=source, text=True).strip()
    write_json(output / "info.json", info)


def package(source, output):
    selected = load_plan()
    output, source = Path(output), Path(source)
    results = read_json(output / "freebsd-smoke.json")
    require(results["passed"] and results["system"] == "FreeBSD", "FreeBSD smoke test did not pass")
    binary = (output / "unbound_m").read_bytes()
    verify_elf(binary)
    require(results["binary_sha256"] == sha256(binary), "Smoke test used a different binary")
    require(results["release"].startswith(selected["freebsd_test_release"] + "-"), "Unexpected FreeBSD test version")
    info = read_json(output / "info.json")
    info["tests"] = {"upstream_go_tests": "passed", "freebsd": results}
    write_json(output / "info.json", info)
    files = {"unbound_m": output / "unbound_m", "info.json": output / "info.json",
             "LICENSE": source / "LICENSE", "LICENSE.telemt": source / "web/LICENSE.telemt"}
    with tarfile.open(output / ARCHIVE, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        for name, path in files.items():
            data = path.read_bytes()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o755 if name == "unbound_m" else 0o644
            archive.addfile(member, io.BytesIO(data))
    sums = "".join(f"{sha256((output / name).read_bytes())}  {name}\n" for name in (ARCHIVE, "info.json"))
    (output / "SHA256SUMS").write_text(sums, encoding="ascii", newline="\n")


def inspect_package(output, selected):
    output = Path(output)
    contents = {name: (output / name).read_bytes() for name in ASSETS}
    expected_sums = "".join(f"{sha256(contents[name])}  {name}\n" for name in (ARCHIVE, "info.json"))
    require(contents["SHA256SUMS"].decode("ascii") == expected_sums, "Checksum file differs from artifacts")
    info = json.loads(contents["info.json"])
    for key in ("source", "recipe_sha256", "recipe_commit", "build_key", "goos", "goarch"):
        require(info[key] == selected[key], f"Artifact metadata differs: {key}")
    require(info["tests"]["upstream_go_tests"] == "passed", "Upstream tests did not pass")
    results = info["tests"]["freebsd"]
    require(results["passed"] and results["system"] == "FreeBSD", "Missing FreeBSD test result")
    require(results["release"].startswith(selected["freebsd_test_release"] + "-"), "Unexpected tested FreeBSD version")
    with tarfile.open(fileobj=io.BytesIO(contents[ARCHIVE]), mode="r:gz") as archive:
        members = archive.getmembers()
        require(len(members) == 4 and {m.name for m in members} ==
                {"unbound_m", "info.json", "LICENSE", "LICENSE.telemt"}, "Unexpected archive members")
        require(all(m.isfile() and m.size <= 100_000_000 for m in members), "Unsafe archive member")
        binary = archive.extractfile("unbound_m").read()
        verify_elf(binary)
        require(results["binary_sha256"] == sha256(binary), "Packaged binary differs from tested binary")
        require(archive.extractfile("info.json").read() == contents["info.json"], "Archive metadata differs")
    expected = {name: {"sha256": sha256(data), "git_blob_sha": blob_sha(data), "size": len(data)} for name, data in contents.items()}
    return contents, expected, info


def publish(output):
    import base64

    selected = load_plan()
    contents, expected, info = inspect_package(output, selected)
    api = GitHub()
    head = api.request(f"/repos/{REPOSITORY}/git/ref/heads/{BRANCH}")["object"]["sha"]
    require(head == selected["recipe_commit"], "Build branch moved; rerun against its new commit")
    old = api.request(f"/repos/{REPOSITORY}/git/commits/{commit_sha(head)}")
    entries = []
    for name, data in contents.items():
        require(len(data) < 50_000_000, "Artifact exceeds the configured Git blob size limit")
        blob = api.request(f"/repos/{REPOSITORY}/git/blobs", "POST", {
            "encoding": "base64", "content": base64.b64encode(data).decode("ascii")})
        require(blob['sha'] == expected[name]['git_blob_sha'], "Uploaded Git blob differs")
        entries.append({"path": name, "mode": "100644", "type": "blob", "sha": blob["sha"]})
    # Preserve every source/configuration file in the existing branch tree.
    # Only the three named generated artifact files are updated here.
    tree = api.request(f"/repos/{REPOSITORY}/git/trees", "POST", {"base_tree": old['tree']['sha'], "tree": entries})
    commit = api.request(f"/repos/{REPOSITORY}/git/commits", "POST", {
        "message": f"Build MTProxy {info['source']['tag']} for FreeBSD from {info['source']['commit']}",
        "tree": tree["sha"], "parents": [head]})["sha"]
    api.request(f"/repos/{REPOSITORY}/git/refs/heads/{BRANCH}", "PATCH", {"sha": commit, "force": False})
    verified = api.request(f"/repos/{REPOSITORY}/git/trees/{tree['sha']}")
    verify_tree(verified, expected)
    state = {"schema": 1, "source": info["source"], "recipe_sha256": info["recipe_sha256"],
             "build": {"key": selected['build_key'], "branch": BRANCH, "commit": commit}, "tests": info["tests"],
             "assets": {name: dict(expected[name], url=f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/{name}")
                        for name in ASSETS}}
    # Two commits avoid a self-referencing commit hash: first artifacts, then
    # their manifest. Until the second push, the old manifest still pins the
    # old usable artifacts. No branch-tip archive is trusted by a consumer.
    git("fetch", "origin", BRANCH)
    git("checkout", "--detach", commit)
    write_json(ROOT / "build.json", state)
    git("add", "--", "build.json")
    if git("diff", "--cached", "--name-only"):
        require(git("diff", "--cached", "--name-only") == "build.json", "Unexpected staged file")
        git("-c", "user.name=github-actions[bot]", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit", "-m", f"Publish tested MTProxy {info['source']['tag']} for FreeBSD")
        git("push", "origin", f"HEAD:{BRANCH}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as target:
            target.write(f"Published {selected['build_key']}\n\nArtifact branch commit: {commit}\n\nSource: {info['source']['commit']}\n")
    print("Published unbound_m and updated build.json:", commit)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("plan", "build", "package", "publish"))
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--source", default="upstream")
    parser.add_argument("--output", default="build-out")
    args = parser.parse_args()
    if args.command == "plan":
        plan(args.force)
    elif args.command == "build":
        build(args.source, args.output)
    elif args.command == "package":
        package(args.source, args.output)
    else:
        publish(args.output)


if __name__ == "__main__":
    main()
