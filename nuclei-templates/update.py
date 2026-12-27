#!/usr/bin/env python3
"""Makes the templates that are built into RustScan, for `--nuclei` without a path.

    cargo build
    python3 nuclei-templates/update.py target/debug/rustscan v10.5.5

It downloads that release of nuclei-templates and writes three files here:

* ``templates.txt``: the release, its commit, and the path of every template
  that is built in. Read the changes to it before you commit them.
* ``templates.bin``: those templates, compressed. See ``pack`` for the format.
* ``LICENSE-nuclei-templates``: their licence.

With ``--check`` it writes nothing, and fails if the files here are not what it
would write.

The templates come from many people, so they are only read as text here. The
RustScan given picks those that it can run; it scans nothing for that.
"""

import argparse
import re
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = "https://github.com/projectdiscovery/nuclei-templates"

# On top of what nuclei itself leaves out, which is in its .nuclei-ignore.
LEFT_OUT_TAGS = {"intrusive"}
# These change something on the server, but don't have that tag.
LEFT_OUT = {
    # Saves a setting of the camera.
    "http/cves/2018/CVE-2018-12675.yaml",
    # Saves a setting, next to the command that it runs.
    "http/cves/2018/CVE-2018-14933.yaml",
    # Unlocks scheduled tasks.
    "http/cves/2019/CVE-2019-10232.yaml",
    # Switches a group of devices on.
    "http/cves/2020/CVE-2020-21998.yaml",
    # Empties the cache.
    "http/cves/2020/CVE-2020-36365.yaml",
    # Signs an address up for the newsletter.
    "http/cves/2021/CVE-2021-24288.yaml",
    # Saves the network settings of the device.
    "http/cves/2021/CVE-2021-31249.yaml",
    # Changes a setting.
    "http/cves/2022/CVE-2022-24900.yaml",
    # Can write a file, says its own description.
    "http/cves/2022/CVE-2022-27593.yaml",
    # Saves that a banner was put off.
    "http/cves/2023/CVE-2023-34020.yaml",
    # Turns the API of the device on.
    "http/cves/2024/CVE-2024-1212.yaml",
    # Resets the password of the administrator.
    "http/cves/2024/CVE-2024-5910.yaml",
    # Fetches the mail and publishes it as posts.
    "http/cves/2026/CVE-2026-110706.yaml",
    # Saves that a notice was closed.
    "http/cves/2026/CVE-2026-1277.yaml",
    # Empties the cache.
    "http/misconfiguration/aem/aem-cached-pages.yaml",
    # Empties the cache.
    "http/misconfiguration/unauthenticated-varnish-cache-purge.yaml",
    # Runs the database migrations that are waiting.
    "http/vulnerabilities/rails/rails6-xss.yaml",
    # Writes a file.
    "http/vulnerabilities/samsung/samsung-wlan-ap-rce.yaml",
    # Makes the server load another logging configuration.
    "http/vulnerabilities/springboot/springboot-actuators-jolokia-xxe.yaml",
    # Saves the order of a list.
    "http/vulnerabilities/wordpress/knr-widget-xss.yaml",
    # Activates a user account and logs in.
    "http/vulnerabilities/wordpress/wp-woocommerce-email-verification.yaml",
}

# Far more than the templates need now. Look at what is new before raising these.
MAX_TEMPLATES = 10_000
MAX_TEMPLATE_SIZE = 64 * 1024
# src/scripts/nuclei.rs has the same limit.
MAX_SIZE = 32 * 1024 * 1024
MAX_PACKED_SIZE = 3 * 1024 * 1024

SAFE_PATH = re.compile(r"http(/[A-Za-z0-9_][A-Za-z0-9._-]*)+\.yaml")


def git(folder, *arguments):
    command = ["git", "-C", str(folder), *arguments]
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout


def download(release, folder):
    """Gets the release and returns its commit. Nothing is checked out."""
    git(folder, "init", "--quiet", "--bare")
    git(folder, "fetch", "--quiet", "--depth", "1", UPSTREAM, f"refs/tags/{release}")
    return git(folder, "rev-parse", "FETCH_HEAD^{commit}").decode().strip()


def read_files(folder, commit):
    """Returns the text of the HTTP templates and of two other files, by path."""
    wanted = []
    listing = git(folder, "ls-tree", "-r", "-l", "-z", commit).decode()
    for entry in listing.rstrip("\0").split("\0"):
        details, path = entry.split("\t", 1)
        mode, _, blob, size = details.split()
        if path not in ("LICENSE.md", ".nuclei-ignore"):
            if not (path.startswith("http/") and path.endswith(".yaml")):
                continue
            if not SAFE_PATH.fullmatch(path):
                sys.exit(f"{path!r}: not a path that is expected here")
        if mode not in ("100644", "100755"):
            sys.exit(f"{path}: not a normal file")
        if int(size) > MAX_TEMPLATE_SIZE:
            print(f"left out, too large: {path} ({size} bytes)")
            continue
        wanted.append((path, blob))

    request = "".join(f"{blob}\n" for _, blob in wanted).encode()
    command = ["git", "-C", str(folder), "cat-file", "--batch"]
    data = subprocess.run(command, input=request, check=True, stdout=subprocess.PIPE).stdout
    files = {}
    for path, _ in wanted:
        header, _, data_left = data.partition(b"\n")
        size = int(header.split()[2])
        text = data_left[:size].decode("utf-8")
        if "\0" in text:
            sys.exit(f"{path}: has a NUL character")
        files[path] = text
        data = data_left[size + 1 :]
    return files


def read_ignore_list(text):
    """Returns the tags and the files that nuclei leaves out by default."""
    lists = {"tags": set(), "files": set()}
    current = None
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            if line.rstrip(":") in lists:
                current = lists[line.rstrip(":")]
            elif item := re.fullmatch(r'\s+- "?([^"]+)"?\s*', line):
                current.add(item[1])
            else:
                sys.exit(f".nuclei-ignore has a line that is not expected: {line!r}")
    if not lists["tags"] or not lists["files"]:
        sys.exit(".nuclei-ignore has no tags or no files")
    return lists["tags"], lists["files"]


def tags_of(text):
    """Returns the tags, or None if they are not written in the usual way."""
    lines = re.findall(r"^  tags:(.*)$", text, re.MULTILINE)
    if len(lines) != 1:
        return None
    tags = {tag.strip(" \r\"'[]").lower() for tag in lines[0].split(",")}
    return None if tags == {""} else tags


def runnable(rustscan, templates):
    """Returns the paths of the templates that RustScan can run."""
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name).resolve()
        for path, text in templates.items():
            file = folder / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(text.encode())
        # It reads the templates first, and then has no address left to scan.
        command = [rustscan, "--no-config", "--no-banner", "--scripts", "none"]
        command += ["-a", "127.0.0.1", "--exclude-addresses", "127.0.0.1"]
        command += ["--nuclei", str(folder)]
        result = subprocess.run(
            command,
            env={"RUST_LOG": "rustscan=debug"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        output = result.stdout.decode()
        skipped = re.findall(r"Skipping (.+?\.yaml): needs ", output)
        skipped = {Path(path).relative_to(folder).as_posix() for path in skipped}
    counts = re.search(r"nuclei: (\d+) templates will run, (\d+) skipped", output)
    kept = [path for path in templates if path not in skipped]
    if not counts or [int(count) for count in counts.groups()] != [len(kept), len(skipped)]:
        sys.exit(f"RustScan did not say which templates it can run:\n{output[-2000:]}")
    return kept


def pack(release, commit, licence, templates):
    """Returns the records, each one ended by a NUL, before compression.

    The first is the release and its commit, the second the licence. The others
    are a template each: its path, a new line, and its text.
    """
    records = [f"{release} {commit}", licence]
    for path, text in templates.items():
        # A signature that only nuclei checks. It is a fifth of the size.
        text = re.sub(r"\n# digest: [0-9a-f:]+\s*$", "\n", text)
        records.append(f"{path}\n{text}")
    return "".join(f"{record}\0" for record in records).encode()


def choose(files, rustscan):
    ignored_tags, ignored_files = read_ignore_list(files[".nuclei-ignore"])
    paths = sorted(path for path in files if path.startswith("http/"))
    if missing := LEFT_OUT - set(paths):
        sys.exit(f"LEFT_OUT has templates that don't exist any more: {sorted(missing)}")
    chosen = {}
    for path in paths:
        tags = tags_of(files[path])
        if tags is None:
            print(f"left out, no tags found: {path}")
        elif (
            path not in ignored_files | LEFT_OUT
            and not tags & (ignored_tags | LEFT_OUT_TAGS)
        ):
            chosen[path] = files[path]
    print(f"{len(paths)} HTTP templates, {len(chosen)} after leaving out by tag and name")
    return {path: chosen[path] for path in runnable(rustscan, chosen)}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("rustscan", help="a RustScan built from this source")
    parser.add_argument("release", help="a release of nuclei-templates, as in v10.5.5")
    parser.add_argument("--check", action="store_true", help="write nothing, only compare")
    arguments = parser.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", arguments.release):
        parser.error("the release has to look like v10.5.5")

    with tempfile.TemporaryDirectory() as folder:
        commit = download(arguments.release, folder)
        files = read_files(folder, commit)
    licence = files["LICENSE.md"]
    if not licence.startswith("MIT License"):
        sys.exit("the licence of the templates changed")
    templates = choose(files, str(Path(arguments.rustscan).resolve()))

    data = pack(arguments.release, commit, licence, templates)
    packed = zlib.compress(data, 9)
    print(f"{len(templates)} built in: {len(data)} bytes, {len(packed)} compressed")
    if not 0 < len(templates) <= MAX_TEMPLATES:
        sys.exit("that is not a sensible number of templates")
    if len(data) > MAX_SIZE or len(packed) > MAX_PACKED_SIZE:
        sys.exit("that is too large")
    listing = f"# nuclei-templates {arguments.release} {commit}\n"
    listing += "".join(f"{path}\n" for path in templates)

    outputs = {
        "templates.txt": listing.encode(),
        "templates.bin": packed,
        "LICENSE-nuclei-templates": licence.encode(),
    }
    if arguments.check:
        # Another zlib may compress the same data in another way.
        there = {name: (HERE / name).read_bytes() for name in outputs}
        there["templates.bin"] = zlib.decompress(there["templates.bin"])
        outputs["templates.bin"] = data
        if changed := [name for name in outputs if there[name] != outputs[name]]:
            sys.exit(f"not as this script writes them: {', '.join(changed)}")
        print("the files are as this script writes them")
        return
    for name, content in outputs.items():
        (HERE / name).write_bytes(content)


if __name__ == "__main__":
    main()
