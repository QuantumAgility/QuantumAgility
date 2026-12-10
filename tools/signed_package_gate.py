"""Verify signed package policy against an unexecuted Docker image."""

import hashlib
import json
import re
import subprocess
import tarfile
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from signed_vex_gate import (
    CVES, PACKAGES, VERSION, verified_document
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_policy(policy):
    require(
        policy["schema"] == "qa-signed-package-policy-1",
        "Invalid policy schema"
    )
    require(
        policy["project"] == "QuantumAgility",
        "Invalid project"
    )
    require(
        policy["status"] == "fixed",
        "Invalid status"
    )
    require(
        policy["architecture"] == "amd64"
        and policy["distribution"] == "debian-13",
        "Invalid platform"
    )

    now = datetime.now(timezone.utc)
    created = datetime.fromisoformat(policy["created"])
    expires = datetime.fromisoformat(policy["expires"])

    require(
        created <= now < expires,
        "Policy expired or not yet valid"
    )
    require(
        (expires - created).total_seconds() <= 90 * 86400,
        "Policy lifetime exceeds 90 days"
    )
    require(
        set(policy["advisories"]) == CVES,
        "Invalid CVE scope"
    )
    require(
        set(policy["packages"]) == PACKAGES,
        "Invalid package scope"
    )

    for name, package in policy["packages"].items():
        require(
            package["version"] == VERSION
            and package["source_version"] == VERSION
            and package["source"] == "openssh"
            and package["architecture"] == "amd64",
            f"Invalid package identity: {name}"
        )
        require(
            re.fullmatch(
                r"[0-9a-f]{64}", package["deb_sha256"]
            ),
            "Invalid package digest"
        )
        require(
            bool(package["files"]),
            "Empty package manifest"
        )


def verify_filesystem(archive, policy):
    members = {}

    with tarfile.open(archive, "r:") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            name = "/" + name.lstrip("/")

            require(
                ".." not in Path(name).parts,
                "Unsafe archive path"
            )
            require(
                name not in members,
                f"Duplicate archive entry: {name}"
            )
            members[name] = member

        for path in (
            "/usr/lib/os-release",
            "/var/lib/dpkg/status",
            "/etc/group"
        ):
            require(
                path in members and members[path].isfile(),
                f"Invalid system metadata: {path}"
            )

            for parent in Path(path).parents:
                if str(parent) != "/":
                    require(
                        str(parent) in members
                        and members[str(parent)].isdir(),
                        f"Unsafe metadata parent: {parent}"
                    )

        release = tar.extractfile(
            members["/usr/lib/os-release"]
        ).read().decode()

        fields = {}

        for line in release.splitlines():
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                fields[key] = value.strip().strip('"')

        require(
            fields.get("ID") == "debian"
            and fields.get("VERSION_ID") == "13",
            "Filesystem distribution mismatch"
        )

        status = members["/var/lib/dpkg/status"]

        require(status.isfile(), "Invalid dpkg status")

        installed = {}

        for paragraph in tar.extractfile(status).read().decode().split("\n\n"):
            fields = {}

            for line in paragraph.splitlines():
                if line and not line[0].isspace() and ":" in line:
                    key, value = line.split(":", 1)
                    fields[key] = value.strip()

            name = fields.get("Package")

            if name in PACKAGES:
                require(name not in installed, "Duplicate package")
                installed[name] = fields

        verified = 0
        optional = 0

        for name, package in policy["packages"].items():
            fields = installed[name]

            require(
                fields.get("Status") == "install ok installed"
                and fields.get("Version") == package["version"]
                and fields.get("Architecture") == "amd64"
                and fields.get("Source") == "openssh",
                f"Installed package mismatch: {name}"
            )

            for path, expected in package["files"].items():
                member = members.get(path)

                if member is None:
                    require(
                        expected["optional_missing"]
                        and expected["type"] == "file"
                        and path.startswith((
                            "/usr/share/doc/",
                            "/usr/share/man/",
                            "/usr/share/lintian/overrides/"
                        ))
                        and not path.endswith("/copyright"),
                        f"Required file missing: {path}"
                    )
                    optional += 1
                    continue

                for parent in Path(path).parents:
                    if str(parent) == "/":
                        continue

                    require(
                        str(parent) in members
                        and members[str(parent)].isdir(),
                        f"Unsafe parent directory: {parent}"
                    )

                mode = expected["mode"]
                uid = expected["uid"]
                gid = expected["gid"]

                if "installed_override" in expected:
                    override = expected["installed_override"]

                    require(
                        name == "openssh-client"
                        and path == "/usr/bin/ssh-agent"
                        and override["mode"] == 0o2755
                        and override["uid"] == 0
                        and override["group"] == "_ssh",
                        "Invalid installation override"
                    )

                    group_file = members["/etc/group"]

                    require(
                        group_file.isfile(),
                        "Invalid group database"
                    )

                    groups = [
                        line.split(":")
                        for line in tar.extractfile(
                            group_file
                        ).read().decode().splitlines()
                    ]

                    matches = [
                        group for group in groups
                        if len(group) == 4
                        and group[0] == "_ssh"
                    ]

                    require(
                        len(matches) == 1,
                        "Invalid _ssh group"
                    )

                    gid = int(matches[0][2])

                    require(
                        0 < gid < 1000
                        and matches[0][3] == "",
                        "Unexpected _ssh group"
                    )

                    require(
                        sum(
                            len(g) == 4
                            and g[2].isdigit()
                            and int(g[2]) == gid
                            for g in groups
                        ) == 1,
                        "Duplicate _ssh group ID"
                    )

                    mode = override["mode"]
                    uid = override["uid"]

                require(
                    member.mode == mode
                    and member.uid == uid
                    and member.gid == gid,
                    f"Permission or ownership mismatch: {path}"
                )

                if expected["type"] == "file":
                    require(
                        member.isfile(),
                        f"Wrong file type: {path}"
                    )

                    digest = hashlib.sha256(
                        tar.extractfile(member).read()
                    ).hexdigest()

                    require(
                        digest == expected["sha256"],
                        f"File digest mismatch: {path}"
                    )

                elif expected["type"] == "symlink":
                    require(
                        member.issym()
                        and member.linkname == expected["target"],
                        f"Symlink mismatch: {path}"
                    )

                else:
                    raise ValueError("Unsupported file type")

                verified += 1

        return verified, optional


def filter_report(report, image):
    require(
        report["SchemaVersion"] == 2
        and report["Metadata"]["ImageID"] == image
        and bool(report["Results"]),
        "Invalid report or image identity"
    )

    removed = []
    reviewed = set()

    os_info = report["Metadata"]["OS"]

    require(
        os_info["Family"] == "debian"
        and re.fullmatch(r"13(?:\.[0-9]+)?", os_info["Name"]),
        "Report distribution mismatch"
    )

    for row in report["Results"]:
        keep = []

        for item in row.get("Vulnerabilities") or []:
            package = item["PkgName"]

            purl = (
                f"pkg:deb/debian/{package}"
                "@10.6p2-1~bpo13%2B1"
                "?arch=amd64&distro=debian-13.8&epoch=1"
            )

            if (
                row.get("Class") == "os-pkgs"
                and row.get("Type") == "debian"
                and package in PACKAGES
                and item["VulnerabilityID"] in CVES
                and item["InstalledVersion"] == VERSION
                and item["PkgIdentifier"]["PURL"] == purl
            ):
                identity = (
                    item["VulnerabilityID"], package
                )

                require(
                    identity not in reviewed,
                    "Duplicate reviewed vulnerability"
                )

                reviewed.add(identity)
                removed.append(item)
            else:
                keep.append(item)

        if "Vulnerabilities" in row:
            row["Vulnerabilities"] = keep

    return report, removed


def main():
    import argparse

    parser = argparse.ArgumentParser()

    for name in (
        "report", "document", "bundle",
        "key", "image", "output"
    ):
        parser.add_argument(name)

    parser.add_argument("--docker-id")
    parser.add_argument("--archive")
    args = parser.parse_args()
    docker_id = args.docker_id or args.image
    if docker_id != args.image:
        from verify_image_archive import verify
        require(args.archive is not None and verify(args.archive, docker_id) == args.image, "Archive identity mismatch")

    require(
        re.fullmatch(r"sha256:[0-9a-f]{64}", args.image),
        "Invalid image ID"
    )

    images = json.loads(subprocess.check_output(
        ["docker", "image", "inspect", docker_id],
        text=True
    ))

    require(len(images) == 1, "Unexpected image count")

    metadata = images[0]

    require(
        metadata["Id"] == docker_id
        and metadata["Os"] == "linux"
        and metadata["Architecture"] == "amd64",
        "Image platform mismatch"
    )

    require(
        not metadata["Config"].get("Volumes"),
        "Image declares volumes"
    )

    policy = verified_document(
        args.document, args.bundle, args.key
    )

    validate_policy(policy)

    report = json.loads(Path(args.report).read_text())

    require(
        report["Metadata"]["ImageID"] == args.image,
        "Report identity mismatch"
    )

    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / "rootfs.tar"

        container = subprocess.check_output(
            [
                "docker", "create",
                "--network", "none",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--entrypoint", "/bin/false",
                docker_id
            ],
            text=True
        ).strip()

        try:
            actual = subprocess.check_output(
                [
                    "docker", "inspect",
                    "--format", "{{.Image}}",
                    container
                ],
                text=True
            ).strip()

            require(actual == docker_id, "Container image mismatch")

            subprocess.run(
                [
                    "docker", "export",
                    "-o", str(archive), container
                ],
                check=True
            )

            verified, optional = verify_filesystem(
                archive, policy
            )

        finally:
            subprocess.run(
                ["docker", "rm", "-v", container],
                check=True
            )

    filtered, removed = filter_report(report, args.image)

    with Path(args.output).open("x") as output:
        json.dump(filtered, output)

    print("Verified filesystem entries:", verified)
    print("Optional missing documentation:", optional)
    print("Reviewed vulnerability records:", len(removed))
    print("SIGNED_PACKAGE_GATE_PASS")


if __name__ == "__main__":
    main()
