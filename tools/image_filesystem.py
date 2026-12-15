"""Read validated filesystem metadata from an unexecuted image."""
import tarfile
from pathlib import Path
from contextlib import contextmanager

def require(condition, message):
    if not condition:
        raise ValueError(message)

@contextmanager
def filesystem(archive):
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

        yield tar, members, status

def package_status(tar, status, names):
    installed = {}

    for paragraph in tar.extractfile(status).read().decode().split("\n\n"):
        fields = {}

        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()

        name = fields.get("Package")

        if name in names:
            require(name not in installed, "Duplicate package")
            installed[name] = fields

    return installed
