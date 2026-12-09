import copy
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, "tools")

from signed_package_gate import verify_filesystem


class PackageFilesystemTests(unittest.TestCase):

    def setUp(self):
        self.policy = json.loads(Path(
            "security/vex/packages/"
            "openssh-debian13-amd64.json"
        ).read_text())

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.archive = Path(self.tmp.name) / "rootfs.tar"

    def create_archive(self, mutation=None):
        import hashlib

        policy = copy.deepcopy(self.policy)
        entries = {}
        status = []

        for name, package in policy["packages"].items():
            status.append(
                f"Package: {name}\n"
                "Status: install ok installed\n"
                "Architecture: amd64\n"
                "Source: openssh\n"
                f"Version: {package['version']}\n"
            )

            for path, entry in package["files"].items():
                if entry["optional_missing"]:
                    continue

                member = tarfile.TarInfo(path.lstrip("/"))
                member.mode = entry["mode"]
                member.uid = entry["uid"]
                member.gid = entry["gid"]

                if "installed_override" in entry:
                    member.mode = 0o2755
                    member.gid = 997

                data = b""

                if entry["type"] == "symlink":
                    member.type = tarfile.SYMTYPE
                    member.linkname = entry["target"]
                else:
                    data = path.encode()
                    entry["sha256"] = hashlib.sha256(
                        data
                    ).hexdigest()

                entries[path] = (member, data)

        for path, data in {
            "/var/lib/dpkg/status":
                "\n".join(status).encode(),
            "/usr/lib/os-release": b'ID=debian\nVERSION_ID="13"\n',
            "/etc/group": b"root:x:0:\n_ssh:x:997:\n",
        }.items():
            member = tarfile.TarInfo(path.lstrip("/"))
            member.mode = 0o644
            entries[path] = (member, data)

        if mutation:
            mutation(entries)

        directories = {
            str(parent)
            for path in entries
            for parent in Path(path).parents
            if str(parent) != "/"
        }

        with tarfile.open(self.archive, "w") as tar:
            for path in sorted(directories):
                member = tarfile.TarInfo(path.lstrip("/"))
                member.type = tarfile.DIRTYPE
                member.mode = 0o755
                tar.addfile(member)

            for member, data in entries.values():
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))

        return policy

    def test_valid_filesystem(self):
        policy = self.create_archive()

        self.assertEqual(
            verify_filesystem(self.archive, policy),
            (21, 21)
        )

    def test_wrong_distribution(self):
        def mutate(entries):
            member, _ = entries["/usr/lib/os-release"]
            entries["/usr/lib/os-release"] = (
                member, b"ID=ubuntu\nVERSION_ID=24\n"
            )

        policy = self.create_archive(mutate)

        with self.assertRaisesRegex(ValueError, "distribution"):
            verify_filesystem(self.archive, policy)

    def test_modified_binary(self):
        def mutate(entries):
            member, _ = entries["/usr/bin/ssh"]
            entries["/usr/bin/ssh"] = (member, b"tampered")

        policy = self.create_archive(mutate)

        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify_filesystem(self.archive, policy)

    def test_missing_binary(self):
        policy = self.create_archive(
            lambda e: e.pop("/usr/bin/ssh")
        )

        with self.assertRaisesRegex(ValueError, "Required file missing"):
            verify_filesystem(self.archive, policy)

    def test_wrong_permissions(self):
        def mutate(entries):
            entries["/usr/bin/ssh"][0].mode = 0o777

        policy = self.create_archive(mutate)

        with self.assertRaisesRegex(ValueError, "Permission"):
            verify_filesystem(self.archive, policy)

    def test_wrong_owner(self):
        def mutate(entries):
            entries["/usr/bin/ssh"][0].uid = 1000

        policy = self.create_archive(mutate)

        with self.assertRaisesRegex(ValueError, "ownership"):
            verify_filesystem(self.archive, policy)

    def test_modified_symlink(self):
        def mutate(entries):
            entries["/usr/share/doc/openssh-client"][
                0
            ].linkname = "/tmp/incorrect"

        policy = self.create_archive(mutate)

        with self.assertRaisesRegex(ValueError, "Symlink mismatch"):
            verify_filesystem(self.archive, policy)

    def test_wrong_ssh_agent_group(self):
        def mutate(entries):
            entries["/usr/bin/ssh-agent"][0].gid = 998

        policy = self.create_archive(mutate)

        with self.assertRaisesRegex(ValueError, "ownership"):
            verify_filesystem(self.archive, policy)


if __name__ == "__main__":
    unittest.main()
