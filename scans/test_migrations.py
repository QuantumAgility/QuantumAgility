"""0009/0010 migration testleri: sentetik PostgreSQL üzerinde 0.18.0 verisiyle ileri taşıma."""
import hashlib, json
from datetime import timedelta
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase
from django.utils import timezone

BEFORE=[("scans","0008_asset_port_asset_protocol_asset_server_name_and_more")]
AFTER=[("scans","0011_private_approval_target_digest")]


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()).hexdigest()


class LegacySnapshotMigrationTests(TransactionTestCase):
    def migrate(self,target):
        executor=MigrationExecutor(connection)
        executor.loader.build_graph()
        executor.migrate(target)
        return executor.loader.project_state(target).apps

    def setUp(self):
        apps=self.migrate(BEFORE)
        User=apps.get_model("auth","User"); Asset=apps.get_model("scans","Asset"); Auth=apps.get_model("scans","Authorization")
        Job=apps.get_model("scans","Job"); Scan=apps.get_model("scans","Scan"); Evidence=apps.get_model("scans","EvidenceRecord")
        user=User.objects.create(username="legacy-operator",is_superuser=True,is_staff=True)
        later=timezone.now()+timedelta(days=1)
        tls=Asset.objects.create(name="legacy tls",scope="remote",enabled=True,target_ip="9.9.9.9",protocol="tls",port=443,server_name="Fixture.Example")
        ssh=Asset.objects.create(name="legacy ssh",scope="remote",enabled=True,target_ip="10.20.1.10",protocol="ssh",port=22,ssh_host_key="ssh-ed25519 AAAA comment")
        lab=Asset.objects.create(name="lab",scope="lab",enabled=True)
        self.tls_snapshot={"ip":"9.9.9.9","port":443,"protocol":"tls","server_name":"Fixture.Example","ssh_host_key":""}
        self.ssh_snapshot={"ip":"10.20.1.10","port":22,"protocol":"ssh","server_name":"","ssh_host_key":"ssh-ed25519 AAAA comment"}
        self.ids={
            "tls":Auth.objects.create(asset=tls,mode="tls",approved_by=user,reference="legacy",valid_until=later,target_snapshot=self.tls_snapshot).pk,
            "ssh":Auth.objects.create(asset=ssh,mode="ssh",approved_by=user,reference="legacy",valid_until=later,target_snapshot=self.ssh_snapshot).pk,
            "empty":Auth.objects.create(asset=tls,mode="tls",approved_by=user,reference="legacy",valid_until=later,target_snapshot={}).pk,
            "lab":Auth.objects.create(asset=lab,mode="drill",approved_by=user,reference="lab",valid_until=later).pk,
        }
        self.job_snapshot={"authorization_id":self.ids["tls"],"target":self.tls_snapshot}
        self.job_id=Job.objects.create(mode="tls",status="queued",authorization_id=self.ids["tls"],requested_by=user,authorization_snapshot=self.job_snapshot).pk
        scan=Scan.objects.create(mode="tls",target="9.9.9.9:443",evidence={"version":"0.2.0"},assessment={})
        manifest={"schema":"qa-evidence-1","scan_id":scan.pk,"authorization_snapshot":self.job_snapshot,"evidence_sha256":digest(scan.evidence),"assessment_sha256":digest(scan.assessment)}
        self.evidence=(Evidence.objects.create(scan=scan,asset=tls,manifest=manifest,sha256=digest(manifest)).pk,manifest)

    def tearDown(self):
        self.migrate(AFTER)  # Sonraki testler için güncel şemaya dön

    def test_forward_migration_flags_without_changing_history(self):
        apps=self.migrate(AFTER)
        Auth=apps.get_model("scans","Authorization"); Job=apps.get_model("scans","Job"); Evidence=apps.get_model("scans","EvidenceRecord")
        rows={k:Auth.objects.get(pk=v) for k,v in self.ids.items()}
        for key in ("tls","ssh","empty"):
            with self.subTest(key=key):
                self.assertTrue(rows[key].requires_reauthorization)
        self.assertIn("missing: snapshot_schema, address_class, ssh_host_key_sha256",rows["tls"].reauthorization_reason)
        self.assertIn("missing target snapshot",rows["empty"].reauthorization_reason)
        self.assertFalse(rows["lab"].requires_reauthorization)
        # Geçmiş snapshot'lar ve kanıt değişmez; kimseye private izin verilmez
        self.assertEqual(rows["tls"].target_snapshot,self.tls_snapshot)
        self.assertEqual(rows["ssh"].target_snapshot,self.ssh_snapshot)
        for row in rows.values():
            self.assertIsNone(row.private_network_approved_by_id)
            self.assertFalse(row.private_network_revoked)
        job=Job.objects.get(pk=self.job_id)
        self.assertEqual((job.status,job.authorization_snapshot),("queued",self.job_snapshot))
        record=Evidence.objects.get(pk=self.evidence[0])
        self.assertEqual(record.manifest,self.evidence[1]); self.assertEqual(record.sha256,digest(self.evidence[1]))
        self.assertEqual(Auth.objects.count(),4)

    def test_data_migration_is_idempotent(self):
        apps=self.migrate(AFTER)
        Auth=apps.get_model("scans","Authorization")
        from importlib import import_module
        flag=import_module("scans.migrations.0010_flag_legacy_target_snapshots").flag_legacy
        before=list(Auth.objects.order_by("pk").values())
        flag(apps,None); flag(apps,None)
        self.assertEqual(list(Auth.objects.order_by("pk").values()),before)

    def test_reverse_then_forward(self):
        self.migrate(AFTER)
        apps=self.migrate([("scans","0009_authorization_private_network")])
        self.assertEqual(apps.get_model("scans","Authorization").objects.count(),4)
        apps=self.migrate(AFTER)
        self.assertTrue(apps.get_model("scans","Authorization").objects.get(pk=self.ids["tls"]).requires_reauthorization)
