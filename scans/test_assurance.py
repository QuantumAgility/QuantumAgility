from django.test import TestCase,Client
from django.contrib.auth import get_user_model
from unittest.mock import patch
class AssuranceTests(TestCase):
    def setUp(self):
        self.staff=get_user_model().objects.create_user(username="assurance-staff",is_staff=True)
        self.user=get_user_model().objects.create_user(username="assurance-user")
    def test_access(self):
        self.assertEqual(self.client.get("/assurance/evidence/").status_code,302)
        self.client.force_login(self.user)
        self.assertEqual(self.client.get("/assurance/evidence/").status_code,302)
    def test_allowlist(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get("/assurance/secrets/").status_code,404)
        self.assertEqual(self.client.post("/assurance/evidence/").status_code,405)
    @patch("scans.assurance_views.read",return_value=b'{"counts":{"PASS":9}}')
    def test_report(self,read):
        self.client.force_login(self.staff)
        self.assertContains(self.client.get("/assurance/validation/"),"PASS")
    @patch("scans.assurance_views.pq_verify",return_value={"policy":"dual-v1"})
    @patch("scans.assurance_views.verify",return_value={"legacy":True})
    def test_evidence_verifier_policy_contract(self,legacy,dual):
        # Dashboard legacy formatı açıkça onaylamalı ve v0.14 için yalnızca dual-v1 kabul etmeli
        self.client.force_login(self.staff)
        response=self.client.get("/assurance/evidence/")
        self.assertEqual(response.status_code,200)
        self.assertIsNone(response.context["error"])
        self.assertIs(legacy.call_args.kwargs["allow_legacy"],True)
        self.assertEqual(dual.call_args.kwargs["accepted_policies"],frozenset({"dual-v1"}))
        self.assertNotIn("allow_test_keys",legacy.call_args.kwargs)
        self.assertNotIn("allow_test_keys",dual.call_args.kwargs)
    def test_csrf(self):
        c=Client(enforce_csrf_checks=True); c.force_login(self.staff)
        self.assertEqual(c.post("/jobs/launch/",{"mode":"drill"}).status_code,403)

    def test_database_report(self):
        from scans.models import Scan,Job
        from scans.audit import record_scan
        scan=Scan.objects.create(mode="validation",target="isolated-lab",evidence={"counts":{"PASS":1},"cases":[{"case":"classical-only","status":"PASS"}]})
        record_scan(scan)
        Job.objects.create(mode="validation",status="completed",scan=scan)
        self.client.force_login(self.staff)
        response=self.client.get("/assurance/validation/")
        self.assertContains(response,"classical-only")
        self.assertContains(response,"PASS")
        self.assertEqual(response.context["latest"],scan)
        scan.evidence={"counts":{"PASS":999}}
        scan.save()
        self.assertContains(self.client.get("/assurance/validation/"),"verification failed")
    @patch("scans.assurance_views.read",side_effect=FileNotFoundError)
    def test_empty_report(self,read):
        self.client.force_login(self.staff)
        self.assertContains(self.client.get("/assurance/validation/"),"No evidence yet")

    def test_history_selection(self):
        from scans.models import Scan,Job
        from scans.audit import record_scan
        for mode in ("validation","validation","cross"):
            scan=Scan.objects.create(mode=mode,target="isolated-lab",evidence={"counts":{"PASS":1}})
            record_scan(scan)
            Job.objects.create(mode=mode,status="completed",scan=scan)
        old=Scan.objects.filter(mode="validation").order_by("pk").first()
        self.client.force_login(self.staff)
        response=self.client.get("/assurance/validation/",{"report":old.pk})
        self.assertEqual(response.context["latest"],old)
        self.assertEqual(len(response.context["history"]),2)
        self.assertEqual(self.client.get("/assurance/validation/",{"report":scan.pk}).status_code,404)
        self.assertEqual(self.client.get("/assurance/validation/",{"report":"bad"}).status_code,404)

    def test_real_lab_signatures(self):
        from lab_pipeline import run
        from scans.models import Scan,Job
        from scans.audit import record_scan,digest
        evidence=run("signing")
        scan=Scan.objects.create(mode="signing",target="isolated-lab",evidence=evidence)
        audit=record_scan(scan)
        Job.objects.create(mode="signing",status="completed",scan=scan)
        self.client.force_login(self.staff)
        response=self.client.get("/assurance/evidence/")
        self.assertIsNone(response.context["error"])
        self.assertContains(response,"Ed25519")
        self.assertContains(response,"ML-DSA-65")
        self.assertContains(response,"not independent signer trust")
        self.assertTrue(all(s["verified"] for s in response.context["result"]["signatures"].values()))
        self.assertContains(self.client.get(f"/reports/{scan.pk}/"),"Signature verification")
        self.assertContains(self.client.get(f"/reports/{scan.pk}/"),"ML-DSA-65")
        evidence["bundle"]["signatures"]["Ed25519"]="AAAA"
        scan.evidence=evidence
        scan.save()
        audit.manifest["evidence_sha256"]=digest(evidence)
        audit.sha256=digest(audit.manifest)
        audit.save()
        self.assertContains(self.client.get("/assurance/evidence/"),"verification failed")
        self.assertContains(self.client.get(f"/reports/{scan.pk}/"),"verification failed")

    def test_result_presentation(self):
        from scans.models import Scan,Job
        from scans.audit import record_scan
        scan=Scan.objects.create(mode="validation",target="isolated-lab",evidence={"counts":{"FAIL":0,"INCONCLUSIVE":0,"PASS":3},"cases":[{"case":"classical-only","repeat":i,"status":"PASS"} for i in (1,2,3)]})
        record_scan(scan)
        Job.objects.create(mode="validation",status="completed",scan=scan)
        self.client.force_login(self.staff)
        for url in ("/assurance/validation/",f"/reports/{scan.pk}/"):
            response=self.client.get(url)
            self.assertContains(response,"Iteration")
            self.assertContains(response,"<td>3</td>",html=True)
            self.assertContains(response,'class="result-pass"')
            html=response.content.decode()
            self.assertLess(html.index("metric result-pass"),html.index("metric result-fail"))
            self.assertLess(html.index("metric result-fail"),html.index("metric result-inconclusive"))
