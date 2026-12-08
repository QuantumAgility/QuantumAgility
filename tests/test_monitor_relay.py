import unittest
from unittest.mock import patch
from tools.monitor_relay import deliver, NoRedirect

class RelayTests(unittest.TestCase):
    def test_empty(self):
        deliver({"alerts":[]},"email")
    @patch.dict("os.environ",{"QA_ALERT_WEBHOOK":"http://example.invalid"})
    def test_https_required(self):
        with self.assertRaises(ValueError):
            deliver({"alerts":[{}]},"webhook")
    @patch.dict("os.environ",{"QA_ALERT_WEBHOOK":"https://example.invalid"})
    @patch("tools.monitor_relay.build_opener")
    def test_webhook(self,opener):
        opener.return_value.open.return_value.__enter__.return_value.status=204
        deliver({"alerts":[{}]},"webhook")
        self.assertIsInstance(opener.call_args.args[0],NoRedirect)
        self.assertEqual(opener.return_value.open.call_args.args[0].method,"POST")
    @patch.dict("os.environ",{"QA_ALERT_FROM":"a@example.invalid","QA_ALERT_TO":"b@example.invalid","QA_ALERT_SMTP_HOST":"example.invalid"})
    @patch("tools.monitor_relay.smtplib.SMTP_SSL")
    def test_email(self,smtp):
        smtp.return_value.__enter__.return_value.send_message.return_value={}
        deliver({"alerts":[{}]},"email")
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()
