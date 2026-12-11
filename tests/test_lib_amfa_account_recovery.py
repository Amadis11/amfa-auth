from unittest.mock import patch

from privacyidea.lib import amfa_account_recovery as recovery
from privacyidea.lib.token import check_otp, get_one_token
from privacyidea.models import Token, db
from .base import MyTestCase


class AccountRecoveryTests(MyTestCase):
    identity = {"login": "testuser", "realm": "testrealm", "resolver": "testresolver",
                "userId": "stable-id", "groups": []}
    target = ("testuser", "testrealm", "testresolver", "stable-id")

    def setUp(self):
        super().setUp()
        self.address = "user@example.org"
        self.sent = []
        self.serials = []

    def tearDown(self):
        for serial in self.serials:
            row = Token.query.filter(Token.serial == serial).first()
            if row:
                db.session.delete(row)
        db.session.commit()
        super().tearDown()

    def issue(self, attempts=3):
        def send(identifier, recipient, subject, body):
            self.assertEqual(recipient, self.address)
            self.sent.append(body.rsplit(" ", 1)[-1])
            return True

        with patch.object(recovery, "_identity", return_value=(None, self.identity, self.address)), \
                patch.object(recovery, "get_from_config", return_value="smtp-test"), \
                patch.object(recovery, "send_email_identifier", side_effect=send):
            material = recovery.issue(*self.target, 8, 600, attempts)
        self.serials.append(material["serial"])
        self.assertEqual(set(material), {"serial", "transaction"})
        self.assertRegex(self.sent[-1], r"^[0-9]{8}$")
        return material

    def verify(self, material, code):
        with patch.object(recovery, "_identity", return_value=(None, self.identity, self.address)):
            return recovery.verify(*self.target, material["serial"], material["transaction"], code)

    def test_native_code_is_disabled_unassigned_and_not_normal_otp(self):
        material = self.issue()
        token = get_one_token(serial=material["serial"])
        self.assertFalse(token.is_active())
        self.assertFalse(token.token.first_owner)
        self.assertFalse(check_otp(material["serial"], self.sent[-1])[0])
        self.assertTrue(self.verify(material, self.sent[-1]))
        self.assertFalse(self.verify(material, self.sent[-1]))

    def test_final_failed_attempt_consumes_code(self):
        material = self.issue(attempts=2)
        code = self.sent[-1]
        wrong = "0" * 8 if code != "0" * 8 else "1" * 8
        self.assertFalse(self.verify(material, wrong))
        self.assertFalse(self.verify(material, wrong))
        self.assertFalse(self.verify(material, code))

    def test_address_change_invalidates_code(self):
        material = self.issue()
        self.address = "changed@example.org"
        self.assertFalse(self.verify(material, self.sent[-1]))

    def test_wrong_transaction_does_not_verify(self):
        material = self.issue()
        wrong = {**material, "transaction": "a" * 43}
        self.assertFalse(self.verify(wrong, self.sent[-1]))
        self.assertTrue(self.verify(material, self.sent[-1]))
