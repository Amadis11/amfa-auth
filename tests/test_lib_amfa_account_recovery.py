from unittest.mock import patch
from uuid import uuid4

from privacyidea.lib import amfa_account_recovery as recovery
from privacyidea.lib.token import check_otp, check_token_list, get_one_token, init_token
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
        with patch.object(recovery, "_identity", return_value=(None, self.identity, self.address)):
            material = recovery.issue(*self.target, 8, 600, attempts)
        self.serials.append(material["serial"])
        self.assertEqual(set(material), {"serial", "transaction", "code", "recipient"})
        self.assertEqual(material["recipient"], self.address)
        self.assertRegex(material["serial"], r"^AMFAR-[A-Z2-7]{9}$")
        self.assertEqual(len(material["serial"]), 15)
        self.sent.append(material["code"])
        self.assertRegex(self.sent[-1], r"^[0-9]{8}$")
        return material

    def verify(self, material, code):
        with patch.object(recovery, "_identity", return_value=(None, self.identity, self.address)):
            return recovery.verify(*self.target, material["serial"], material["transaction"], code)

    def access_token(self, attempts=3, digits=8, code=None, pin=None):
        from datetime import datetime, timedelta, timezone
        serial = "AMFAA-" + "".join(recovery.secrets.choice(recovery.SERIAL_ALPHABET) for _ in range(9))
        params = {"type": "registration", "serial": serial,
                  "registration.length": digits, "registration.contents": "[0123456789]"}
        if pin is not None:
            params["pin"] = pin
        if code is None:
            token = init_token(params)
        else:
            # Deliberately force the rare numeric collision with another OTP.
            with patch("privacyidea.lib.tokens.passwordtoken._generate_pin_from_policy", return_value=code):
                token = init_token(params)
        self.serials.append(serial)
        token.token.maxfail = attempts
        token.set_validity_period_end((datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat())
        db.session.commit()
        code = token.get_init_detail()["registrationcode"]
        self.assertRegex(code, rf"^[0-9]{{{digits}}}$")
        return token, code

    def test_access_code_is_consumed_once_even_before_post_success(self):
        token, code = self.access_token()
        self.assertEqual(token.check_otp(code), 0)
        self.assertEqual(get_one_token(serial=token.get_serial()).check_otp(code), -1)

    def test_access_code_is_permanently_invalidated_on_last_failed_attempt(self):
        token, code = self.access_token(attempts=2)
        wrong = "0" * 8 if code != "0" * 8 else "1" * 8
        self.assertEqual(token.check_otp(wrong), -1)
        token.inc_failcount()
        self.assertEqual(token.token.failcount, 1)
        self.assertEqual(token.check_otp(wrong), -1)
        token.inc_failcount()
        self.assertEqual(token.token.failcount, 2)
        token.reset()
        self.assertEqual(token.check_otp(code), -1)

    def numeric_token(self, kind, key, *, digits=6, pin="mixed-pin"):
        serial = "mixed-" + uuid4().hex
        token = init_token({"type": kind, "serial": serial, "otpkey": key,
                            "otplen": digits, "pin": pin})
        self.serials.append(serial)
        token.set_maxfail(10)
        token.save()
        return token

    def begin_mixed_challenge(self, tokens):
        accepted, reply = check_token_list(tokens, "mixed-pin",
                                          options={"increase_failcounter_on_challenge": True})
        self.assertFalse(accepted)
        self.assertTrue(reply.get("transaction_id"))
        return {"transaction_id": reply["transaction_id"]}

    def test_correct_totp_hotp_and_paper_leave_access_code_untouched(self):
        # Both 6 and 8 digits: six cannot be confused with the default eight,
        # but an eight-digit TOTP may actually have the same shape.
        tokens = [
            self.numeric_token("totp", "11" * 20),
            self.numeric_token("totp", "22" * 20, digits=8),
            self.numeric_token("hotp", "33" * 20),
            self.numeric_token("paper", "44" * 20),
        ]
        access, access_code = self.access_token(pin="mixed-pin")
        tokens.append(access)
        for token in tokens[:-1]:
            with self.subTest(kind=token.get_tokentype(), serial=token.get_serial()):
                options = self.begin_mixed_challenge(tokens)
                # The ordinary challenge policy may count initiation, but
                # issuance itself is not a failed answer to the access code.
                self.assertEqual(access.token.failcount, 0)
                value = token.get_otp()[2]
                before = [t.token.failcount for t in tokens]
                self.assertTrue(check_token_list(tokens, value, options=options)[0])
                self.assertEqual(access.token.failcount, 0)
                self.assertEqual(access.token.count, 0)
                self.assertEqual(token.token.failcount, 0)
                for other, old in zip(tokens, before):
                    if other is not token:
                        self.assertEqual(other.token.failcount, old)
        # Finally authenticate with the actual one-time access code.
        options = self.begin_mixed_challenge(tokens)
        access_serial = access.get_serial()
        self.assertTrue(check_token_list(tokens, access_code, options=options)[0])
        self.assertIsNone(get_one_token(serial=access_serial, silent_fail=True))

    def test_only_final_failed_eligible_answer_counts_for_access(self):
        # Six-digit candidate alongside an eight-digit one-time code.
        regular = self.numeric_token("hotp", "55" * 20)
        access, code = self.access_token(attempts=3, pin="mixed-pin")
        tokens = [regular, access]
        options = self.begin_mixed_challenge(tokens)
        self.assertEqual(access.token.failcount, 0)
        # Wrong length cannot be a guess of an eight-digit secret.
        self.assertFalse(check_token_list(tokens, "12345", options=options)[0])
        self.assertEqual(access.token.failcount, 0)
        wrong = "0" * 8 if code != "0" * 8 else "1" * 8
        for expected in range(1, 4):
            self.assertFalse(check_token_list(tokens, wrong, options=options)[0])
            self.assertEqual(access.token.failcount, expected)
        self.assertEqual(access.token.count, 2)
        # A normal HOTP remains usable, subject to its own existing limit.
        options = self.begin_mixed_challenge(tokens)
        self.assertTrue(check_token_list(tokens, regular.get_otp()[2], options=options)[0])
        access.reset()
        self.assertEqual(access.check_otp(code), -1)


    def test_mixed_failures_preserve_native_counters_and_recovery_success_does_not_charge_others(self):
        normal = [
            self.numeric_token("totp", "11" * 20),
            self.numeric_token("totp", "22" * 20),
            self.numeric_token("hotp", "33" * 20),
            self.numeric_token("paper", "44" * 20),
        ]
        access, code = self.access_token(pin="mixed-pin")
        tokens = [*normal, access]
        accepted, reply = check_token_list(tokens, "mixed-pin")
        self.assertFalse(accepted)
        options = {"transaction_id": reply["transaction_id"]}
        before = [t.token.count for t in normal]
        wrong = "0" * 8 if code != "0" * 8 else "1" * 8
        for expected in (1, 2):
            self.assertFalse(check_token_list(tokens, wrong, options=options)[0])
            self.assertEqual([t.token.failcount for t in tokens], [expected] * 5)
            self.assertEqual([t.token.count for t in normal], before)
        access_serial = access.get_serial()
        self.assertTrue(check_token_list(tokens, code, options=options)[0])
        self.assertIsNone(get_one_token(serial=access_serial, silent_fail=True))
        self.assertEqual([t.token.failcount for t in normal], [2] * 4)
        self.assertEqual([t.token.count for t in normal], before)

    def test_collision_prefers_existing_otp_in_both_flows(self):
        for challenge in (False, True):
            with self.subTest(challenge=challenge):
                regular = self.numeric_token("hotp", "66" * 20, digits=8)
                value = regular.get_otp()[2]
                access, _ = self.access_token(pin="mixed-pin", code=value)
                tokens = [access, regular]
                if challenge:
                    options = self.begin_mixed_challenge(tokens)
                    password = value
                else:
                    options = {}
                    password = "mixed-pin" + value
                accepted, reply = check_token_list(tokens, password, options=options)
                self.assertTrue(accepted)
                self.assertEqual(reply["serial"], regular.get_serial())
                self.assertEqual(access.token.count, 0)
                self.assertEqual(access.token.failcount, 0)

    def test_non_otp_requests_do_not_charge_or_consume_access(self):
        access, code = self.access_token(pin="mixed-pin")
        # No wrong OTP was tested, so neither the native challenge-init
        # counter nor the wrong-password counter can charge the code.
        self.assertFalse(check_token_list([access], "wrong-password")[0])
        self.assertEqual(access.token.failcount, 0)
        self.begin_mixed_challenge([access])
        self.assertEqual(access.token.failcount, 0)
        # The FIDO route normally selects a single credential. Also guard
        # against an assertion reaching the generic token checker.
        self.assertEqual(access.check_otp(code, options={"credential_id": "fido", "signature": "assertion"}), -1)
        access.inc_failcount()
        self.assertEqual(access.token.failcount, 0)
        self.assertEqual(access.token.count, 0)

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

    def test_short_serial_allocation_retries_collision(self):
        for prefix in (recovery.PREFIX, recovery.ACCESS_PREFIX):
            with self.subTest(prefix=prefix):
                with patch.object(recovery.secrets, "choice", side_effect=list("A" * 18 + "B" * 9)):
                    first, _ = recovery._allocate_serial_row(prefix)
                    self.serials.append(first)
                    second, _ = recovery._allocate_serial_row(prefix)
                    self.serials.append(second)
                db.session.commit()
                self.assertEqual(first, prefix + "A" * 9)
                self.assertEqual(second, prefix + "B" * 9)
                self.assertEqual(len(second), 15)

    def test_legacy_and_short_serial_formats_are_accepted(self):
        for prefix in (recovery.PREFIX, recovery.ACCESS_PREFIX):
            self.assertTrue(recovery._valid_serial(prefix + "a" * 32, prefix))
            self.assertTrue(recovery._valid_serial(prefix + "ABCDEFG23", prefix))
            self.assertFalse(recovery._valid_serial(prefix + "0" * 9, prefix))
            self.assertFalse(recovery._valid_serial(prefix + "A" * 8, prefix))
