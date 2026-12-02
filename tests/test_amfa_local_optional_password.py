"""The optional local password is a token PIN exception, never a userstore login."""
import unittest
from unittest.mock import Mock, patch

from privacyidea.lib.policydecorators import auth_otppin, ACTIONVALUE, NO_FIRST_FACTOR_KEY
from privacyidea.lib.resolvers.SQLIdResolver import IdResolver


class LocalOptionalPasswordTest(unittest.TestCase):
    def check(self, realm="defrealm", resolver_name="amfa-local-users",
              resolver_type="sqlresolver", stored="!", pin="", token_type="totp",
              whole=False, table="amfa_local_users", exists=True, expected=False):
        user = Mock()
        user.realm = realm
        user.exist.return_value = exists
        user.get_user_identifiers.return_value = ("123", resolver_type, resolver_name)
        user.check_password.return_value = None
        token = Mock()
        token.pin_is_whole_credential = whole
        token.get_tokentype.return_value = token_type
        token.auth_details = {}
        resolver = Mock()
        resolver.table = table
        resolver.map = {"password": "password_hash"}
        resolver.get_user_info.return_value = {"password": stored}
        resolver.amfa_password_is_unset.side_effect = lambda uid: IdResolver.amfa_password_is_unset(resolver, uid)
        with patch("privacyidea.lib.policydecorators.Match.user") as match, \
                patch("privacyidea.lib.resolver.get_resolver_object", return_value=resolver):
            match.return_value.action_values.return_value = {ACTIONVALUE.USERSTORE: []}
            result = auth_otppin(Mock(return_value=False), token, pin, user=user, options={"g": object()})
        self.assertEqual(result, expected)
        if expected:
            user.check_password.assert_not_called()
            self.assertTrue(token.auth_details[NO_FIRST_FACTOR_KEY])
        else:
            user.check_password.assert_called_once_with(pin)

    def test_passwordless_token_types(self):
        for kind in ("webauthn", "totp", "hotp", "paper"):
            with self.subTest(kind=kind):
                self.check(token_type=kind, expected=True)

    def test_other_accounts_cannot_skip_password(self):
        for args in (
            {"realm": "ad.example"},
            {"resolver_name": "AD_Resolver"},
            {"resolver_type": "ldapresolver"},
            {"stored": "$6$valid-hash"},
            {"stored": ""},
            {"exists": False},
            {"pin": "wrong"},
            {"token_type": "pw", "whole": True},
            {"token_type": "webauthn", "table": "other"},
        ):
            with self.subTest(args=args):
                self.check(**args)
