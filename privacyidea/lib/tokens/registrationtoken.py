#  privacyIDEA
#  Aug 12, 2014 Cornelius Kölbel
#  License:  AGPLv3
#  contact:  http://www.privacyidea.org
#
#  2015-01-29 Adapt during migration to flask
#             Cornelius Kölbel <cornelius@privacyidea.org>
#
# This code is free software; you can redistribute it and/or
# modify it under the terms of the GNU AFFERO GENERAL PUBLIC LICENSE
# License as published by the Free Software Foundation; either
# version 3 of the License, or any later version.
#
# This code is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU AFFERO GENERAL PUBLIC LICENSE for more details.
#
# You should have received a copy of the GNU Affero General Public
# License along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
"""
This file contains the definition of the RegisterToken class.

The code is tested in test_lib_tokens_registration.py.
"""

import logging

from sqlalchemy import case, select, update
from privacyidea.models import Token, db

from privacyidea.lib.tokens.passwordtoken import PasswordTokenClass
from privacyidea.lib.log import log_with
from privacyidea.lib.decorators import check_token_locked
from privacyidea.lib import _
from privacyidea.lib.policy import SCOPE, GROUP
from privacyidea.lib.policies.actions import PolicyAction

# We use the old default length of 24 for registration tokens
DEFAULT_LENGTH = 24
DEFAULT_CONTENTS = 'cn'


log = logging.getLogger(__name__)


class RegistrationTokenClass(PasswordTokenClass):
    """
    Token to implement a registration code.
    It can be used to create a registration code or a "TAN" which can be used
    once by a user to authenticate somewhere. After this registration code is
    used, the token is automatically deleted.

    The idea is to provide a workflow, where the user can get a registration code
    by e.g. postal mail and then use this code as the initial first factor to
    authenticate to the UI to enroll real tokens.

    A registration code can be created by an administrative task with the
    token/init api like this:

      **Example Authentication Request**:

        .. sourcecode:: http

           POST /token/init HTTP/1.1
           Host: example.com
           Accept: application/json

           type=registration
           user=cornelius
           realm=realm1

      **Example response**:

           .. sourcecode:: http

               HTTP/1.1 200 OK
               Content-Type: application/json

               {
                  "detail": {
                    "registrationcode": "12345808124095097608"
                  },
                  "id": 1,
                  "jsonrpc": "2.0",
                  "result": {
                    "status": true,
                    "value": true
                  },
                  "version": "privacyIDEA unknown"
                }

    """

    owned_tokeninfo_keys = frozenset({'amfa_account_recovery', 'amfa_account_recovery_expires'})

    password_detail_key = "registrationcode"  # nosec B105 # key name
    default_length = DEFAULT_LENGTH
    default_contents = DEFAULT_CONTENTS

    def __init__(self, aToken):
        PasswordTokenClass.__init__(self, aToken)
        self.hKeyRequired = False
        self.set_type("registration")

    @staticmethod
    def get_class_type():
        return "registration"

    @staticmethod
    def get_class_prefix():
        return "REG"

    @staticmethod
    @log_with(log)
    def get_class_info(key=None, ret='all'):
        """
        returns a subtree of the token definition

        :param key: subsection identifier
        :type key: string
        :param ret: default return value, if nothing is found
        :type ret: user defined
        :return: subsection if key exists or user defined
        :rtype: dict or scalar
        """
        res = {'type': 'registration',
               'title': 'Registration Code Token',
               'description': _('Registration: A token that creates a '
                                'registration code that '
                                'can be used as a second factor once.'),
               'init': {},
               'config': {},
               'user':  [],
               # This tokentype is enrollable in the UI for...
               'ui_enroll': ["admin"],
               'policy': {
                   SCOPE.ENROLL: {
                       **RegistrationTokenClass.get_password_policy_definitions(
                           _("Set the length of registration codes."),
                           _("Specify the required "
                             "contents of the registration code. "
                             "(c)haracters, (n)umeric, "
                             "(s)pecial. Use modifiers +/- or a list "
                             "of allowed characters [1234567890]")),
                       PolicyAction.MAXTOKENUSER: {
                           'type': 'int',
                           'desc': _("The user may only have this maximum number of registration tokens assigned."),
                           'group': GROUP.TOKEN
                       },
                       PolicyAction.MAXACTIVETOKENUSER: {
                           'type': 'int',
                           'desc': _(
                               "The user may only have this maximum number of active registration tokens assigned."),
                           'group': GROUP.TOKEN
                       }
                   }
               },
               }

        if key:
            ret = res.get(key)
        else:
            if ret == 'all':
                ret = res
        return ret

    def update(self, param):
        """
        This method is called during the initialization process.
        :param param: parameters from the token init
        :type param: dict
        :return: None
        """
        # We always generate the registration code, so we need to set this parameter
        param["genkey"] = 1
        PasswordTokenClass.update(self, param)

    def _amfa_access(self):
        return self.get_serial().startswith("AMFAA-")

    def use_for_authentication(self, options):
        if self._amfa_access():
            return (self.token.count == 0 and self.is_active()
                    and not self.is_locked() and self.check_failcount()
                    and self.check_validity_period())
        return super().use_for_authentication(options)

    def can_trigger_challenge(self, options):
        return self.use_for_authentication(options) and super().can_trigger_challenge(options)

    def check_reset_failcount(self):
        if self._amfa_access():
            return False
        return super().check_reset_failcount()

    def reset(self):
        if not self._amfa_access():
            return super().reset()

    @log_with(log, log_entry=False)
    @check_token_locked
    def check_otp(self, anOtpVal, counter=None, window=None, options=None):
        if not self._amfa_access():
            return super().check_otp(anOtpVal, counter=counter, window=window, options=options)
        self.auth_details.pop("amfa_access_wrong_otp", None)
        # An eight-digit recovery code cannot match a six-digit TOTP, and
        # a FIDO assertion is not a numeric OTP attempt at all.
        if (not isinstance(anOtpVal, str) or len(anOtpVal) != self.token.otplen
                or not anOtpVal.isascii() or not anOtpVal.isdigit()
                or not self.check_validity_period()
                or any((options or {}).get(key) for key in
                       ("credential_id", "credentialid", "signature", "signaturedata",
                        "authenticatorData", "authenticatordata"))):
            return -1
        result = super().check_otp(anOtpVal, counter=counter, window=window, options=options)
        token_id = self.token.id
        if result < 0:
            # Checking one candidate is not yet a failed authentication.
            # The normal dispatcher calls inc_failcount only if no candidate
            # succeeds (or the explicit serial-only OTP check fails).
            self.auth_details["amfa_access_wrong_otp"] = token_id
            return -1
        db.session.commit()
        claimed = db.session.execute(
            self._unused_access(token_id).values(count=1)
            .execution_options(synchronize_session=False)
        ).rowcount == 1
        db.session.commit()
        return 0 if claimed else -1

    @staticmethod
    def _unused_access(token_id):
        # count=1 is spent; count=2 is permanently invalidated.
        return update(Token).where(
            Token.id == token_id, Token.count == 0,
            Token.active == True, Token.revoked == False,  # noqa: E712
            Token.locked == False, Token.failcount < Token.maxfail)  # noqa: E712

    def inc_failcount(self):
        token_id = self.auth_details.pop("amfa_access_wrong_otp", None)
        if token_id is None:
            if not self._amfa_access():
                return super().inc_failcount()
            # No eligible OTP was actually tested: e.g. initial challenge,
            # wrong primary password, wrong length, or unrelated assertion.
            return self.token.failcount
        db.session.commit()
        # MariaDB evaluates UPDATE assignments left to right. Compute the
        # threshold using the old failcount, before incrementing it.
        statement = self._unused_access(token_id).ordered_values(
            (Token.count, case((Token.failcount + 1 >= Token.maxfail, 2), else_=0)),
            (Token.failcount, Token.failcount + 1))
        db.session.execute(statement.execution_options(synchronize_session=False))
        count = db.session.execute(select(Token.failcount).where(Token.id == token_id)).scalar_one_or_none()
        db.session.commit()
        return count if count is not None else 0

    @log_with(log, log_entry=False)
    @check_token_locked
    def post_success(self):
        """
        Delete the registration token after successful authentication
        """
        self.delete_token()
