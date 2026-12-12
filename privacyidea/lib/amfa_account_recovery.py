"""AMFA account recovery: native registration codes, never usable as login tokens.

The caller is a separately authorized control-plane service. It owns the global
recovery policy, quotas and re-enrollment workflow. We own directory password
verification, trusted address lookup, native encrypted registration code storage,
atomic verification/consumption. Only the dedicated authenticated control-plane
service receives issuance material; it alone performs SMTP delivery.
"""

from datetime import datetime, timedelta, timezone
from email.utils import parseaddr
from hashlib import sha256
import hmac
import json
import re
import secrets

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from privacyidea.lib.resolver import get_resolver_object
from privacyidea.lib.token import create_tokenclass_object, get_tokens
from privacyidea.lib.user import User
from privacyidea.lib.utils import to_unicode
from privacyidea.models import Token, db

PREFIX = "AMFAR-"
MARKER = "amfa_account_recovery"
SERIAL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
SERIAL_SUFFIX = r"(?:[A-Z2-7]{9}|[0-9a-f]{32})"


def _valid_serial(serial, prefix):
    return isinstance(serial, str) and re.fullmatch(re.escape(prefix) + SERIAL_SUFFIX, serial) is not None


def _allocate_serial_row(prefix):
    """Reserve a 15-character serial via the existing unique DB constraint, including concurrent HA issuance."""
    for _ in range(16):
        serial = prefix + "".join(secrets.choice(SERIAL_ALPHABET) for _ in range(9))
        row = Token(serial, tokentype="registration", isactive=False)
        try:
            with db.session.begin_nested():
                db.session.add(row)
                db.session.flush()
        except IntegrityError:
            if db.session.execute(select(Token.id).where(Token.serial == serial)).scalar_one_or_none() is None:
                raise
            continue
        return serial, row
    _refuse()


class RecoveryRefused(ValueError):
    pass


def _refuse():
    raise RecoveryRefused("Recovery refused")


def _identity(login, realm, *, require_email=True, require_enabled=True):
    if not isinstance(login, str) or not isinstance(realm, str):
        _refuse()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", login) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", realm):
        _refuse()
    user = User(login, realm)
    if not user.exist():
        _refuse()
    uid, resolver_type, resolver_name = user.get_user_identifiers()
    if resolver_type != "ldapresolver" and not (
        resolver_type == "sqlresolver" and resolver_name == "amfa-local-users" and user.realm == "defrealm"
    ):
        _refuse()
    # User.get_specific_info() adds custom attributes. Never use it to resolve
    # a recovery destination or privileged-group membership.
    resolver = get_resolver_object(resolver_name)
    raw = resolver.get_user_info(uid, attributes=["email", "groups", "accountControl"])
    if not isinstance(raw, dict):
        _refuse()
    control = raw.get("accountControl")
    if (require_enabled and resolver_type == "ldapresolver"
            and (type(control) is not int or control & (0x0002 | 0x0010 | 0x00800000))):
        _refuse()
    address = raw.get("email")
    if isinstance(address, list):
        address = address[0] if len(address) == 1 else None
    if (not isinstance(address, str) or len(address) > 254 or not address
            or any(c in address for c in "\r\n,;<> ")
            or parseaddr(address)[1] != address or address.count("@") != 1):
        address = None
        if require_email:
            _refuse()
    groups = raw.get("groups", [])
    if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
        _refuse()
    identity = {"login": user.login, "realm": user.realm, "resolver": resolver_name,
                "userId": str(uid), "groups": groups}
    return user, identity, address


def password_identity(login, realm, password):
    if not isinstance(password, str) or not 1 <= len(password) <= 1024:
        _refuse()
    user, identity, _address = _identity(login, realm)
    if not user.check_password(password):
        _refuse()
    return identity


def read_identity(login, realm, resolver, user_id):
    _user, identity, _address = _identity(login, realm)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    return identity


def _binding(identity, transaction, address):
    return json.dumps({
        "realm": identity["realm"], "resolver": identity["resolver"], "userId": identity["userId"],
        "transaction": sha256(transaction.encode("ascii")).hexdigest(),
        "address": sha256(address.encode("utf-8")).hexdigest(),
    }, sort_keys=True, separators=(",", ":"))


def issue(login, realm, resolver, user_id, digits, ttl, attempts):
    if type(digits) is not int or digits not in (6, 8):
        _refuse()
    if type(ttl) is not int or not 60 <= ttl <= 900:
        _refuse()
    if type(attempts) is not int or not 1 <= attempts <= 10:
        _refuse()
    _user, identity, address = _identity(login, realm)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    transaction = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(seconds=ttl)

    # Disabled and unassigned from its very first INSERT. In contrast with an
    # ordinary email token it can never become an alternative factor for the
    # account, even between issuance and verification.
    serial, row = _allocate_serial_row(PREFIX)
    token = create_tokenclass_object(row)
    if token is None or token.get_tokentype() != "registration":
        db.session.rollback()
        _refuse()
    try:
        token.set_defaults()
        token.update({"registration.length": digits, "registration.contents": "[0123456789]"})
        row.active = False
        row.maxfail = attempts
        token.write_tokeninfo(MARKER, _binding(identity, transaction, address))
        token.write_tokeninfo(MARKER + "_expires", expires.isoformat())
        token.set_validity_period_end(expires.isoformat())
        db.session.commit()
        code = to_unicode(row.get_otpkey().getKey())
        if len(code) != digits or not re.fullmatch(r"[0-9]+", code):
            _refuse()
    except Exception:
        db.session.rollback()
        _discard(serial)
        raise
    return {"serial": serial, "transaction": transaction, "code": code, "recipient": address}


def _locked_token(serial):
    if not _valid_serial(serial, PREFIX):
        _refuse()
    statement = select(Token).where(Token.serial == serial).with_for_update(of=Token)
    return db.session.execute(statement).unique().scalar_one_or_none()


def _discard(serial):
    row = _locked_token(serial)
    if row is not None and row.tokentype == "registration" and not row.active and not row.first_owner:
        db.session.delete(row)
    db.session.commit()


def verify(login, realm, resolver, user_id, serial, transaction, code):
    if not isinstance(transaction, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", transaction):
        _refuse()
    _user, identity, address = _identity(login, realm)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    row = _locked_token(serial)
    if row is None:
        db.session.rollback()
        return False
    if row.tokentype != "registration" or row.active or row.revoked or row.locked or row.first_owner:
        db.session.rollback()
        return False
    token = create_tokenclass_object(row)
    binding = token.get_tokeninfo(MARKER, "")
    if not isinstance(binding, str) or not hmac.compare_digest(binding, _binding(identity, transaction, address)):
        db.session.rollback()
        return False
    try:
        expired = datetime.now(timezone.utc) >= datetime.fromisoformat(token.get_tokeninfo(MARKER + "_expires", ""))
    except (ValueError, TypeError):
        expired = True
    if expired or row.failcount >= row.maxfail:
        db.session.delete(row)
        db.session.commit()
        return False
    valid = (isinstance(code, str) and len(code) == row.otplen
             and bool(re.fullmatch(r"[0-9]+", code)) and token.check_otp(code) == 0)
    # PasswordTokenClass.check_otp does not commit or update the counter.
    # The locked row is consumed in the same transaction, including on the
    # last failed attempt. Replays cannot succeed even on another HA node.
    if valid:
        db.session.delete(row)
    else:
        row.failcount += 1
        if row.failcount >= row.maxfail:
            db.session.delete(row)
    db.session.commit()
    return valid

FACTOR_TYPES = frozenset({"webauthn", "passkey", "totp", "hotp", "paper", "email", "sms"})


def factors(login, realm, resolver, user_id):
    user, identity, _address = _identity(login, realm, require_email=False, require_enabled=False)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    return [{"serial": token.get_serial(), "type": token.get_tokentype(),
             "description": token.token.description or "", "active": bool(token.token.active),
             "revoked": bool(token.token.revoked), "rolloutState": str(token.token.rollout_state or "")}
            for token in get_tokens(user=user) if token.get_tokentype() in FACTOR_TYPES]


def retire(login, realm, resolver, user_id, replacement, serials):
    user, identity, _address = _identity(login, realm)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    if (not isinstance(replacement, str) or not isinstance(serials, list)
            or not 1 <= len(serials) <= 100
            or not all(isinstance(s, str) and 1 <= len(s) <= 64 for s in serials)
            or len(set(serials)) != len(serials) or replacement in serials):
        _refuse()
    # Resolve ownership via the engine, not the login/realm strings supplied by
    # a browser. Recheck all selected rows before changing any of them.
    owned = {token.get_serial(): token for token in get_tokens(user=user)}
    new = owned.get(replacement)
    if (new is None or new.get_tokentype() != "webauthn" or not new.is_active()
            or new.is_revoked() or new.is_locked() or str(new.token.rollout_state) != "enrolled"):
        _refuse()
    selected = [owned.get(serial) for serial in serials]
    if any(token is None or token.get_tokentype() not in FACTOR_TYPES for token in selected):
        _refuse()
    # Lock rows in a deterministic order, re-evaluate owner/state after taking
    # the locks, and commit all revocations together.
    rows = db.session.execute(select(Token).where(Token.serial.in_([replacement, *serials]))
                              .order_by(Token.serial).with_for_update(of=Token)
                              .execution_options(populate_existing=True)).unique().scalars().all()
    if len(rows) != len(serials) + 1:
        db.session.rollback()
        _refuse()
    owned = {token.get_serial(): token for token in get_tokens(user=user)}
    new = owned.get(replacement)
    if (new is None or new.get_tokentype() != "webauthn" or not new.is_active()
            or new.is_revoked() or new.is_locked() or str(new.token.rollout_state) != "enrolled"):
        db.session.rollback()
        _refuse()
    selected = [owned.get(serial) for serial in serials]
    if any(token is None or token.get_tokentype() not in FACTOR_TYPES for token in selected):
        db.session.rollback()
        _refuse()
    try:
        for token in selected:
            if not token.is_revoked():
                token.revoke()
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return True

# A login code is intentionally an ordinary, assigned registration token.
# The separate AMFAR prefix remains reserved for reset confirmation.
ACCESS_PREFIX = "AMFAA-"


def issue_access(login, realm, resolver, user_id, digits, ttl, attempts, delivery):
    if (type(digits) is not int or digits not in (6, 8)
            or type(ttl) is not int or not 60 <= ttl <= 900
            or type(attempts) is not int or not 1 <= attempts <= 10
            or delivery not in ("display", "email")):
        _refuse()
    user, identity, address = _identity(login, realm, require_email=delivery == "email")
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    expires = datetime.now(timezone.utc) + timedelta(seconds=ttl)
    # The control plane serializes issuance for an identity across its nodes.
    # Retire existing codes first, never touch paper or normal registration tokens.
    for previous in get_tokens(user=user, tokentype="registration"):
        if previous.get_serial().startswith(ACCESS_PREFIX) and not previous.is_revoked():
            previous.revoke()
    db.session.commit()
    serial, row = _allocate_serial_row(ACCESS_PREFIX)
    token = create_tokenclass_object(row)
    try:
        if token is None:
            _refuse()
        token.set_defaults()
        token.update({"registration.length": digits, "registration.contents": "[0123456789]"})
        row.active = False
        row.maxfail = attempts
        row.count = 0
        row.description = "AMFA one-time access"
        token.set_validity_period_end(expires.isoformat())
        token.add_user(user)
        code = to_unicode(row.get_otpkey().getKey())
        if len(code) != digits or not re.fullmatch(r"[0-9]+", code):
            _refuse()
        if delivery == "email":
            # Inactive until the control plane confirms SMTP accepted the message.
            token.write_tokeninfo(MARKER + "_pending_email", sha256(address.encode("utf-8")).hexdigest())
            token.write_tokeninfo(MARKER + "_pending_email_expires", expires.isoformat())
        else:
            row.active = True
        db.session.commit()
    except Exception:
        db.session.rollback()
        row = db.session.execute(select(Token).where(Token.serial == serial)
                                 .with_for_update(of=Token)).unique().scalar_one_or_none()
        if row is not None:
            db.session.delete(row)
        db.session.commit()
        raise
    result = {"serial": serial, "expiresAt": expires.isoformat()}
    result["code"] = code
    if delivery == "email":
        result["recipient"] = address
    return result


def activate_access(login, realm, resolver, user_id, serial):
    """Activate only the specific pending access code after gateway SMTP acceptance."""
    user, identity, address = _identity(login, realm)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    if not _valid_serial(serial, ACCESS_PREFIX):
        _refuse()
    row = db.session.execute(select(Token).where(Token.serial == serial)
                             .with_for_update(of=Token).execution_options(populate_existing=True)).unique().scalar_one_or_none()
    if row is None or row.tokentype != "registration" or row.revoked or row.locked:
        db.session.rollback()
        return False
    if serial not in {token.get_serial() for token in get_tokens(user=user, tokentype="registration")}:
        db.session.rollback()
        return False
    token = create_tokenclass_object(row)
    marker = token.get_tokeninfo(MARKER + "_pending_email", "")
    if not isinstance(marker, str) or not hmac.compare_digest(marker, sha256(address.encode("utf-8")).hexdigest()):
        db.session.rollback()
        return False
    try:
        expires = datetime.fromisoformat(token.get_tokeninfo(MARKER + "_pending_email_expires", ""))
        expired = datetime.now(timezone.utc) >= expires
    except (ValueError, TypeError):
        expired = True
    if expired or row.failcount >= row.maxfail or row.count != 0:
        db.session.rollback()
        return False
    row.active = True
    db.session.commit()
    return True


def admin_reset(login, realm, resolver, user_id, serials):
    user, identity, _address = _identity(login, realm, require_email=False, require_enabled=False)
    if identity["resolver"] != resolver or identity["userId"] != user_id:
        _refuse()
    if (not isinstance(serials, list) or not 1 <= len(serials) <= 100
            or not all(isinstance(s, str) and 1 <= len(s) <= 64 for s in serials)
            or len(set(serials)) != len(serials)):
        _refuse()
    def owned_factors():
        return {t.get_serial(): t for t in get_tokens(user=user)
                if t.get_tokentype() in FACTOR_TYPES
                or (t.get_tokentype() == "registration" and t.get_serial().startswith(ACCESS_PREFIX))}
    owned = owned_factors()
    if not set(serials).issubset(owned):
        _refuse()
    rows = db.session.execute(select(Token).where(Token.serial.in_(serials))
                              .order_by(Token.serial).with_for_update(of=Token)
                              .execution_options(populate_existing=True)).unique().scalars().all()
    owned = owned_factors()
    if len(rows) != len(serials) or not set(serials).issubset(owned):
        db.session.rollback()
        _refuse()
    for serial in serials:
        if not owned[serial].is_revoked():
            owned[serial].revoke()
    db.session.commit()
    return True
