"""Straznicy zmian AMFA — powod nieudanego bindu katalogu (zgloszenie #1824).

Plik nalezy do jednego kroku i zaden inny krok go nie dotyka: dzieki temu nakladanie naszych
zmian na nowe wydanie podstawy nie konfliktuje o wspolny plik testow. Patrz AMFA-ZMIANY.md.

Uruchamianie w drzewie privacyIDEA (cwd = korzen podrepozytorium — atrapa LDAP trzyma katalog
względem katalogu roboczego):
    python -m pytest tests/test_amfa_krok3_powod_bindu.py -q
    python tests/test_amfa_krok3_powod_bindu.py            # bez pytest, wlasny runner nizej
"""
from __future__ import annotations

import logging
import os
import pathlib

KORZEN = pathlib.Path(__file__).resolve().parents[1]

# Konto AD w ksztalcie, jaki realnie zwraca Active Directory: bez `userPassword` (AD go nie oddaje).
KATALOG = [
    {"dn": "cn=amfa-test,ou=example,o=test",
     "attributes": {"cn": "amfa-test", "sAMAccountName": "amfa-test",
                    "userAccountControl": 512,           # NORMAL_ACCOUNT
                    "lockoutTime": 0,
                    "pwdLastSet": 133700000000000000,
                    "accountExpires": 9223372036854775807}},
]

KONFIG = {
    "LDAPURI": "ldap://localhost",
    "LDAPBASE": "ou=example,o=test",
    "BINDDN": "cn=manager,ou=example,o=test",
    "BINDPW": "nie-uzywane",
    "LOGINNAMEATTRIBUTE": "sAMAccountName",
    "LDAPSEARCHFILTER": "(sAMAccountName=*)",
    "USERINFO": '{"username": "sAMAccountName", "surname": "sn", "givenname": "givenName"}',
    "UIDTYPE": "DN",
}

DN = "cn=amfa-test,ou=example,o=test"


class _Zbieracz(logging.Handler):
    """Lapie wpisy dziennika resolvera, zeby sprawdzic poziom i tresc bez zaleznosci od pytest."""

    def __init__(self):
        super().__init__()
        self.wpisy = []

    def emit(self, record):
        self.wpisy.append(record)


def test_powod_bindu_rozdziela_trzy_fakty() -> None:
    """Parser odpowiedzi katalogu rozroznia znany kod, 52e i nieznany kod (zgloszenie #1824).

    Wczesniej kod spoza mapy, brak znacznika "data " i pusta odpowiedz dawaly jedna wartosc ``None``,
    ktora dalej znaczyla zwykla odmowe. Teraz musza dac ``unknown_directory_state`` z surowym kodem,
    zeby zmieniony format komunikatu nie wygladal jak zle haslo.
    """
    import sys
    sys.path.insert(0, str(KORZEN))
    from privacyidea.lib.resolvers.LDAPIdResolver import (UNKNOWN_DIRECTORY_STATE,
                                                          stan_hasla_z_odpowiedzi_katalogu)

    def ad(kod):
        return {"message": f"80090308: LdapErr: DSID-0C0904DC, comment: "
                           f"AcceptSecurityContext error, data {kod}, v3839"}

    assert stan_hasla_z_odpowiedzi_katalogu(ad("52e")).reason == "invalid_credentials"
    assert stan_hasla_z_odpowiedzi_katalogu(ad("773")).reason == "password_change_required"

    rozpoznanie = stan_hasla_z_odpowiedzi_katalogu(ad("999"))
    assert rozpoznanie.reason == UNKNOWN_DIRECTORY_STATE, rozpoznanie
    assert rozpoznanie.code == "999", rozpoznanie

    # Zmieniony format komunikatu (brak znacznika "data ") i pusta odpowiedz tez sa nieznane.
    brakujace = ({"message": "AcceptSecurityContext error: nieznany format"},
                 {}, {"description": "invalidCredentials"})
    for brak in brakujace:
        rozpoznanie = stan_hasla_z_odpowiedzi_katalogu(brak)
        assert rozpoznanie.reason == UNKNOWN_DIRECTORY_STATE, brak
        assert rozpoznanie.code is None, brak


def test_nieudany_bind_niesie_powod_maszynowy() -> None:
    """Nieudany bind AD podnosi powod maszynowy, a nie zwykle ``False`` (zgloszenie #1824).

    52e to zle poswiadczenia (``DirectoryBindRejected`` z powodem ``invalid_credentials``), 773 to
    znany stan konta (``DirectoryPasswordState``, jak dotad), a 999 to nieznany kod. Katalog inny niz
    AD (brak kodu i sygnatury AD) nadal konczy sie zwykla odmowa.
    """
    import sys
    sys.path.insert(0, str(KORZEN))
    katalog_roboczy = os.getcwd()
    os.chdir(KORZEN)
    try:
        from flask import Flask

        from tests import ldap3mock
        from privacyidea.lib.resolvers.LDAPIdResolver import (DirectoryBindRejected,
                                                              DirectoryPasswordState,
                                                              IdResolver as LDAPResolver)

        aplikacja = Flask(__name__)
        with aplikacja.app_context():
            def sprawdz(kod):
                with ldap3mock.mock:
                    ldap3mock.setLDAPDirectory(KATALOG)
                    ldap3mock.set_bind_result(code=kod)
                    resolver = LDAPResolver()
                    resolver.loadConfig(KONFIG)
                    try:
                        resolver.checkPass(DN, "zle-haslo")
                    except DirectoryPasswordState as blad:
                        return "stan", blad.state
                    except DirectoryBindRejected as blad:
                        return "powod", (blad.reason, blad.code)
                    return "brak", None

            assert sprawdz("52e") == ("powod", ("invalid_credentials", "52e"))
            assert sprawdz("999") == ("powod", ("unknown_directory_state", "999"))
            assert sprawdz("773") == ("stan", "password_change_required")

            # Katalog inny niz AD: brak kodu i brak sygnatury AD -> zachowanie bez zmian (False).
            with ldap3mock.mock:
                ldap3mock.setLDAPDirectory(KATALOG)
                resolver = LDAPResolver()
                resolver.loadConfig(KONFIG)
                assert resolver.checkPass(DN, "zle-haslo") is False
    finally:
        os.chdir(katalog_roboczy)


def test_odrzucenie_bindu_w_logu_warning_bez_hasla() -> None:
    """Odrzucony bind trafia do dziennika na poziomie WARNING z surowym kodem, bez tresci hasla.

    Wczesniej nieudany bind konczyl sie na INFO (a sam kod nie opuszczal resolvera), wiec diagnostyka
    konczyla sie na domysle (zgloszenie #1824). Poziom INFO nie moze wrocic, a haslo nie moze trafic
    ani do dziennika, ani do odpowiedzi.
    """
    import sys
    sys.path.insert(0, str(KORZEN))
    katalog_roboczy = os.getcwd()
    os.chdir(KORZEN)
    try:
        from flask import Flask

        from tests import ldap3mock
        from privacyidea.lib.resolvers.LDAPIdResolver import (DirectoryBindRejected,
                                                              IdResolver as LDAPResolver)

        haslo = "Tajne-Haslo-Do-Testu-1824"
        zrodlo_logu = logging.getLogger("privacyidea.lib.resolvers.LDAPIdResolver")
        zbieracz = _Zbieracz()
        zrodlo_logu.addHandler(zbieracz)
        stary_poziom = zrodlo_logu.level
        zrodlo_logu.setLevel(logging.DEBUG)

        aplikacja = Flask(__name__)
        with aplikacja.app_context():
            with ldap3mock.mock:
                ldap3mock.setLDAPDirectory(KATALOG)
                ldap3mock.set_bind_result(code="999")
                resolver = LDAPResolver()
                resolver.loadConfig(KONFIG)
                try:
                    resolver.checkPass(DN, haslo)
                    assert False, "999 nie podnioslo powodu"
                except DirectoryBindRejected as blad:
                    odpowiedz = {"reason": blad.reason, "code": blad.code}
        zrodlo_logu.removeHandler(zbieracz)
        zrodlo_logu.setLevel(stary_poziom)

        warningi = [wpis for wpis in zbieracz.wpisy if wpis.levelno == logging.WARNING]
        assert warningi, "brak linii WARNING o odrzuconym bindzie"
        assert any("999" in wpis.getMessage() for wpis in warningi), \
            [wpis.getMessage() for wpis in warningi]
        # Ani dziennik, ani odpowiedz nie moga niec tresci pola hasla.
        assert all(haslo not in wpis.getMessage() for wpis in zbieracz.wpisy), \
            [wpis.getMessage() for wpis in zbieracz.wpisy]
        assert all(haslo not in str(wartosc) for wartosc in odpowiedz.values()), odpowiedz
    finally:
        os.chdir(katalog_roboczy)


def test_powod_bindu_w_odpowiedzi_i_rejestrze() -> None:
    """Powod bindu jedzie ta sama droga co stan konta: do odpowiedzi i do wpisu rejestru."""
    import sys
    sys.path.insert(0, str(KORZEN))
    from flask import Flask, g

    from privacyidea.lib.amfa_stan_katalogu import (directory_bind_reply_keys, powody_bindu_z_zadania,
                                                    record_bind_reasons, zapamietaj_powod_bindu,
                                                    zapomnij_powody_bindu)

    # Poza zadaniem nic sie nie dzieje i nie wybucha.
    assert powody_bindu_z_zadania() == []
    zapamietaj_powod_bindu("invalid_credentials", "52e", "amfa-test")
    zapomnij_powody_bindu("amfa-test")
    record_bind_reasons([{"powod": "invalid_credentials"}])
    assert directory_bind_reply_keys([]) == {}

    aplikacja = Flask(__name__)
    with aplikacja.test_request_context("/validate/check"):
        zapamietaj_powod_bindu("unknown_directory_state", "999", "amfa-test")
        zapamietaj_powod_bindu("invalid_credentials", "52e", "amfa-test")
        wpisy = powody_bindu_z_zadania()
        assert len(wpisy) == 2, wpisy
        # Ostatnie rozpoznanie wygrywa i idzie z surowym kodem.
        assert directory_bind_reply_keys(wpisy) == {
            "directory_bind_reason": "invalid_credentials", "directory_bind_code": "52e"}

        # Udany bind uniewaznia wczesniejszy powod.
        zapomnij_powody_bindu("amfa-test")
        assert powody_bindu_z_zadania() == []
        zapamietaj_powod_bindu("unknown_directory_state", None, "amfa-test")
        # Brak kodu -> bez pola kodu.
        assert directory_bind_reply_keys(powody_bindu_z_zadania()) == {
            "directory_bind_reason": "unknown_directory_state"}

        # Rozpoznany stan konta (773 -> password_change_required) NIE moze zostac nadpisany
        # pozniejszym "zlym poswiadczeniem" (52e) z TEJ SAMEJ prosby: kontrola poswiadczenia pyta
        # katalog wiecej niz raz (calym haslem, potem rozdzielonym dla tokenow), a tylko proba calym
        # haslem rozpoznaje stan. Inaczej konto z pwdLastSet=0 ma w odpowiedzi "zle poswiadczenia",
        # choc katalog orzekl wymagana zmiane hasla (zgloszenie #1824).
        zapomnij_powody_bindu("amfa-test")
        zapamietaj_powod_bindu("invalid_credentials", "52e", "amfa-test")
        zapamietaj_powod_bindu("password_change_required", "773", "amfa-test")
        zapamietaj_powod_bindu("invalid_credentials", "52e", "amfa-test")
        assert directory_bind_reply_keys(powody_bindu_z_zadania()) == {
            "directory_bind_reason": "password_change_required",
            "directory_bind_code": "773"}

        # Bez rozpoznanego stanu nadal wygrywa ostatni powod (zachowanie jak dotad).
        zapomnij_powody_bindu("amfa-test")
        zapamietaj_powod_bindu("invalid_credentials", "52e", "amfa-test")
        assert directory_bind_reply_keys(powody_bindu_z_zadania()) == {
            "directory_bind_reason": "invalid_credentials", "directory_bind_code": "52e"}

        class Rejestr:
            def __init__(self):
                self.wpisy = []

            def add_to_log(self, wpis, add_with_comma=False):
                self.wpisy.append((dict(wpis), add_with_comma))

        rejestr = Rejestr()
        g.audit_object = rejestr
        record_bind_reasons([{"powod": "unknown_directory_state", "kod": "999"}])
        assert rejestr.wpisy == [({"action_detail":
                                   "directory_bind_reason: unknown_directory_state (kod 999)"}, True)], \
            rejestr.wpisy

    # Nastepne zadanie nie widzi powodu poprzedniego.
    with aplikacja.test_request_context("/validate/check"):
        assert powody_bindu_z_zadania() == []


def test_konto_bez_tokenow_nie_dostaje_komunikatu_o_braku_tokenow() -> None:
    """Konto bez tokenow, ktorego haslo odrzucil katalog, nie moze mowic o braku tokenow (#1824).

    Komunikat "The user has no tokens assigned" jest wtedy nieprawda: haslo bylo sprawdzone i
    odrzucone. Zachowujemy neutralna odmowe i niesiemy powod maszynowy. Bez sygnalu katalogu
    zachowanie zostaje jak dotad.
    """
    import sys
    sys.path.insert(0, str(KORZEN))
    from unittest import mock

    from flask import Flask
    from flask_babel import Babel

    from privacyidea.lib.token import auth as auth_mod
    from privacyidea.lib.amfa_stan_katalogu import zapamietaj_powod_bindu

    # Rozwijamy warstwy polityk (`libpolicy`) do czystej funkcji - inaczej trzeba byc pelnego `g`.
    czysta = auth_mod.check_user_pass
    while hasattr(czysta, "__wrapped__"):
        czysta = czysta.__wrapped__

    class Uzytkownik:
        login = "amfa-test-bez-tokenow"

        def is_empty(self):
            return False

    aplikacja = Flask(__name__)
    Babel(aplikacja)  # `_()` w token/auth.py wymaga rozszerzenia babel
    with aplikacja.test_request_context("/validate/check"):
        zapamietaj_powod_bindu("unknown_directory_state", "999", "amfa-test-bez-tokenow")
        with mock.patch.object(auth_mod, "get_tokens", return_value=[]):
            res, reply = czysta(Uzytkownik(), "jakies-haslo", {})
    assert res is False
    assert reply["message"] != "The user has no tokens assigned", reply
    assert reply["directory_bind_reason"] == "unknown_directory_state", reply
    assert reply["directory_bind_code"] == "999", reply

    # Bez sygnalu katalogu zachowanie zostaje jak dotad.
    with aplikacja.test_request_context("/validate/check"):
        with mock.patch.object(auth_mod, "get_tokens", return_value=[]):
            res, reply = czysta(Uzytkownik(), "jakies-haslo", {})
    assert res is False
    assert reply["message"] == "The user has no tokens assigned", reply
    assert "directory_bind_reason" not in reply, reply


def test_zrodlo_podlacza_powod_bindu() -> None:
    """Straznik drogi: resolver, warstwa uzytkownika i odpowiedz musza przewodzic powod bindu."""
    resolver = (KORZEN / "privacyidea" / "lib" / "resolvers" / "LDAPIdResolver.py").read_text(encoding="utf-8")
    # Powod musi byc przepuszczony obok zjadajacego wszystko `except Exception`.
    assert "except DirectoryBindRejected:" in resolver, "resolver polyka powod odrzuconego bindu"
    assert "raise DirectoryBindRejected(" in resolver
    assert "log.warning(" in resolver, "odrzucony bind nie trafia do dziennika na WARNING"

    uzytkownik = (KORZEN / "privacyidea" / "lib" / "user.py").read_text(encoding="utf-8")
    assert "except DirectoryBindRejected as odrzucony:" in uzytkownik, "user.py polyka powod bindu"
    assert "zapamietaj_powod_bindu(odrzucony.reason, odrzucony.code, self.login)" in uzytkownik
    assert "zapomnij_powody_bindu(self.login)" in uzytkownik, \
        "udane poswiadczenie nie uniewaznia wczesniejszego powodu bindu"

    token_auth = (KORZEN / "privacyidea" / "lib" / "token" / "auth.py").read_text(encoding="utf-8")
    assert "directory_bind_reply_keys" in token_auth
    assert "record_bind_reasons" in token_auth
    # Galez bez tokenow najpierw sprawdza sygnal katalogu, a komunikat o braku tokenow jest tylko
    # wtedy, gdy katalog nic nie zglosil.
    assert token_auth.count('reply_dict["message"] = _("The user has no tokens assigned")') == 1
    bez_tokenow = token_auth.split("if not token_objects:")[1]
    assert bez_tokenow.index("powody_bindu_z_zadania()") < \
        bez_tokenow.index('reply_dict["message"] = _("The user has no tokens assigned")'), \
        "galez bez tokenow nie sprawdza powodu bindu przed komunikatem"


if __name__ == "__main__":
    # Bez pytest (na wezlach go nie ma) uruchamiamy wszystkie strazniki i konczymy kodem wyjscia.
    import sys as _sys

    _bledy = 0
    for _nazwa, _funkcja in sorted(globals().items()):
        if _nazwa.startswith("test_") and callable(_funkcja):
            try:
                _funkcja()
                print(f"OK   {_nazwa}")
            except Exception as _blad:            # takze brak zaleznosci: straznik nie mogl ruszyc
                _bledy += 1
                print(f"FAIL {_nazwa}: {type(_blad).__name__}: {_blad}")
    _sys.exit(1 if _bledy else 0)
