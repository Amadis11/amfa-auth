"""Straznicy zmian AMFA — przekroczony failcount tokena w odpowiedzi silnika.

Fakt, ktory ekran logowania ma pokazac uzytkownikowi („zablokowana liczba prob"), musi byc w
odpowiedzi podany maszynowo: pole `detail.token_state` obok `detail.directory_password_state`.
Dostawca poswiadczen nie buduje powierzchni z `detail.message` (komunikaty silnika sa gettextowe
i zmieniaja sie z wydaniem), wiec bez tego pola ekran pokazuje zwykla odmowe, a uzytkownik powtarza
probe. Ten plik pilnuje trzech rzeczy:

  1. przekroczony failcount JEST w odpowiedzi (i to niezaleznie od tego, jakie poswiadczenie przyszlo),
  2. zwykla odmowa i sukces NIE nosza tego pola (pole ma znaczic dokladnie jeden fakt),
  3. kontrakt ujawnia tylko stany z listy `REVEALED_TOKEN_STATES` — nowa nazwa bez decyzji
     wlasciciela nie wycieknie do klienta przypadkiem.

Czwarta regula (klasa `AmfaStanTokenaKluczTestCase`) dotyczy drogi, ktora NIE przechodzi przez
`check_token_list`: odpowiedz FIDO2 z `credential_id` (przycisk „Zacznij kluczem"). Tam stan tokena
bierze sie z powodu zdarzenia (`stan_tokena_dla_powodu`), bo inaczej zablokowana liczba prob na kluczu
zostawala zwykla odmowa, a uzytkownik powtarzal probe i utrwalal blokade.

Plik nalezy do jednego kroku i zaden inny krok go nie dotyka: dzieki temu nakladanie naszych zmian na
nowe wydanie podstawy nie konfliktuje o wspolny plik testow. Patrz AMFA-ZMIANY.md.

Uruchamianie w drzewie privacyIDEA (cwd = korzen podrepozytorium):
    .venv/bin/python -m pytest tests/test_amfa_stan_tokena.py -q
"""
from __future__ import annotations

import datetime

from dateutil.tz import tzlocal

from privacyidea.lib.amfa_stan_katalogu import (REVEALED_TOKEN_STATES, TOKEN_FAILCOUNT_EXCEEDED,
                                                states_to_reveal_token, token_reply_keys)
from privacyidea.lib.token import init_token, remove_token
from privacyidea.lib.tokenclass import DATE_FORMAT, FAILCOUNTER_EXCEEDED

from .base import MyApiTestCase

SERIAL_ZABLOKOWANY = "amfa-failcount-zablokowany"
SERIAL_SPRAWNY = "amfa-failcount-sprawny"


class AmfaStanTokenaTestCase(MyApiTestCase):
    """Kontrakt `detail.token_state` miedzy silnikiem a dostawca poswiadczen."""

    def _zablokuj_failcount(self, serial: str) -> None:
        """Ustawia token w stan „przekroczony failcount" — tak, jak robi to nieudana proba."""
        token = init_token({"serial": serial, "pin": "123456", "type": "spass"})
        token.set_maxfail(5)
        token.set_failcount(5)
        # Znacznik czasu przekroczenia: bez niego `check_reset_failcount` nie ma czego porownac
        # (uzywany przy `failcounter_clear_timeout`), a stan tokena jest ten sam.
        past = datetime.datetime.now(tzlocal()) - datetime.timedelta(minutes=10)
        token.write_tokeninfo(FAILCOUNTER_EXCEEDED, past.strftime(DATE_FORMAT))

    def _sprawdz(self, dane: dict) -> dict:
        with self.app.test_request_context('/validate/check', method='POST', data=dane):
            res = self.app.full_dispatch_request()
            self.assertTrue(res.status_code == 200, res)
            return res.json

    def test_01_przekroczony_failcount_jest_w_odpowiedzi(self):
        """Nieudana proba na tokenie z przekroczonym failcountem nazywa ten fakt polem stanu."""
        self._zablokuj_failcount(SERIAL_ZABLOKOWANY)
        # Poprawne poswiadczenie nie zmienia faktu: token jest nieuzywalny, zanim sprawdzi sie kod.
        for poswiadczenie in ("123456", "000000"):
            odp = self._sprawdz({"serial": SERIAL_ZABLOKOWANY, "pass": poswiadczenie})
            self.assertFalse(odp["result"]["value"], odp)
            self.assertEqual("Failcounter exceeded", odp["detail"].get("message"), odp)
            self.assertEqual([TOKEN_FAILCOUNT_EXCEEDED], odp["detail"].get("token_state"), odp)
        remove_token(SERIAL_ZABLOKOWANY)

    def test_02_zwykla_odmowa_nie_niesie_pola(self):
        """Zly kod bez przekroczonego failcounta to zwykla odmowa — bez pola stanu tokena."""
        init_token({"serial": SERIAL_SPRAWNY, "pin": "123456", "type": "spass"})
        odp = self._sprawdz({"serial": SERIAL_SPRAWNY, "pass": "000000"})
        self.assertFalse(odp["result"]["value"], odp)
        self.assertNotIn("token_state", odp["detail"], odp)
        remove_token(SERIAL_SPRAWNY)

    def test_03_sukces_nie_niesie_pola(self):
        """Udane uwierzytelnienie nie ma stanu tokena — pole ma znaczic wylacznie odmowe."""
        init_token({"serial": SERIAL_SPRAWNY, "pin": "123456", "type": "spass"})
        odp = self._sprawdz({"serial": SERIAL_SPRAWNY, "pass": "123456"})
        self.assertTrue(odp["result"]["value"], odp)
        self.assertNotIn("token_state", odp["detail"], odp)
        remove_token(SERIAL_SPRAWNY)

    def test_04_kontrakt_ujawnia_tylko_przekroczony_failcount(self):
        """Lista ujawnianych stanow tokena ma dokladnie jeden wpis — decyzja wlasciciela 2026-12-04."""
        self.assertEqual({TOKEN_FAILCOUNT_EXCEEDED}, set(REVEALED_TOKEN_STATES))
        # Nieznana nazwa nie moze trafic do odpowiedzi przypadkiem (jak `user_not_found` w stanach konta).
        self.assertEqual([], states_to_reveal_token(["cokolwiek_innego", ""]))
        self.assertEqual({}, token_reply_keys(["cokolwiek_innego"]))
        # Ksztalt pola jest ten sam, co przy stanach konta: lista nazw pod kluczem `token_state`.
        self.assertEqual({"token_state": [TOKEN_FAILCOUNT_EXCEEDED]},
                         token_reply_keys(["cokolwiek_innego", TOKEN_FAILCOUNT_EXCEEDED]))


class AmfaStanTokenaKluczTestCase(MyApiTestCase):
    """Sciezka odpowiedzi FIDO2 z `credential_id` (klucz) — nie przechodzi przez `check_token_list`.

    Ta droga bierze stan tokena z powodu zdarzenia (`lib/amfa_stan_katalogu.stan_tokena_dla_powodu`),
    bo inaczej zablokowana liczba prob na kluczu zostawala zwykla odmowa: uzytkownik powtarzal probe,
    a kazda kolejna ja utrwalala. Szukanie tokenu po `credential_id` jest podstawione — rozwiazanie
    poswiadczenia ma wlasne testy, a ten pilnuje powierzchni odmowy i tego, ze powody rejestru i nazwy
    stanow ida z jednego miejsca.
    """

    SERIAL = "amfa-failcount-klucz"
    UZYTKOWNIK = "cornelius"

    def setUp(self):
        super().setUp()
        # Uzytkownik z resolvera `passwd` (ten sam, ktorego uzywaja testy /validate/check).
        self.setUp_user_realms()

    def test_01_powod_rejestru_ma_te_sama_nazwe_stanu(self):
        """Slownik powodu (`AuthEventReason`) i nazwa stanu nie moga sie rozjechac."""
        from privacyidea.lib.conditional_access.authentication_event_types import AuthEventReason
        from privacyidea.lib.amfa_stan_katalogu import TOKEN_STATE_FOR_REASON, stan_tokena_dla_powodu
        self.assertEqual({str(AuthEventReason.TOKEN_FAILCOUNT_EXCEEDED)}, set(TOKEN_STATE_FOR_REASON))
        self.assertEqual(TOKEN_FAILCOUNT_EXCEEDED,
                         stan_tokena_dla_powodu(AuthEventReason.TOKEN_FAILCOUNT_EXCEEDED))
        # Powod bez stanu do pokazania nie tworzy zadnej nazwy.
        self.assertIsNone(stan_tokena_dla_powodu(AuthEventReason.TOKEN_DISABLED))
        self.assertIsNone(stan_tokena_dla_powodu(None))

    def test_02_przekroczony_failcount_na_kluczu_jest_w_odpowiedzi(self):
        """Klucz z przekroczonym failcountem mowi o tym w odpowiedzi, a nie tylko w `message`."""
        from unittest.mock import patch
        from privacyidea.lib.user import User
        from privacyidea.lib.token import enable_token
        token = init_token({"serial": self.SERIAL, "type": "webauthn"},
                           user=User(self.UZYTKOWNIK, self.realm1))
        enable_token(self.SERIAL)
        token.set_maxfail(1)
        token.set_failcount(1)
        dane = {
            "transaction_id": "amfa-failcount-transakcja",
            "credential_id": "amfa-failcount-poswiadczenie",
            "clientDataJSON": "e30=",
            "authenticatorData": "AAAAAA==",
            "signature": "AAAA",
        }
        with patch("privacyidea.api.validate.get_fido2_token_by_credential_id", return_value=token):
            with self.app.test_request_context("/validate/check", method="POST", data=dane,
                                               headers={"Origin": "https://amfa.test"}):
                res = self.app.full_dispatch_request()
        self.assertEqual(200, res.status_code, res.json)
        self.assertFalse(res.json["result"]["value"], res.json)
        self.assertEqual("Failcounter exceeded", res.json["detail"].get("message"), res.json)
        self.assertEqual([TOKEN_FAILCOUNT_EXCEEDED], res.json["detail"].get("token_state"), res.json)
        remove_token(self.SERIAL)
