"""Stan konta rozpoznany przez katalog w bieżącym żądaniu (AMFA).

Katalog potrafi rozpoznać, że poświadczenie jest poprawne, ale konto wymaga zmiany hasła, jest
wyłączone albo wygasłe (patrz `resolvers/LDAPIdResolver.py`, `DirectoryPasswordState`). Wtedy samo
„błędne poświadczenia" jest nieprawdą i użytkownik ma dostać zadanie zmiany poświadczeń.

Stan trzeba zapamiętać **na czas żądania**, a nie na obiekcie tokena: kontrola poświadczenia i budowanie
odpowiedzi w `lib/token/auth.py` pracują na świeżo pobieranych obiektach tokenów, więc adnotacja na
jednym z nich nie dochodzi do odpowiedzi (zgłoszenie #222). Trzymamy więc wpisy w `flask.g`, które żyje
dokładnie tyle, co żądanie `/validate/check`.

Zapis robi `lib/user.py` (jedno miejsce, w którym stan z katalogu jest podnoszony, niezależnie od tego,
kto sprawdza hasło), a odczytuje `lib/token/auth.py` przy budowaniu odpowiedzi.
"""

from __future__ import annotations

from flask import g, has_request_context

KLUCZ_W_ZADANIU = "amfa_stany_katalogu"

# Stany, ktore wolno pokazac uzytkownikowi: te, ktore wystepuja tylko po poprawnym hasle i mowia, ze
# konto wymaga dzialania (zmiana hasla, wygasle haslo, wygasle konto), oraz zablokowane i wylaczone.
# `user_not_found` nie jest ujawniany nigdy: to enumeracja kont.
#
# Dlaczego `account_expired` JEST ujawniane (decyzja wlasciciela 2026-10-25, zgloszenie #31):
# Windows rozroznia te stany natywnie — `STATUS_ACCOUNT_EXPIRED` (`0xC0000193`, „The user account has
# expired.”) to inny wynik niz `STATUS_PASSWORD_EXPIRED` (`0xC0000071`) i inny niz zwykle niepowodzenie,
# a ekran logowania mowi wprost, ze konto wygaslo. Katalog zwraca `701` dopiero po POPRAWNYM hasle
# (mapa kodow AD w `tests/test_amfa_krok3_stan_konta.py`), wiec klasa ryzyka jest ta sama, co przy
# ujawnianym od poczatku `password_expired`. Wczesniejsze uzasadnienie („dla uzytkownika nie rozni sie
# od zwyklego niepowodzenia”) bylo niezgodne z zachowaniem Windows.
#
#
# `directory_unavailable` (decyzja wlasciciela 2026-10-24): katalogu/DC nie udalo sie osiagnac, wiec
# hasla nie dalo sie w ogole sprawdzic. Stan nie jest oracle poprawnosci hasla — powstaje niezaleznie
# od tego, jakie haslo przyszlo — a bez niego zaufany klient (dostawca poswiadczen) nie ma z czego
# zbudowac komunikatu i pokazuje uzytkownikowi "zly kod jednorazowy", co jest nieprawda i prowadzi do
# powtarzanych prob oraz blokady konta w AD. Pole `password_change_required` idzie razem ze stanem,
# jak dla pozostalych stanow (kontrakt: fixture `validate-directory-unavailable.json` w
# `tests/windows/credential-provider/` produktu).
REVEALED_STATES = frozenset({
    "password_change_required",
    "password_expired",
    "account_expired",
    "account_locked",
    "account_disabled",
    "directory_unavailable",
})

# Stany, ktore DOWODZA, ze haslo bylo poprawne: katalog odmowil bindu nie dlatego, ze haslo jest zle,
# ale dlatego, ze konto wymaga dzialania (wymuszona zmiana hasla, haslo po terminie). AD zwraca 773/532
# dopiero po POPRAWNYM hasle (mapa kodow: `tests/test_amfa_krok3_stan_konta.py`).
#
# Dlaczego trzymamy to osobno od REVEALED_STATES: te stany nie koncza juz zadania zwykla odmowa. Haslo
# jest sprawdzone, wiec zadanie idzie dalej po drugi skladnik (kod), a flaga stanu jedzie w odpowiedzi.
# Wczesniej kazdy z nich konczyl sie odmowa, a dostawca poswiadczen musial sam rozstrzygac, czy odda
# Windowsowi probe logowania z haslem uzytkownika - i oddawal ja PRZED drugim skladnikiem. Zmierzone
# 2026-12-03 na stacji 10.0.0.8: `ntsStatus 0x0`, czyli sesja bez kodu (zgloszenie wlasciciela).
PASSWORD_VERIFIED_STATES = frozenset({
    "password_change_required",
    "password_expired",
})


def password_verified(state: str) -> bool:
    """Czy rozpoznany stan katalogu dowodzi, ze haslo bylo poprawne?"""
    return state in PASSWORD_VERIFIED_STATES


# Powody maszynowe nieudanego bindu katalogu (zgloszenie #1824). Rozdzielaja trzy fakty, ktore
# wczesniej mialy jedna odpowiedz: zle poswiadczenia (52e), rozpoznany stan konta (kody AD z mapy)
# i kod spoza mapy albo zmieniony format komunikatu. Bez rozroznienia zmieniony format komunikatu
# wygladal jak zle haslo, a diagnostyka konczyla sie na domysle.
INVALID_CREDENTIALS = "invalid_credentials"
UNKNOWN_DIRECTORY_STATE = "unknown_directory_state"


def states_to_reveal(states) -> list[str]:
    """Stany konta, ktore moga trafic do odpowiedzi - czesc wspolna z REVEALED_STATES."""
    return sorted({stan for stan in states if stan in REVEALED_STATES})


def directory_reply_keys(states) -> dict:
    """Pola odpowiedzi o stanie konta albo nic.

    Rozpoznane przez katalog stany trafiaja do odpowiedzi niezaleznie od klienta.
    Lista ogranicza sie do znanych stanow, bez "user_not_found".
    """
    do_ujawnienia = states_to_reveal(states)
    if not do_ujawnienia:
        return {}
    return {"password_change_required": True, "directory_password_state": do_ujawnienia}


def record_directory_states(states) -> None:
    """Zapisuje rozpoznane stany do rejestru zadania - niezaleznie od tego, czy je ujawniamy.

    Klasyfikacja ma zostac w rejestrze (audyt `validate/check`), bo to ona tlumaczy, dlaczego
    logowanie sie nie powiodlo. Do odpowiedzi idzie tylko wtedy, gdy wolno (patrz
    `directory_reply_keys`).
    """
    stany = sorted({stan for stan in states if stan})
    if not stany or not has_request_context():
        return
    obiekt_audytu = getattr(g, "audit_object", None)
    if obiekt_audytu is None:
        return
    obiekt_audytu.add_to_log({"action_detail": "directory_password_state: " + ", ".join(stany)},
                             add_with_comma=True)


def zapamietaj_stan_katalogu(stan: str, uzytkownik: str | None = None) -> None:
    """Dopisuje stan konta rozpoznany przez katalog do bieżącego żądania.

    Poza żądaniem (np. w skrypcie administracyjnym) nie ma gdzie tego trzymać i nie ma komu pokazać —
    wtedy nic nie robimy, żeby nie tworzyć stanu, który nigdy nie zostanie odczytany.
    """
    if not has_request_context():
        return
    wpisy = getattr(g, KLUCZ_W_ZADANIU, None)
    if wpisy is None:
        wpisy = []
        setattr(g, KLUCZ_W_ZADANIU, wpisy)
    wpisy.append({"stan": stan, "uzytkownik": uzytkownik})


def stany_katalogu_z_zadania() -> list[str]:
    """Zwraca stany katalogu rozpoznane w bieżącym żądaniu (bez powtórzeń, w kolejności rozpoznania)."""
    if not has_request_context():
        return []
    stany: list[str] = []
    for wpis in getattr(g, KLUCZ_W_ZADANIU, []) or []:
        stan = wpis.get("stan")
        if stan and stan not in stany:
            stany.append(stan)
    return stany


# Rejestr powodu nieudanego bindu trzymamy osobno od stanu konta: powod maszynowy (zle poswiadczenia
# 52e, nieznany kod, zmieniony format komunikatu) idzie do odpowiedzi i rejestru, ale nie jest stanem
# do pokazania na ekranie zmiany hasla (zgloszenie #1824).
KLUCZ_POWODOW_W_ZADANIU = "amfa_powody_bindu"


def zapamietaj_powod_bindu(powod: str, kod: str | None = None, uzytkownik: str | None = None) -> None:
    """Dopisuje powod nieudanego bindu katalogu do bieżącego żądania.

    Poza żądaniem nie ma gdzie tego trzymać — wtedy nic nie robimy, żeby nie tworzyć stanu, który
    nigdy nie zostanie odczytany.
    """
    if not powod or not has_request_context():
        return
    wpisy = getattr(g, KLUCZ_POWODOW_W_ZADANIU, None)
    if wpisy is None:
        wpisy = []
        setattr(g, KLUCZ_POWODOW_W_ZADANIU, wpisy)
    wpisy.append({"powod": powod, "kod": kod, "uzytkownik": uzytkownik})


def powody_bindu_z_zadania() -> list[dict]:
    """Zwraca powody nieudanych bindów rozpoznane w bieżącym żądaniu (w kolejności rozpoznania)."""
    if not has_request_context():
        return []
    return list(getattr(g, KLUCZ_POWODOW_W_ZADANIU, []) or [])


def zapomnij_powody_bindu(uzytkownik: str | None = None) -> None:
    """Usuwa powody bindu dla użytkownika (albo wszystkie), gdy katalog później przyjął poświadczenie.

    Kontrola poświadczenia może w jednym żądaniu pytać katalog więcej niż raz (najpierw całym
    „hasło+OTP", potem rozdzielonym hasłem). Udany bind unieważnia wcześniejszy powód — inaczej udane
    logowanie niosłoby powód nieudanego bindu (zgłoszenie #1824).
    """
    if not has_request_context():
        return
    wpisy = getattr(g, KLUCZ_POWODOW_W_ZADANIU, None)
    if not wpisy:
        return
    if uzytkownik is None:
        setattr(g, KLUCZ_POWODOW_W_ZADANIU, [])
        return
    setattr(g, KLUCZ_POWODOW_W_ZADANIU,
            [wpis for wpis in wpisy if wpis.get("uzytkownik") != uzytkownik])


def directory_bind_reply_keys(findings) -> dict:
    """Pola odpowiedzi z powodem maszynowym nieudanego bindu.

    Zwraca ``directory_bind_reason`` oraz ``directory_bind_code`` (o ile katalog podał kod).
    Bez rozpoznania nie dodaje nic — zwykła odmowa bez sygnału katalogu nie dostaje domyślnego powodu.

    Pierwszeństwo ma OSTATNI ROZPOZNANY STAN KONTY (np. ``password_change_required`` z kodu 773):
    kontrola poświadczenia pyta katalog więcej niż raz w jednej prośbie (najpierw całym „hasło+OTP",
    potem rozdzielonym hasłem dla tokenów), a stan rozpoznaje tylko próba całym hasłem. Późniejsze
    „złe poświadczenia" (52e) z próby rozdzielonym hasłem nie mogą więc nadpisać stanu, który katalog
    naprawdę orzekł — inaczej odpowiedź mówi „złe poświadczenia", gdy konto wymaga zmiany hasła,
    a klient buduje powierzchnię z pola stanu (zgłoszenie #1824). Gdy stanu nie było, zostaje
    ostatni powód (złe poświadczenia albo nieznany kod).
    """
    wpisy = [wpis for wpis in (findings or []) if wpis.get("powod")]
    if not wpisy:
        return {}
    rozpoznane = [wpis for wpis in wpisy
                  if wpis["powod"] not in (INVALID_CREDENTIALS, UNKNOWN_DIRECTORY_STATE)]
    ostatni = (rozpoznane or wpisy)[-1]
    pola = {"directory_bind_reason": ostatni["powod"]}
    if ostatni.get("kod"):
        pola["directory_bind_code"] = ostatni["kod"]
    return pola


def record_bind_reasons(findings) -> None:
    """Zapisuje powód nieudanego bindu do rejestru żądania (audyt ``/validate/check``)."""
    wpisy = [wpis for wpis in (findings or []) if wpis.get("powod")]
    if not wpisy or not has_request_context():
        return
    obiekt_audytu = getattr(g, "audit_object", None)
    if obiekt_audytu is None:
        return
    opis: list[str] = []
    for wpis in wpisy:
        tekst = wpis["powod"] + (f" (kod {wpis['kod']})" if wpis.get("kod") else "")
        if tekst not in opis:
            opis.append(tekst)
    obiekt_audytu.add_to_log({"action_detail": "directory_bind_reason: " + ", ".join(opis)},
                             add_with_comma=True)


# ---------------------------------------------------------------------------
# Stan tokena: fakt, ktory silnik nazywa w odpowiedzi (decyzja wlasciciela 2026-12-04).
#
# Uzytkownik, ktorego token ma przekroczony failcount, dostawal na ekranie logowania zwykle
# „Uwierzytelnianie nie powiodlo sie" i powtarzal probe - a kazda kolejna proba tylko utrwalala
# blokade. Fakt byl juz w odpowiedzi, ale wylacznie tekstem (`detail.message` = „Failcounter
# exceeded"); dostawca poswiadczen nie buduje powierzchni z tekstu silnika, bo te komunikaty sa
# gettextowe i zmieniaja sie z wydaniem (`tests/inwarianty/test_inwarianty_powierzchni.py`
# w repozytorium dostawcy). `token_state` jest tym samym faktem podanym maszynowo - obok
# `directory_password_state`, tym samym ksztaltem (lista nazw) i z ta sama zasada: do odpowiedzi
# idzie tylko to, co wolno pokazac.
#
# Blokada konta w katalogu (`account_locked`) to INNY fakt i inny komunikat kafla - nie mylic.
TOKEN_FAILCOUNT_EXCEEDED = "failcounter_exceeded"

# Stany tokena, ktore wolno ujawnic. Przekroczony failcount jest jedynym: mowi uzytkownikowi, ze
# kolejna proba nic nie da, i kieruje go do administratora. Fakt nie jest nowy (szedl juz do klienta
# w `detail.message`), wiec ujawnienie nie zwieksza wiedzy klienta o koncie.
REVEALED_TOKEN_STATES = frozenset({TOKEN_FAILCOUNT_EXCEEDED})

KLUCZ_STANOW_TOKENA_W_ZADANIU = "amfa_stany_tokena"


def zapamietaj_stan_tokena(stan: str) -> None:
    """Dopisuje stan tokena rozpoznany w bieżącym żądaniu.

    Poza żądaniem nie ma gdzie tego trzymać - wtedy nic nie robimy, żeby nie tworzyć stanu, który
    nigdy nie zostanie odczytany.
    """
    if not stan or not has_request_context():
        return
    wpisy = getattr(g, KLUCZ_STANOW_TOKENA_W_ZADANIU, None)
    if wpisy is None:
        wpisy = []
        setattr(g, KLUCZ_STANOW_TOKENA_W_ZADANIU, wpisy)
    wpisy.append(stan)


def stany_tokena_z_zadania() -> list[str]:
    """Zwraca stany tokena rozpoznane w bieżącym żądaniu (bez powtórzeń, w kolejności rozpoznania)."""
    if not has_request_context():
        return []
    stany: list[str] = []
    for stan in getattr(g, KLUCZ_STANOW_TOKENA_W_ZADANIU, []) or []:
        if stan and stan not in stany:
            stany.append(stan)
    return stany


def states_to_reveal_token(states) -> list[str]:
    """Stany tokena, które mogą trafić do odpowiedzi - część wspólna z `REVEALED_TOKEN_STATES`."""
    return sorted({stan for stan in states if stan in REVEALED_TOKEN_STATES})


def token_reply_keys(states) -> dict:
    """Pola odpowiedzi o stanie tokena albo nic.

    Ten sam kształt co `directory_reply_keys`: lista nazw pod kluczem `token_state`. Bez rozpoznanego
    stanu nic nie dodajemy - zwykła odmowa nie dostaje domyślnego stanu.
    """
    do_ujawnienia = states_to_reveal_token(states)
    if not do_ujawnienia:
        return {}
    return {"token_state": do_ujawnienia}


def record_token_states(states) -> None:
    """Zapisuje rozpoznane stany tokena do rejestru żądania (audyt ``/validate/check``).

    Klasyfikacja ma zostać w rejestrze niezależnie od tego, czy ją ujawniamy - to ona tłumaczy,
    dlaczego logowanie się nie powiodło.
    """
    stany = sorted({stan for stan in states if stan})
    if not stany or not has_request_context():
        return
    obiekt_audytu = getattr(g, "audit_object", None)
    if obiekt_audytu is None:
        return
    obiekt_audytu.add_to_log({"action_detail": "token_state: " + ", ".join(stany)},
                             add_with_comma=True)


# Powody zdarzenia, które mają nazwę stanu tokena pokazywaną użytkownikowi, oraz ta nazwa. Jedno
# miejsce wiążące słownik rejestru (`AuthEventReason`) z nazwą stanu idącą do odpowiedzi - inaczej
# odpowiedź i dziennik mogłyby się rozjechać. Ścieżka, która nie przechodzi przez `check_token_list`
# (odpowiedź FIDO2 z `credential_id`, odpowiedzi zmiany PIN-u), bierze stan właśnie stąd.
TOKEN_STATE_FOR_REASON = {
    "TOKEN_FAILCOUNT_EXCEEDED": TOKEN_FAILCOUNT_EXCEEDED,
}


def stan_tokena_dla_powodu(reason) -> str | None:
    """Nazwa stanu tokena dla powodu zdarzenia albo ``None``, gdy powód nie ma stanu do pokazania."""
    if reason is None:
        return None
    nazwa = TOKEN_STATE_FOR_REASON.get(str(reason))
    return nazwa if nazwa in REVEALED_TOKEN_STATES else None
