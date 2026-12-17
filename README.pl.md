# PoS Connect 0.1.9

<!-- mcp-name: io.github.Jerryolo/pos-connect -->

**PoS Connect to wtyczka kliencka, która pyta bramkę Proof-of-Silence, zanim narzędzie się wykona; bramka (prywatny silnik) prowadzi podpisany, łańcuchowany hashami zapis każdej decyzji.**
PoS oznacza **Proof-of-Silence** (nie „Point of Sale”). Sama wtyczka niczego nie podpisuje ani nie weryfikuje podpisów; tylko pyta bramkę i egzekwuje odpowiedź.
Narzędzie (płatność, e-mail, zmiana w systemie) owinięte PoS Connect działa tylko przy werdykcie `ACT_NOW`; każda inna odpowiedź, błąd lub przekroczenie czasu je blokuje.

> AI proposes. Humans approve. No Proof, No Action.

Produkt: **PoS Connect**; pakiet i polecenie: **`pos-connect`** (`pip install pos-connect`, `import pos_connect`).
Pełna dokumentacja (wersja wiążąca): `README.md` (angielski). Autor: Jerzy Skiba · neonai.shop.

This software was adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet.
(Oprogramowanie testowane przez autora i sprawdzane przez inne modele AI; bez niezależnego, profesjonalnego audytu bezpieczeństwa.)

## Pierwsze uruchomienie: jedna decyzja w minutę (bez bramki)

```bash
pip install pos-connect==0.1.9
pos-connect-demo                      # albo: python -m pos_connect.demo
pos-connect-demo --copy-examples ./pos_examples   # przykłady są w paczce
```

`pos-connect-demo` uruchamia na kilka sekund **bramkę demo, nie Proof-of-Silence** (127.0.0.1) i pokazuje
jedną akcję `send_email`: `WAIT` (brak zgody człowieka), `ACT_NOW` (zgoda, narzędzie działa raz),
`REJECT` przy powtórce, `WAIT` przy podmianie adresata, `REJECT` dla polecenia z załącznika, `SILENCE`
po decyzji człowieka „nie działaj”. Zwykły klient odrzuca odpowiedzi demo (`GATE_IS_TEST_ONLY`).
Reguły demo są uproszczone, to nie reguły silnika; nic nie jest podpisane ani udowodnione.
Przykłady bez `POS_GATE_URL` używają tej samej bramki demo i wypisują to w banerze.

## Najważniejsze

- Jeden wspólny rdzeń; każdy adapter (LangChain, CrewAI, OpenAI Agents SDK, MCP) to cienka nakładka na niego.
- Silnik Proof-of-Silence nie jest częścią pakietu i nie jest open source. Podpisane zapisy decyzji daje licencjonowana bramka z neonai.shop.
- Werdykty: `ACT_NOW` (wykonaj), `WAIT` (brak zgody człowieka lub dowodu – nowe żądanie może przejść po ich dostarczeniu), `SILENCE` (zapisana decyzja „nie działać”: agent porzuca żądanie, nie ponawia i nie eskaluje), `REJECT` (odmowa). Tylko `ACT_NOW` uruchamia narzędzie. Kiedy bramka zwraca SILENCE, określa polityka bramki, nie kontrakt `pos-connect/1`.
- **Znane ograniczenia 0.1.8 (jak 0.1.7rc3):** proxy MCP nigdy nie tworzy dowodów (bez `--evidence-file` wywołania MCP z prawdziwą bramką kończą się `WAIT`; dowody podane przez wywołującego mają etykietę `caller-supplied`); silnik 1.1.2 nie ma własnego interfejsu HTTP – przetestowano z silnikiem 1.1.2 r2 przez lokalny harness testowy, nie interfejs produkcyjny; silnik porównuje limity grantu równością Pythona (`True == 1`) i traktuje listę w grancie jako zbiór dozwolonych wartości – stąd `ActionSpec` (ścisłe typy, `exact=`), `engine_profile="pos-1.1.2"` i zastrzeżone nazwy `signature`/`record_hash`/`cosignatures`; granty muszą obejmować wszystkie argumenty; brak grantu = `REJECT`; receiver metody wiązany tylko typem, nie stanem.
- Bramka nie odpowiada / przekroczenie czasu (domyślnie 10 s) → lokalny `REJECT` (`GATE_UNREACHABLE`), narzędzie się nie wykonuje, agent dostaje komunikat „BLOCKED by Proof-of-Silence…” z poleceniem: nie ponawiaj automatycznie, czekaj na człowieka.
- Ponawianie: `WAIT` → tylko po dostarczeniu brakującej zgody lub dowodu; `SILENCE` i `REJECT` → bez ponawiania.
- `origin` ustawia programista (`origin=`, `--origin`); wtyczka go nie wykrywa; domyślnie `"model"`.
- `evidence_hash` (`from pos_connect import evidence_hash`) zwraca `"sha256:"` + SHA-256 treści (tekst kodowany w UTF-8); wysyłany jest tylko skrót.
- Proxy MCP działa dziś od końca do końca tylko z bramką testową; z prawdziwą bramką kończy się `WAIT` (brak dowodów).
- Wartości kluczy-sekretów (`password`, `token`, `api_key`, … – dopasowanie całych segmentów nazwy) nie opuszczają procesu; wysyłany jest skrót `[REDACTED:sha256:…]` lub z kluczem lokalnym `[REDACTED:hmac-sha256:…]`. `max_tokens`, `session_id` przechodzą normalnie. **Na produkcji ustaw `POS_CONNECT_REDACT_KEY`; domyślny zwykły hash jest tylko do testów i sekretów o wysokiej entropii; redakcja to nie szyfrowanie.**
- HTTP tylko dla 127.0.0.1, ::1 i localhost; inne adresy wymagają HTTPS (wyjątek tylko do testów: `POS_CONNECT_ALLOW_INSECURE_HTTP=1`). Przekierowania bramki nie są wykonywane (token nie wycieka).
- Argumenty: domyślnie tylko typy JSON (None, bool, int, skończony float, str, list, tuple, dict z kluczami str), teksty i klucze w NFC; inne typy, kolizje kluczy po NFC, NaN/Infinity, błędny Unicode → blokada lokalna (`PARAMS_*`), narzędzie się nie wykonuje. Narzędzie dostaje dokładnie tę samą sprawdzoną kopię, o którą pytano bramkę.
- Narzędzie dostaje wartość odtworzoną z kanonicznego JSON, który jest haszowany (tuple → list). Nieudana kopia zawsze blokuje.
- Wykrywanie sekretów po nazwie klucza to heurystyka; w produkcji podaj jawny schemat. `not_secret_keys` wyłącza nadmiarowe dopasowania (np. `token_budget`).
- Odpowiedź bramki z powtórzonym kluczem → REJECT; `test_only` musi być typu bool (`null` → REJECT).
- URL bramki: bez danych logowania, zapytania, fragmentu i spacji; zmienne proxy ze środowiska są domyślnie ignorowane (`POS_CONNECT_USE_ENV_PROXY=1`, aby włączyć). Wszystkie flagi `POS_CONNECT_*` działają tylko przy wartości dokładnie `1`.
- `record_hash` musi mieć postać `sha256:` + 64 małe znaki szesnastkowe. Jawny schemat sekretów: `secret_keys`, `secret_paths`; `redaction="hmac"` wymaga klucza.
- Proxy MCP: jedno polecenie `pos-connect`. `pos-mcp-proxy` to przestarzały alias: zostaje w 0.1.x, planowane usunięcie w 0.2.0.
- Niezgodna wersja kontraktu w odpowiedzi bramki → `REJECT`, nigdy samo ostrzeżenie.
- `pos_connect.testgate` jest TYLKO DO TESTÓW: wymaga `POS_CONNECT_ALLOW_TESTGATE=1`, publiczny klucz testowy, ważność 60 s, brak ochrony przed powtórzeniem.
- Nie chroni: bezpośrednich wywołań nieopakowanych funkcji, narzędzi bez owinięcia, przejętego hosta, samej bramki.

Zgodność: PoS Connect 0.1.9 (kod 0.1.8 + sprawdzanie limitu kwoty i echa żądania po stronie klienta) — poprzednio 0.1.8 (kod 0.1.7rc3 + poprawki pierwszego uruchomienia) ↔ kontrakt `pos-connect/1` ↔ silnik PoS 1.1.2. Brak pola `contract` jest domyślnie akceptowany (odpowiedź silnika 1.1.2 go nie zawiera – celowy wyjątek zgodności wstecznej; tryb strict odrzuca).
Prawdziwa bramka: hostujesz ją sam (silnik PoS 1.1.2, licencja Standard lub Commercial z neonai.shop, płatność jednorazowa, bez usługi hostowanej); weryfikator offline jest w pakiecie licencjonowanego silnika – bez licencji nie zweryfikujesz zapisów offline. Na produkcji, jeśli bramka wysyła `contract`, użyj `strict_contract=True` (lub `POS_CONNECT_STRICT_CONTRACT=1`).
Samo użycie wtyczki nie oznacza spełnienia żadnych przepisów.

Licencja wtyczki: Apache License 2.0. Silnik i bramka nie są objęte tą licencją.
