# PoS Connect 0.1.2 — jedna wtyczka dla każdego agenta

**Jerzy Skiba · neonai.shop** · Proof-of-Silence™

PoS Connect to wtyczka-klient, która stawia narzędzie agenta AI za bramką
Proof-of-Silence. Jeden rdzeń, cienkie adaptery:

| Gdzie działa agent | Jak podłączyć |
|---|---|
| Dowolna funkcja Python | `@pos_guard(client, "send_email")` |
| LangChain | `pos_connect.adapters.langchain.guard_tools(tools, client)` |
| CrewAI | `pos_connect.adapters.crewai.guard_tools(tools, client)` |
| OpenAI Agents SDK | `pos_connect.adapters.openai_agents.guard_tools(tools, client)` |
| Każdy klient MCP (Claude, Cursor, …) | `pos-mcp-proxy --gate URL -- <komenda serwera MCP>` |

Wtyczka rozmawia z bramką wyłącznie przez HTTP (`CONTRACT.md`). **Silnika nie
ma w tym repozytorium.** Sama wtyczka nie jest bramką Proof-of-Silence,
niczego nie podpisuje i sama z siebie nie daje zgody na działanie. Żeby
mieć podpisany rekord decyzji, potrzebna jest płatna bramka Proof-of-Silence
z [neonai.shop](https://neonai.shop). Narzędzia owinięte wtyczką przy braku
bramki kończą się blokadą (fail-closed). `testgate.py` to tylko lokalna
atrapa do testów — to nie jest Proof-of-Silence i nie wolno jej używać jako
bramki produkcyjnej.

This software was adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet.

Licencja tej wtyczki: Apache License 2.0 (zob. `LICENSE` i `NOTICE`).
Silnik i bramka Proof-of-Silence nie wchodzą w skład tego repozytorium
i nie są objęte Apache-2.0.

## Szybki start

```python
from pos_connect import GateClient, evidence_hash, pos_guard

client = GateClient("https://gate.example.com", agent="sales-agent")  # token: zmienna POS_GATE_TOKEN

@pos_guard(client, "send_email", evidence=lambda p: [evidence_hash(ticket_text)])
def send_email(to: str, body: str): ...
```

Tylko `ACT_NOW` uruchamia narzędzie. `WAIT`, `SILENCE`, `REJECT`, przekroczony czas, błędy
i każda zniekształcona lub niezgodna odpowiedź bramki blokują je (fail-closed). Adaptery
zwracają modelowi krótki komunikat „BLOCKED” zamiast wykonać narzędzie.

MCP (np. konfiguracja Claude Desktop):

```json
{ "command": "pos-mcp-proxy",
  "args": ["--gate", "https://gate.example.com", "--agent", "desktop", "--", "npx", "twoj-serwer-mcp"] }
```

Dowody: prawdziwa bramka wymaga co najmniej jednego dowodu na każdą akcję (jako hash;
treść zostaje u Ciebie). Bez dowodu → `WAIT EVIDENCE_MISSING`. Grant zezwala dokładnie na
parametry, które wymienia.

## Zabezpieczenia

- Klucze wyglądające na sekrety (`token`, `password`, `api_key`, …) są ukrywane na każdym poziomie zagnieżdżenia przed wysłaniem.
- `request_id` i przeliczony `params_hash` muszą się zgadzać; zgoda bez `record_hash` jest odrzucana.
- Wymagane HTTPS (zwykłe HTTP tylko dla localhost).
- Proxy MCP nie przepuszcza: zduplikowanych kluczy JSON, zamaskowanych nazw metod,
  wywołań narzędzi w paczkach (batch) ani `tools/call` jako powiadomień.

## Ograniczenia (uczciwie)

- Klient nie weryfikuje podpisów — rekordy bramki sprawdzasz weryfikatorem offline PoS.
- Sekrety ukryte w zwykłym tekście (np. treść maila) nie są wykrywane.
- `testgate.py` to tylko atrapa do testów. **To nie jest** Proof-of-Silence i niczego nie podpisuje.
- Proxy MCP nie wysyła jeszcze dowodów, więc z prawdziwą bramką 1.1.2 wywołania kończą się `WAIT`.
- Twoja bramka musi mówić `pos-connect/1`; jeśli obecne `/v1/gate` jest inne — dodaj cienki
  adapter przed bramką (tego adaptera nie ma w tym repozytorium).

Samo użycie tej wtyczki nie sprawia, że system spełnia jakiekolwiek prawo.


## Przykłady

Krótkie skrypty w `examples/`:

- `01_pos_guard.py` — dekorator `@pos_guard`
- `02_gate_client.py` — `GateClient` i obsługa fail-closed
- `03_langchain.py` — adapter LangChain (`pip install "pos-connect[langchain]"`)
- `04_crewai.py` — adapter CrewAI (`pip install "pos-connect[crewai]"`)
- `05_openai_agents.py` — adapter OpenAI Agents SDK (`pip install "pos-connect[openai-agents]"`)
- `06_mcp_proxy.py` — proxy MCP (`pos-mcp-proxy`)
- `07_testgate_local.py` — lokalne demo z atrapą testową (to NIE jest bramka Proof-of-Silence)

Żeby mieć podpisany rekord decyzji, potrzebna jest płatna bramka Proof-of-Silence
z neonai.shop. Pierwsze sześć przykładów używa `POS_GATE_URL`.
`07_testgate_local.py` działa na 127.0.0.1 bez prawdziwej bramki i jest tylko atrapą.

Testy: `pip install -e ".[dev]" && pytest` uruchamia testy rdzenia i MCP
(biblioteka standardowa plus pytest). Testy adapterów wymagają dodatków
`langchain`, `crewai` i `openai-agents`; bez nich są pomijane.
