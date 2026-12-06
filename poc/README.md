# PoC — Mem0 missing object-level authorization

Everything here was executed against a **local self-hosted** `mem0` instance.
No production instance, no third-party data.

## What the harness does

`run_server.py` boots the **real** `server/main.py` under uvicorn and the **real**
`mem0.memory.main.Memory` code path. Only three external dependencies are replaced by
in-process fakes:

| real | replaced by |
|---|---|
| LLM provider | deterministic stub |
| embedding model | deterministic stub vector |
| vector store | in-memory store that **records every call** |

Because the fake vector store logs every `get / update / delete / insert / search` it
receives to `/tmp/r3_store_calls.jsonl`, the test can prove what the **library layer**
actually did, not merely what the HTTP response said. That is how the "no ownership check
at either layer" claim is backed.

Two real principals are seeded directly into the app DB (`models.User` + `models.APIKey`
are the real auth path, since OSS `/auth/register` only allows the first user):

```
alice  role=user   key m0sk_alice_...
bob    role=user   key m0sk_bob_...
```

## Replay

```bash
# 1. dependencies (server + core library are the shipped code under audit)
pip install fastapi uvicorn sqlalchemy passlib python-jose 2>/dev/null || true

# 2. start the harness (listens on 127.0.0.1:8899)
python3 run_server.py &

# 3. run all experiments + controls
python3 exploit.py

# 4. inspect what the library layer actually received
cat /tmp/r3_store_calls.jsonl
```

`exploit.py` covers, in order:

1. baseline `GET` own memory (200)
2. **cross-principal `GET`** by another scope's memory id (200)
3. **cross-principal `PUT`** text (200 + persisted)
4. **cross-principal provenance forgery** via `metadata` (200; `role`/`attributed_to` rewritten, victim's `user_id` unchanged)
5. **cross-principal `DELETE`** (200; subsequent `GET` → null)
6. control: `GET /memories` as non-admin → **403** (proves the server *does* check the principal on the non-id route)

Read-side (round 2) and provenance-only (round 1) experiments are preserved as transcripts
rather than scripts, because their harnesses are supersets of this one:

```
transcripts/r2-scope-overwrite-http.txt   POST /search {"user_id":"attacker","AND":[{"user_id":"victim"}]}
transcripts/r2-scope-overwrite-unit.txt   same at library level, recording the store call
transcripts/r1-provenance-http.txt        PUT metadata {"attributed_to":"user"} on assistant-role row
transcripts/r1-provenance-lib.txt         Memory.update(...) with metadata only
transcripts/r3-cross-principal.txt         per-step transcript of the write-side run
transcripts/r3-idor-lib.txt               direct library calls on another scope's row
```

## Expected result

```
[1] GET  own memory                       -> 200
[2] GET  other scope's memory             -> 200   <-- no ownership check
[3] PUT  other scope's memory (text)      -> 200   <-- no ownership check
[4] PUT  other scope's memory (metadata)  -> 200   <-- provenance rewritten cross-scope
[5] DEL  other scope's memory             -> 200   <-- row gone
[6] GET  /memories (non-admin)            -> 403   <-- control: principal IS checked here
```

## Notes / limits

- Memory ids are exposed to clients by normal operation (search results, list responses,
  dashboard state, logs), so obtaining one is materially easier than guessing a `user_id`.
- The read-side AND overwrite accepts **string replacement only**; comparison operands
  (`{"user_id":{"ne":"..."}}`) crash in `process_telemetry_filters` before reaching the
  store. This is recorded in the report as a limit of the primitive, not as a separate bug.
- `GET /memories/{id}` and `DELETE /memories/{id}` share the same missing check as `PUT`;
  the script demonstrates all three.
