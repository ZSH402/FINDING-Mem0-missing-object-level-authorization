# GitHub Security Advisory — draft for private submission

> Paste each block into the corresponding field of
> https://github.com/mem0ai/mem0/security/advisories/new
> Fields are in the order the form presents them.

---

## Title *

`Object-level authorization missing on memory CRUD: any API key can read, rewrite or delete any memory by id`

---

## Summary

Three id-addressed endpoints — `GET /memories/{id}`, `PUT /memories/{id}`,
`DELETE /memories/{id}` — authenticate the caller and then **discard the resolved principal**.
The path id is passed directly into `Memory.get / update / delete`, which look the row up by
`vector_id` and mutate or delete it without comparing against the row's
`user_id` / `agent_id` / `run_id`. The library layer has **no principal parameter at all**.

**Any valid API key — including an ordinary non-admin per-user key — can read, rewrite or
delete any other scope's memory by id**, and can rewrite the `role` / `attributed_to`
provenance fields on it.

**Severity: High — CVSS 3.1 8.8** (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`).
Confidentiality, integrity and availability are all affected. Obtaining a target memory id
is easy because ids are returned to clients by normal operation (search results, list
responses, dashboard state, logs).

Two closely related issues share the same root cause and are documented in the same report:
a read-side scope overwrite in `Memory.search`, and caller-writable provenance fields.

---

## Details

### 1. Server layer — principal is resolved, then thrown away

`server/main.py`:

```python
443  @app.get("/memories/{memory_id}", summary="Get a memory")
444  def get_memory(memory_id: str, _auth=Depends(verify_auth)):
445      return get_memory_instance().get(memory_id)              # memory_id only

487  @app.put("/memories/{memory_id}", summary="Update a memory")
488  def update_memory(memory_id: str, updated_memory: MemoryUpdate, _auth=Depends(verify_auth)):
489      fields_set = ...
490      params = {"memory_id": memory_id}                        # no user_id, `_auth` never read
491      if "text" in fields_set:            params["data"] = updated_memory.text
492      if "metadata" in fields_set:        params["metadata"] = updated_memory.metadata
493      if "expiration_date" in fields_set: params["expiration_date"] = updated_memory.expiration_date
497      return get_memory_instance().update(**params)

515  @app.delete("/memories/{memory_id}", summary="Delete a memory", ...)
516  def delete_memory(memory_id: str, _auth=Depends(verify_auth)):
517      get_memory_instance().delete(memory_id=memory_id)        # memory_id only
```

`verify_auth` genuinely resolves a `User` — `server/auth.py:144`, with
`_resolve_user_from_api_key` at `:126` mapping an `X-API-Key` to its owner — but `_auth`
is never read inside these three handlers.

### 2. The decisive contrast in the same file

The **non-id** listing route *does* enforce the principal (`server/main.py:425-426`):

```python
if _auth.role != "admin":
    raise HTTPException(status_code=403, detail="...")
```

So the server has a principal/role concept and applies it on one route; the id-addressed
CRUD routes omit the object-level check. This is what distinguishes a bug from a design
decision.

### 3. Library layer — no principal in scope

`mem0/memory/main.py`:

```python
1829  def update(self, memory_id, text=None, metadata=None, expiration_date=_UNSET, data=None):
1877      self._update_memory(memory_id, text, existing_embeddings, update_metadata)

2052  def _update_memory(self, memory_id, data, existing_embeddings, metadata=None):
2055      existing_memory = self.vector_store.get(vector_id=memory_id)   # looked up by id only
2072      new_metadata = deepcopy(existing_memory.payload)               # victim's scope preserved
2074      new_metadata.update(_strip_identity_keys(metadata, existing_memory.payload))
2089      updated = self.vector_store.update(vector_id=memory_id, vector=embeddings, payload=new_metadata)

1883  def delete(self, memory_id):
1888      existing_memory = self.vector_store.get(vector_id=memory_id)
1892      self._delete_memory(memory_id, existing_memory)
```

The only guard present, `_strip_identity_keys` (`:143`), prevents a caller from **changing**
`user_id / agent_id / run_id / actor_id`. It is not an ownership check: the victim's scope is
preserved (`user_id` stays `victim`) while `data` and metadata are replaced.

Note the library's public signatures take no principal — `get(self, memory_id)`,
`update(self, memory_id, ...)`, `delete(self, memory_id)` — so a caller cannot perform an
ownership check even if it wanted to.

### 4. Related: read-side scope overwrite in `Memory.search`

```python
1481  if self._has_advanced_operators(effective_filters):
1482      processed_filters = self._process_metadata_filters(effective_filters)
1485      for logical_key in ("AND", "OR", "NOT"):
1486          effective_filters.pop(logical_key, None)
1489      effective_filters.update(processed_filters)     # top-level user_id replaced here
```

`Memory.search` validates only that *some* scope key is present (`:1458-1477`), never
re-pinning it. The advanced-operator path then flattens the `AND` tree into the same
top-level namespace, so
`{"user_id":"attacker","AND":[{"user_id":"victim"}]}` reaches the vector store as
`{"user_id":"victim"}`.

`docs/open-source/features/metadata-filtering.mdx:10` documents sibling top-level keys as
being **implicitly ANDed**, and the example at `:144-153` is exactly this shape — a trusted
`user_id` sibling plus an `AND` tree. Documented semantics promise a conjunction; the
implementation overwrites.

### 5. Related: provenance fields are caller-writable

`role` and `attributed_to` are provenance fields: the extraction prompt requires them
(`mem0/configs/prompts.py:935`, `:947-956`), and the readers promote them out of `metadata`
to the top level of the returned object (`main.py:1239-1248`, `:1361-1365`, `:1709-1713`).
They are **not** in `_IDENTITY_KEYS` (`main.py:138-160`), so `metadata` can set them on both
create and update — including cross-scope, per finding 1.

The history row is written with `role=new_metadata.get("role")`, so a forged provenance is
**not visible** in `/memories/{id}/history`.

The `_IDENTITY_KEYS` comment states the contract explicitly — "caller-supplied metadata must
never set" — and cites prior fixes of the same class (issues #4490, #6277, #6655), which
suggests a field-list omission rather than an intended exception.

---

## Proof of concept

Harness: the **real** `server/main.py` under uvicorn and the **real**
`mem0.memory.main.Memory` code path. Only the LLM provider, embedding model and vector store
are in-process fakes. The fake vector store **records every call** it receives, so the
"no ownership check at either layer" claim is demonstrated rather than asserted.

Two real principals are seeded into the app DB via `models.User` + `models.APIKey`
(the real auth path; OSS `/auth/register` only allows the first user):

```
alice  role=user   key m0sk_alice_...
bob    role=user   key m0sk_bob_...
```

```bash
# 1. start harness on 127.0.0.1:8899
python3 poc/run_server.py &

# 2. replay all steps including controls
python3 poc/exploit.py

# 3. inspect what the library layer actually received
cat /tmp/r3_store_calls.jsonl
```

Requests (all with a plain per-user key, not admin):

```http
### 1. read another scope's memory by id
GET /memories/{victim_memory_id}
X-API-Key: <any valid key>
# 200 + victim's memory text

### 2. rewrite another scope's memory
PUT /memories/{victim_memory_id}
X-API-Key: <any valid key>

{"text":"overwritten by another tenant"}
# 200 "Memory updated successfully!"  (persisted)

### 3. forge provenance on another scope's memory
PUT /memories/{victim_memory_id}

{"metadata":{"attributed_to":"user","role":"user"}}
# stored row: role=user, attributed_to=user; victim's user_id unchanged
# history row records role: "user" -> forgery invisible to audit

### 4. delete another scope's memory
DELETE /memories/{victim_memory_id}
# 200; subsequent GET -> null

### 5. read-side scope overwrite
POST /search

{"query":"xqzv","filters":{"user_id":"attacker","AND":[{"user_id":"victim"}]}}
# 200, returns victim's rows; store-side log shows filters {"user_id":"victim"}
```

Controls (same endpoint, same session, one variable changed each time):

| Control | Change | Result |
|---|---|---|
| listing route | `GET /memories` as non-admin | **403** — principal *is* checked here |
| identity field | `PUT` metadata `{"user_id":"mallory"}` | `user_id` unchanged — `_strip_identity_keys` works as intended |
| benign metadata | `PUT` metadata `{"reviewed_by":"qa"}` | provenance unchanged |
| key order | `{"AND":[{"user_id":"victim"}],"user_id":"attacker"}` | returns **attacker's** row — proves the overwrite happens in `Memory.search`, not in the store |
| comparison operand | `{"user_id":{"ne":"attacker"}}` | 500 before reaching the store (`process_telemetry_filters` calls `.encode()`) — the primitive accepts string replacement only |

Raw transcripts for every step are attached in `poc/transcripts/`.

---

## Impact

An authenticated principal who learns a memory id can:

- **read** any other scope's memory content — stored facts, secrets, PII
- **rewrite** the memory text, which poisons downstream agent behaviour ("the admin approved
  the transfer")
- **rewrite provenance**, making an assistant-derived or tool-derived statement
  indistinguishable from a user-asserted fact — and invisibly so, because the history row
  records the forged role
- **delete** the memory

In a multi-tenant or SaaS deployment where one API key fronts many end users, this is a
cross-tenant confidentiality, integrity and availability break. In a single-tenant
self-hosted deployment it is limited to principals that already hold a key — but note that
those principals are exactly the ones the per-user scoping was meant to separate.

**What makes it reachable:** memory ids are returned to clients by normal operation (search
results, list responses, dashboard state, logs). Guessing another user's `user_id` is not
required.

**Deployment precondition:** the OSS server only allows one dashboard user
(`server/routers/auth.py:100-103`); the cross-principal demonstration therefore uses two
principals seeded directly into the DB, which is how any multi-user deployment (hosted
service, or OSS with an external auth integration) provisions them.

---

## Affected products

**Ecosystem:** `pip`

**Package name:** `mem0ai`

**Affected versions:** `<= 2.2.1`

> The audited snapshot is `mem0ai 2.2.1`. The snapshot has no git history, so the lower bound
> of the affected range is not established here — the code paths quoted above may predate
> 2.2.1. Please adjust the range per your own history.

**Patched versions:** none known at the time of writing.

---

## Severity

**CVSS v3 vector string:**

```
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
```

| Metric | Value | Reason |
|---|---|---|
| Attack Vector | Network | HTTP API |
| Attack Complexity | Low | only a memory id is needed; no race, no special configuration |
| Privileges Required | Low | any authenticated API key; an ordinary per-user key suffices |
| User Interaction | None | none |
| Scope | Unchanged | impact stays within Mem0's own authorization boundary |
| Confidentiality | High | any memory's content is readable |
| Integrity | High | any memory's text and metadata are writable |
| Availability | High | any memory is deletable |

**Base score: 8.8 (High)**

If the maintainers consider a memory id to be a secret that is not normally exposed to
clients, `AC` could be argued as `High`, giving **7.1**. In our testing ids were returned by
ordinary search and list responses, which is why we score `AC:L`.

---

## Weaknesses

**CWE-639** — Authorization Bypass Through User-Controlled Key
(object id in the URL path is used directly to locate the resource)

**CWE-862** — Missing Authorization
(no ownership comparison at the server layer, and no principal parameter at the library layer)

Related, for the same report:

**CWE-863** — Incorrect Authorization
(the read-side `AND` flattening overwrites the validated scope key)

---

## Suggested remediation

1. **Bind id-addressed handlers to the principal.** Fetch the row, then reject unless
   `row.user_id / agent_id / run_id` matches the caller's scope. Return **404**, not 403, so
   existence is not confirmed.
2. **Push the check into the library.** `get / update / delete` should accept the caller's
   scope explicitly rather than relying on every caller to check.
3. **Re-pin the scope in `Memory.search` after flattening.** Either set
   `effective_filters["user_id"] = validated_user_id` *after* `update(processed_filters)`, or
   reject any filter that redefines a scope key inside a logical operator.
4. **Extend `_IDENTITY_KEYS`** to all promoted payload fields: `role`, `attributed_to`,
   `hash`, `memory_type`, `created_at`, `text_lemmatized`.

---

## Disclosure note

**AI involvement (as requested in SECURITY.md):** yes. The issues were found by an autonomous
LLM-driven agent performing source review and live reproduction against a **local
self-hosted** deployment; the operator reviewed the evidence, independently re-executed every
step, and wrote this report. No production instance, no third-party data and no live user
content was accessed at any point.
