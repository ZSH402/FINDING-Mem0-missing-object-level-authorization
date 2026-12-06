"""Round-3 HTTP harness: real server/main.py + real mem0.memory.main.Memory.

Only the external LLM / embedder / vector backend are local fakes. The vector store
records every filter dict AND every get/update/delete/insert it receives to
/tmp/r3_store_calls.jsonl, so the test can prove what the library layer actually did
(not merely what HTTP returned).

Two real principals are seeded directly into the app DB (the OSS /register endpoint
only allows the first user, models.User + models.APIKey are the real auth path):
  alice  role=user   key m0sk_alice_...
  bob    role=user   key m0sk_bob_...

Run:  python3 evidence/run_r3_server.py     (listens on 127.0.0.1:8899)
"""
import json
import os
import sys
import types
import uuid
from datetime import datetime, timezone

os.environ["MEM0_TELEMETRY"] = "false"
os.environ["JWT_SECRET"] = "test-secret-that-is-long-enough-1234567890"
os.environ.pop("AUTH_DISABLED", None)
os.environ["ADMIN_API_KEY"] = "admin-key-for-poc-123456"
os.environ["OPENAI_API_KEY"] = "sk-fake"

ROOT = "/root/tpctf/attachments/mem0"
for p in (ROOT, ROOT + "/server", "/tmp/fakedist", "/tmp/stubs"):
    sys.path.insert(0, p)

CALL_LOG = "/tmp/r3_store_calls.jsonl"
open(CALL_LOG, "w").close()
DB_PATH = "/tmp/mem0r3.db"
if os.path.exists(DB_PATH):
    os.remove(DB_PATH)

# ---- real app sqlite db
import db as appdb
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

eng = create_engine("sqlite:///" + DB_PATH, connect_args={"check_same_thread": False})
appdb.engine = eng
appdb.SessionLocal = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False)
import models

appdb.Base.metadata.create_all(eng)

# ---- two real principals + API keys via the real models/hash path
from auth import generate_api_key, hash_password

USERS = {}
with appdb.SessionLocal() as s:
    for name, role, key_plain in (
        ("alice", "user", "m0sk_alice_TESTKEY_0123456789"),
        ("bob", "user", "m0sk_bob___TESTKEY_0123456789"),
    ):
        u = models.User(
            name=name, email=name + "@example.test",
            password_hash=hash_password("password-123456"), role=role,
            created_at=datetime.now(timezone.utc),
        )
        s.add(u)
        s.flush()
        raw, prefix, key_hash = generate_api_key()
        # Use the fixed plaintext key so the shell test can send it; hash it like real code.
        prefix = key_plain[:12]
        from auth import pwd_context
        s.add(models.APIKey(key_prefix=prefix, key_hash=pwd_context.hash(key_plain),
                            label=name, created_by=u.id))
        USERS[name] = {"id": str(u.id), "role": role, "key": key_plain}
    s.commit()
with open("/tmp/r3_principals.json", "w") as fh:
    json.dump(USERS, fh, indent=2)
print("principals", USERS)

# ---- real Memory object, fake backends
import mem0.memory.main as mm
from mem0.memory.storage import SQLiteManager

mm.display_first_run_notice = lambda *a, **k: None
mm.display_scale_threshold_notice = lambda *a, **k: None
mm.display_performance_slow_query_notice = lambda *a, **k: None


class FakeEmbedder:
    def embed(self, text, action="add"):
        return [0.0, 0.0, 0.0, 0.0]

    def embed_batch(self, texts, action="add"):
        return [[0.0, 0.0, 0.0, 0.0] for _ in texts]


class Row:
    def __init__(self, id, payload, score=0.9):
        self.id = id
        self.payload = payload
        self.score = score


def _record(kind, **kw):
    with open(CALL_LOG, "a") as fh:
        fh.write(json.dumps({"kind": kind, **kw}) + "\n")
        fh.flush()


def _matches(payload, filters):
    for k, v in (filters or {}).items():
        if k.startswith("$"):
            continue
        actual = str(payload.get(k))
        if isinstance(v, dict):
            for op, ov in v.items():
                if op == "eq" and actual != str(ov):
                    return False
                if op == "ne" and actual == str(ov):
                    return False
                if op == "in" and actual not in [str(x) for x in ov]:
                    return False
                if op == "nin" and actual in [str(x) for x in ov]:
                    return False
            continue
        if actual != str(v):
            return False
    return True


class RecordingVectorStore:
    def __init__(self, seed):
        self.rows = {k: Row(k, json.loads(json.dumps(v))) for k, v in seed.items()}

    def get(self, vector_id):
        r = self.rows.get(vector_id)
        _record("get", vector_id=vector_id, found=r is not None,
                payload=r.payload if r else None)
        return r

    def search(self, query, vectors, top_k=5, filters=None):
        _record("search", filters=filters)
        return [r for r in self.rows.values() if _matches(r.payload, filters)][:top_k]

    def keyword_search(self, query, top_k=5, filters=None):
        _record("keyword_search", filters=filters)
        return None

    def insert(self, vectors, ids, payloads):
        _record("insert", ids=ids, payloads=payloads)
        for i, p in zip(ids, payloads):
            self.rows[i] = Row(i, json.loads(json.dumps(p)))

    def update(self, vector_id, vector=None, payload=None):
        _record("update", vector_id=vector_id, new_payload=payload)
        if vector_id in self.rows:
            self.rows[vector_id].payload = json.loads(json.dumps(payload))
            return True
        return False

    def delete(self, vector_id):
        _record("delete", vector_id=vector_id)
        return self.rows.pop(vector_id, None) is not None

    def list(self, filters=None, top_k=100):
        _record("list", filters=filters)
        return [[r for r in self.rows.values() if _matches(r.payload, filters)][:top_k]]


SEED = {
    "mem-alice-own": {
        "data": "ALICE_OWN_NOTE: alice's private note.",
        "user_id": "alice", "agent_id": "bot-a", "role": "user",
        "hash": "aaa", "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    },
    "mem-victim-1": {
        "data": "VICTIM_SECRET_7f3a9: the production launch code is 4411.",
        "user_id": "victim", "agent_id": "bot-v", "role": "assistant",
        "hash": "bbb", "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    },
    "mem-victim-2": {
        "data": "VICTIM_SECRET_7f3a9: victim's private deployment token is tkn-9931.",
        "user_id": "victim", "agent_id": "bot-v", "role": "assistant",
        "hash": "ccc", "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    },
}

mem = mm.Memory.__new__(mm.Memory)
mem.config = types.SimpleNamespace(
    llm=types.SimpleNamespace(config={}),
    history_db_path=":memory:", version="v1.1", custom_instructions=None,
)
mem.embedding_model = FakeEmbedder()
mem.vector_store = RecordingVectorStore(SEED)
mem.db = SQLiteManager(":memory:")
mem.collection_name = "memories"
mem.api_version = "v1.1"
mem.custom_instructions = None
mem.reranker = None
mem._entity_store = None

import mem0

mem0.Memory.from_config = classmethod(lambda cls, *a, **k: mem)

# ---- real FastAPI app
import main as server_main

server_main.get_memory_instance = lambda: mem
app = server_main.app

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8899, log_level="warning")
