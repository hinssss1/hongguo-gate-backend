"""Moonbase migrate command: create tables in the managed PostgreSQL.

Declared in moonbase.json ("migrate": "python migrate.py"); runs on every
deploy before the new version serves, possibly as a privileged DB user.
This is the ONLY place DDL runs -- the app runtime user has no CREATE
privilege and does DML only. Idempotent: prefers public.codes, falls back
to hongguo_gate.codes, grants DML to PUBLIC for the runtime user.
Also creates admin_sessions (durable admin login sessions, shared across
workers/restarts) next to codes.
"""
import pgstore

if __name__ == "__main__":
    codes, sessions = pgstore.init_db()
    print("hongguo-gate: %s ready, sessions=%s "
          "(search_path=public,hongguo_gate)" % (codes, sessions))
