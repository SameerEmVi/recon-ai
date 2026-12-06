#!/usr/bin/env bash
# Recon-AI container entrypoint.
#
# If a database is configured, make sure the schema exists before anything runs
# (init_db = SQLModel.metadata.create_all; idempotent — harmless if tables are
# already there). This is what the CLI/controller do on a fresh environment. For
# evolving an existing schema, run `alembic upgrade head` instead.
#
# Then exec whatever command was passed (default: the web API). This keeps PID 1
# as the real process so Ctrl-C / `docker stop` signal it directly.
set -euo pipefail

if [ -n "${RECON_AI_DB_URL:-}" ]; then
  echo "[entrypoint] ensuring DB schema at ${RECON_AI_DB_URL%%://*}://… "
  for attempt in $(seq 1 30); do
    if python - <<'PY'
import asyncio, os
from database.session import make_engine, init_db
async def main():
    engine = make_engine(os.environ["RECON_AI_DB_URL"])
    try:
        await init_db(engine)
    finally:
        await engine.dispose()
asyncio.run(main())
PY
    then
      echo "[entrypoint] DB schema ready."
      break
    fi
    echo "[entrypoint] DB not ready (attempt ${attempt}/30); retrying in 2s…"
    sleep 2
  done
fi

exec "$@"
