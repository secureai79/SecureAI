# Running this build

1. `.env` is NOT included (it holds secrets). Create it with `python scripts/init_env.py`, copy `.env.example`,
   or - if the old containers are still running - `sh scripts/recover_env.sh`.
2. Needed for AI triage: `GROQ_API_KEY`, `ENABLE_EXTERNAL_LLM_REFINEMENT=true`, `EXTERNAL_LLM_PRIVACY_ACK=true`,
   `GROQ_TRIAGE_MODEL=openai/gpt-oss-20b`, `LLM_TRIAGE_MAX_FINDINGS=15`
   (Groq retired llama-3.1-8b-instant / llama-3.3-70b-versatile; use AI_ASSIST_* models gpt-oss-20b / gpt-oss-120b).
3. `docker compose up -d --build`, then `docker compose ps` (app should be healthy) and `curl localhost:8001/health`.
4. Existing databases are migrated automatically (six new nullable llm_* columns on `findings`).
