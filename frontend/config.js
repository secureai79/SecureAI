/* Where the SecureAI API lives. Empty = same origin as this page (or http://127.0.0.1:8001 when developing locally).
   For a split deployment (static host + separate API) set it at build time:
   python scripts/build_frontend.py --api https://api.example.com
   The value below is the default production API used when the static site is served without a build step. */
window.SECUREAI_API_BASE = "https://secureai-za8b.onrender.com";
