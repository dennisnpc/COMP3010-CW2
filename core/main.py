import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import auth
from .frameworks import seed_all_frameworks, FRAMEWORK_NAMES
from engine import check_model_available
from .store import init_db
from .routers import upload, chat, report, engagements

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Fortis — AI Cybersecurity Advisor", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8757", "http://localhost:8757"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(engagements.router)
app.include_router(upload.router)
app.include_router(chat.router)
app.include_router(report.router)

_PUBLIC_PATHS = frozenset({
    "/",
    "/health",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/me",
})


def _extract_token(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return (request.cookies.get(auth.SESSION_COOKIE_NAME) or "").strip()


def _required_permission(method: str, path: str) -> str:
    if path.startswith("/api/audit"):
        return "view_audit_logs"
    if path.startswith("/api/auth/users"):
        return "manage_users"
    if method == "POST" and path.startswith("/api/model/"):
        return "manage_models"
    if path == "/api/soc/kev/refresh":
        return "refresh_kev"
    if path == "/api/soc/triage":
        return "soc_triage"
    if path.startswith("/api/soc/iocs/"):
        return "export_iocs"
    if method == "POST" and (path.startswith("/report/") or path.startswith("/api/report/")):
        return "generate_report"
    if method == "DELETE" and path.startswith("/engagements/") and not path.startswith("/engagements/active/"):
        return "delete_engagement"
    if method == "PATCH" and path.startswith("/engagements/"):
        return "close_engagement"
    if method == "DELETE" and path.startswith("/chat/history/"):
        return "clear_chat"
    if method == "POST" and path.startswith("/upload"):
        return "upload_evidence"
    if method == "POST" and (path.startswith("/chat") or path == "/api/command"):
        return "chat"
    if method == "POST" and path == "/engagements":
        return "create_engagement"
    return "view_engagements"


@app.middleware("http")
async def rbac_and_audit_middleware(request: Request, call_next):
    """Enforce session login, role permissions, and activity audit logging."""
    if not auth.is_auth_enabled():
        return await call_next(request)

    path = request.url.path
    if request.method == "OPTIONS" or path in _PUBLIC_PATHS or path.startswith("/ui/"):
        return await call_next(request)

    session = auth.get_session(_extract_token(request))
    if not session:
        auth.log_audit_event("anonymous", "none", "unauthenticated_access", f"{request.method} {path}", "deny")
        return JSONResponse({"detail": "Authentication required. Please sign in."}, status_code=401)

    perm = _required_permission(request.method, path)
    if not auth.has_permission(session["role"], perm):
        auth.log_audit_event(
            session["username"],
            session["role"],
            "access_denied",
            f"{request.method} {path}",
            "deny",
            f"Missing permission: {perm}",
        )
        return JSONResponse(
            {"detail": f"Forbidden: role '{session['role']}' lacks '{perm}' permission."},
            status_code=403,
        )

    response = await call_next(request)
    if (
        request.method in ("POST", "PUT", "PATCH", "DELETE")
        or path.startswith("/api/soc/iocs/")
        or path.startswith("/api/audit")
    ):
        auth.log_audit_event(
            session["username"],
            session["role"],
            perm,
            f"{request.method} {path}",
            "allow" if response.status_code < 400 else "error",
            f"HTTP {response.status_code}",
        )
    return response


@app.on_event("startup")
async def startup():
    logger.info("Initializing client/engagement database")
    init_db()
    auth.init_auth_db()
    logger.info("Seeding framework reference corpus: %s", FRAMEWORK_NAMES)
    seed_all_frameworks()
    warning = await check_model_available()
    if warning:
        logger.warning(warning)


@app.get("/health")
async def health():
    model_warning = await check_model_available()
    return {
        "status": "ok" if not model_warning else "degraded",
        "detail": model_warning,
        "frameworks_loaded": FRAMEWORK_NAMES,
    }
