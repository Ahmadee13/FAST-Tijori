from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles

from app.admin.routes import router as admin_router
from app.auth.dependencies import csrf_check
from app.auth.routes import router as auth_router
from app.config import BASE_DIR
from app.documents.routes import router as documents_router
from app.web import render

app = FastAPI(title="Secure Document Management System", dependencies=[Depends(csrf_check)])

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "app" / "static")), name="static")
app.include_router(auth_router)
app.include_router(documents_router)
app.include_router(admin_router)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> object:
    return render(
        request,
        "error.html",
        {"status": exc.status_code, "detail": exc.detail},
        status_code=exc.status_code,
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
