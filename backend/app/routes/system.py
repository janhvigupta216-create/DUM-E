import platform

from fastapi import APIRouter

from app.config import settings

router = APIRouter(tags=["system"])


@router.get("/system/info")
def get_system_info() -> dict[str, object]:
    return {
        "application": {"name": settings.app_name, "version": settings.app_version},
        "operating_system": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
    }
