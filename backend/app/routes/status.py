from fastapi import APIRouter

router = APIRouter(tags=["status"])

MODULES = [
    {
        "id": "ai_engine",
        "name": "AI Engine",
        "status": "inactive",
        "description": "Local Ollama availability is shown in AI Chat.",
    },
    {
        "id": "screen_observer",
        "name": "Screen Observer",
        "status": "not_implemented",
        "description": "Screen observation is not enabled or implemented.",
    },
    {
        "id": "terminal_intelligence",
        "name": "Terminal Intelligence",
        "status": "active",
        "description": "Terminal output analysis, error diagnosis, and security output parsing are enabled.",
    },
    {
        "id": "tool_recommender",
        "name": "Tool Recommender",
        "status": "not_implemented",
        "description": "Security tool recommendations are not implemented.",
    },
    {
        "id": "vulnerability_intelligence",
        "name": "Vulnerability Intelligence",
        "status": "not_implemented",
        "description": "Vulnerability intelligence is not implemented.",
    },
]


@router.get("/status")
def get_status() -> dict[str, list[dict[str, str]]]:
    return {"modules": MODULES}
