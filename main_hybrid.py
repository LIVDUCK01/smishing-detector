# -*- coding: utf-8 -*-
import importlib
import io
import os
import sys
import time
import joblib
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

_real_out, _real_err = sys.stdout, sys.stderr
sys.stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
sys.stderr = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
try:
    url_checker = importlib.import_module("url_checker")
finally:
    sys.stdout, sys.stderr = _real_out, _real_err

check_message_urls = url_checker.check_message_urls
strip_urls_for_ml = url_checker.strip_urls_for_ml

from hybrid_logic import decide
from normalize_detect import normalize_for_detection

app = FastAPI(title="스미싱 실시간 하이브리드 탐지 API (URL 우선)")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

MODEL_PATH, VEC_PATH = "model.pkl", "vectorizer.pkl"
MAX_LEN = 2000
COMMIT_HASH = os.environ.get("RENDER_GIT_COMMIT") or "unknown"
ml_available, model, vectorizer, pos_col = False, None, None, 1

if os.path.exists(MODEL_PATH) and os.path.exists(VEC_PATH):
    try:
        model, vectorizer = joblib.load(MODEL_PATH), joblib.load(VEC_PATH)
        classes = list(model.classes_)
        pos_col = classes.index(2) if len(classes) > 2 else classes.index(1)
        ml_available = True
        print("[정보] 모델 로드 완료")
    except Exception as e:
        print(f"[경고] 모델 로드 실패: {e}")
else:
    print("[경고] model.pkl 또는 vectorizer.pkl 파일을 찾을 수 없습니다.")


class MessageRequest(BaseModel):
    message: str


def _build_external_lookup(details: list, fast: bool, cache_hit):
    vt_checked_any = any(bool(x.get("vt_checked")) for x in details)
    vt_statuses = [x.get("vt_status") for x in details if x.get("vt_status") is not None]
    vt_infos = [x.get("vt_info") for x in details if x.get("vt_info")]
    return {
        "mode": "offline" if fast else "network",
        "vt_checked": vt_checked_any,
        "vt_statuses": vt_statuses,
        "vt_infos": vt_infos,
        "cache_hit": cache_hit,
    }


def _failure_response(msg: str, reason: str, detail: str, t0: float, fast: bool):
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "message": msg,
        "ml_probability": 0.0,
        "url_score": 0,
        "has_url": False,
        "url_details": [],
        "url_verified_safe": False,
        "link_status": "error",
        "verdict": "분석 실패",
        "verdict_basis": "오류",
        "verdict_detail": reason,
        "signals": [],
        "no_link_notice": True,
        "provisional": False,
        "analysis_failed": True,
        "error": reason,
        "detail": detail,
        "cache_hit": None,
        "external_lookup": _build_external_lookup([], fast=fast, cache_hit=None),
        "commit_hash": COMMIT_HASH,
        "stage_ms": {
            "ml": 0.0,
            "url": 0.0,
            "decide": 0.0,
            "total": round(elapsed_ms, 1),
        },
        "response_time_ms": elapsed_ms,
    }


@app.get("/")
def root():
    return {
        "status": "ok",
        "message": "스미싱 탐지 서버(URL 우선 판정)가 실행 중입니다.",
        "model_loaded": ml_available,
        "commit_hash": COMMIT_HASH,
    }


@app.post("/diagnose")
def diagnose(req: MessageRequest, fast: bool = False):
    t0 = time.perf_counter()
    raw_msg = req.message if isinstance(req.message, str) else ""
    msg = raw_msg.strip()[:MAX_LEN]
    if not msg:
        return _failure_response(
            msg="",
            reason="분석할 메시지가 비어 있습니다.",
            detail="empty_message",
            t0=t0,
            fast=fast,
        )

    try:
        det_msg = normalize_for_detection(msg)

        ml_prob = 0.0
        ml_failed = False
        if ml_available:
            try:
                vec_in = vectorizer.transform([strip_urls_for_ml(det_msg)])
                ml_prob = round(model.predict_proba(vec_in)[0][pos_col] * 100, 1)
            except Exception as e:
                print(f"[경고] ML 추론 실패: {e}")
                ml_failed = True
        else:
            ml_failed = True
        t1 = time.perf_counter()

        url_failed = False
        try:
            url_res = check_message_urls(det_msg, network=not fast)
        except Exception as e:
            print(f"[경고] URL 검사 예외 발생: {e}")
            url_failed = True
            url_res = {"max_risk_score": 0, "has_url": False, "results": []}

        if url_failed:
            return _failure_response(
                msg=msg,
                reason="일시적인 분석 오류로 판정을 완료하지 못했습니다.",
                detail="url_analysis_failed",
                t0=t0,
                fast=fast,
            )

        url_score = url_res.get("max_risk_score", 0)
        has_url = url_res.get("has_url", False)
        details = url_res.get("results", [])
        t2 = time.perf_counter()

        if ml_failed and not has_url:
            return _failure_response(
                msg=msg,
                reason="일시적인 분석 오류로 판정을 완료하지 못했습니다.",
                detail="ml_analysis_failed_without_url",
                t0=t0,
                fast=fast,
            )

        d = decide(ml_prob, has_url, url_score, details, text=det_msg)
        t3 = time.perf_counter()

        looked = [x.get("cache_hit") for x in details if x.get("cache_hit") is not None]
        cache_hit = all(looked) if looked else None

        return {
            "message": msg,
            "ml_probability": ml_prob,
            "url_score": url_score,
            "has_url": has_url,
            "url_details": details,
            "url_verified_safe": d["link_status"] in ("official", "verified"),
            "link_status": d["link_status"],
            "verdict": d["verdict"],
            "verdict_basis": d["verdict_basis"],
            "verdict_detail": d["verdict_detail"],
            "signals": d.get("signals", []),
            "no_link_notice": not has_url,
            "provisional": bool(fast and has_url),
            "analysis_failed": False,
            "cache_hit": cache_hit,
            "external_lookup": _build_external_lookup(details, fast=fast, cache_hit=cache_hit),
            "commit_hash": COMMIT_HASH,
            "stage_ms": {
                "ml": round((t1 - t0) * 1000, 1),
                "url": round((t2 - t1) * 1000, 1),
                "decide": round((t3 - t2) * 1000, 2),
                "total": round((t3 - t0) * 1000, 1),
            },
            "response_time_ms": round((t3 - t0) * 1000, 2),
        }
    except Exception as e:
        print(f"[오류] /diagnose 처리 중 예외 발생: {e}")
        return _failure_response(
            msg=msg,
            reason="일시적인 분석 오류로 판정을 완료하지 못했습니다.",
            detail=str(e),
            t0=t0,
            fast=fast,
        )


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8001))
    uvicorn.run("main_hybrid:app", host="0.0.0.0", port=port, reload=False)
