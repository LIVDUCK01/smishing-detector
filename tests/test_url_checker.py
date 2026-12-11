# -*- coding: utf-8 -*-
"""url_checker.py 단위 테스트 (네트워크 없이 mock 으로 실행)

실행: 레포 루트에서  python -m pytest tests/test_url_checker.py -v
검증 내용
  1) VirusTotal 응답별 vt_status (checked / not_found / no_key / rate_limited / timeout / error)
  2) 일시 실패(429·시간 초과)는 캐시하지 않고, 정상 조회는 캐시한다
  3) analyze_url 의 생략 경로(skipped_*)와, 미조회 시 virustotal 이 0 이 아닌 None 인지
"""
import os
import sys
from unittest import mock

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import url_checker as uc  # noqa: E402

FAKE_KEY = "test-key-not-real"
SKIP_STATUSES = {"skipped_whitelist", "skipped_ip", "skipped_offline", "skipped_high_risk", "skipped_budget"}
UNVERIFIED_STATUSES = {"not_found", "no_key", "rate_limited", "timeout", "error"}


def _resp(status, payload=None):
    r = mock.Mock()
    r.status_code = status
    r.json.return_value = payload or {}
    return r


VT_CLEAN = {"data": {"attributes": {"last_analysis_stats": {
    "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10}}}}
VT_BAD = {"data": {"attributes": {"last_analysis_stats": {
    "malicious": 5, "suspicious": 1, "harmless": 50, "undetected": 10}}}}


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """테스트마다 캐시를 비우고 API 키를 가짜 값으로, RDAP 는 미조회로 고정한다."""
    uc._EXTERNAL_DOMAIN_CACHE.clear()
    monkeypatch.setattr(uc, "VIRUSTOTAL_API_KEY", FAKE_KEY)
    monkeypatch.setattr(uc, "check_domain_age_rdap", lambda host, timeout=0.8: {"checked": False})
    monkeypatch.delenv("URL_CACHE_TTL", raising=False)
    yield
    uc._EXTERNAL_DOMAIN_CACHE.clear()


# ---------------------------------------------------------------- 1) check_virustotal_domain
@pytest.mark.parametrize("http_status, payload, code", [
    (200, VT_CLEAN, "checked"),
    (404, None, "not_found"),
    (429, None, "rate_limited"),
    (500, None, "error"),
    (401, None, "error"),
])
def test_vt_http_status_to_code(http_status, payload, code):
    with mock.patch.object(uc.requests, "get", return_value=_resp(http_status, payload)):
        res = uc.check_virustotal_domain("example-test.com")
    assert res["code"] == code
    assert res["success"] is (code == "checked")


def test_vt_timeout():
    with mock.patch.object(uc.requests, "get", side_effect=requests.exceptions.Timeout()):
        res = uc.check_virustotal_domain("example-test.com")
    assert res["code"] == "timeout" and res["success"] is False


def test_vt_connection_error():
    with mock.patch.object(uc.requests, "get", side_effect=requests.exceptions.ConnectionError("down")):
        res = uc.check_virustotal_domain("example-test.com")
    assert res["code"] == "error" and res["success"] is False


def test_vt_no_key(monkeypatch):
    monkeypatch.setattr(uc, "VIRUSTOTAL_API_KEY", "")
    with mock.patch.object(uc.requests, "get") as g:
        res = uc.check_virustotal_domain("example-test.com")
    assert res["code"] == "no_key"
    g.assert_not_called()


# ---------------------------------------------------------------- 2) 캐시 정책
@pytest.mark.parametrize("side_effect", [
    _resp(429),
    requests.exceptions.Timeout(),
    _resp(500),
])
def test_transient_failure_not_cached(side_effect):
    kwargs = {"side_effect": side_effect} if isinstance(side_effect, Exception) else {"return_value": side_effect}
    with mock.patch.object(uc.requests, "get", **kwargs) as g:
        _, vt1, hit1 = uc._query_external_parallel("flaky-test.com", max_budget_sec=1.0)
        _, vt2, hit2 = uc._query_external_parallel("flaky-test.com", max_budget_sec=1.0)
    assert vt1["success"] is False
    assert hit1 is False and hit2 is False, "일시 실패가 캐시되면 TTL 동안 VT 없이 판정된다"
    assert g.call_count == 2
    assert "flaky-test.com" not in uc._EXTERNAL_DOMAIN_CACHE


def test_success_is_cached():
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        _, _, hit1 = uc._query_external_parallel("good-test.com", max_budget_sec=1.0)
        _, vt2, hit2 = uc._query_external_parallel("good-test.com", max_budget_sec=1.0)
    assert hit1 is False and hit2 is True
    assert vt2["code"] == "checked"
    assert g.call_count == 1


def test_cache_ttl_zero_disables_cache(monkeypatch):
    monkeypatch.setenv("URL_CACHE_TTL", "0")
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        uc._query_external_parallel("good-test.com", max_budget_sec=1.0)
        _, _, hit2 = uc._query_external_parallel("good-test.com", max_budget_sec=1.0)
    assert hit2 is False and g.call_count == 2


def test_legacy_cache_entry_without_code():
    """패치 이전 형식(code 없음)의 캐시 값이 남아 있어도 vt_status 가 올바르게 나온다."""
    legacy_vt = {"success": True, "malicious": 0, "suspicious": 0, "harmless": 1, "undetected": 0}
    uc._cache_put("mygarden-test.net", ({"checked": False}, legacy_vt))
    r = uc.analyze_url("https://mygarden-test.net/", network=True)
    assert r["cache_hit"] is True
    assert r["vt_status"] == "checked"


# ---------------------------------------------------------------- 3) analyze_url 의 vt_status
def test_whitelist_skips_external():
    with mock.patch.object(uc.requests, "get") as g:
        r = uc.analyze_url("https://www.naver.com/", network=True)
    assert r["vt_status"] == "skipped_whitelist"
    g.assert_not_called()


def test_offline_mode():
    r = uc.analyze_url("https://mygarden-test.net/", network=False)
    assert r["vt_status"] == "skipped_offline"
    assert r["virustotal"] is None and r["vt_checked"] is False


def test_ip_host():
    with mock.patch.object(uc.requests, "get") as g:
        r = uc.analyze_url("http://203.0.113.7/login", network=True)
    assert r["vt_status"] == "skipped_ip"
    g.assert_not_called()


def test_high_risk_skips_external():
    with mock.patch.object(uc.requests, "get") as g:
        r = uc.analyze_url("http://kb-card-verify-login.xyz/auth", network=True)
    assert r["risk_score"] >= 50
    assert r["vt_status"] == "skipped_high_risk"
    g.assert_not_called()


def test_checked_clean():
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)):
        r = uc.analyze_url("https://mygarden-test.net/", network=True)
    assert r["vt_status"] == "checked"
    assert r["vt_checked"] is True
    assert r["virustotal"]["malicious"] == 0


def test_checked_malicious_raises_score():
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_BAD)):
        r = uc.analyze_url("https://mygarden-test.net/", network=True)
    assert r["vt_status"] == "checked"
    assert r["risk_score"] >= 60


@pytest.mark.parametrize("side_effect, expected", [
    (_resp(404), "not_found"),
    (_resp(429), "rate_limited"),
    (requests.exceptions.Timeout(), "timeout"),
    (_resp(503), "error"),
])
def test_unverified_never_looks_clean(side_effect, expected):
    """미조회 상태에서 virustotal 이 0 건(=깨끗함)으로 보이면 안 된다."""
    kwargs = {"side_effect": side_effect} if isinstance(side_effect, Exception) else {"return_value": side_effect}
    with mock.patch.object(uc.requests, "get", **kwargs):
        r = uc.analyze_url("https://mygarden-test.net/", network=True)
    assert r["vt_status"] == expected
    assert r["vt_status"] in UNVERIFIED_STATUSES
    assert r["virustotal"] is None
    assert r["vt_checked"] is False


def test_every_result_has_valid_vt_status():
    """check_message_urls 의 모든 URL 결과에 정해진 값 중 하나가 들어 있다."""
    text = ("공지 https://www.naver.com 확인, http://203.0.113.7/a , "
            "http://kb-card-verify-login.xyz/auth , https://mygarden-test.net/")
    with mock.patch.object(uc.requests, "get", return_value=_resp(404)):
        out = uc.check_message_urls(text, network=True, max_total_sec=5)
    assert out["url_count"] == 4
    allowed = SKIP_STATUSES | UNVERIFIED_STATUSES | {"checked"}
    for item in out["results"]:
        assert item["vt_status"] in allowed, item
