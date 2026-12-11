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
    """테스트마다 캐시·분당 가드 상태를 비우고 API 키를 가짜 값으로, RDAP 는 미조회로 고정한다.
    분당 가드는 기본적으로 끄고(VT_MAX_PER_MIN=0, 429 정지 없음), 가드 테스트(5번)에서만 켠다."""
    uc._EXTERNAL_DOMAIN_CACHE.clear()
    uc._VT_CALL_TIMES.clear()
    monkeypatch.setattr(uc, "_VT_BLOCKED_UNTIL", 0.0)
    monkeypatch.setattr(uc, "VIRUSTOTAL_API_KEY", FAKE_KEY)
    monkeypatch.setattr(uc, "check_domain_age_rdap", lambda host, timeout=0.8: {"checked": False})
    monkeypatch.delenv("URL_CACHE_TTL", raising=False)
    monkeypatch.setenv("VT_MAX_PER_MIN", "0")
    monkeypatch.setattr(uc, "_vt_backoff", lambda: None)
    yield
    uc._EXTERNAL_DOMAIN_CACHE.clear()
    uc._VT_CALL_TIMES.clear()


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


# ---------------------------------------------------------------- 4) 리다이렉트 SSRF 방어
import re as _re  # noqa: E402
import socket as _socket  # noqa: E402
import time as _time  # noqa: E402

_REAL_GETADDRINFO = _socket.getaddrinfo
_FAKE_DNS = {
    "me2.do": ["93.184.216.34"],
    "bit.ly": ["93.184.216.40"],
    "evil-public.test": ["93.184.216.35"],
    "internal.test": ["10.0.0.5"],
    "rebind-mix.test": ["93.184.216.36", "127.0.0.1"],   # 공인+내부 섞임 → 차단
}


def _fake_getaddrinfo(host, port, *args, **kwargs):
    if _re.fullmatch(r"0x[0-9a-fA-F]+|\d+", host or ""):
        return _REAL_GETADDRINFO(host, port, *args, **kwargs)   # 10진수·16진수 IP 표기는 실제로 풀어 본다
    if host not in _FAKE_DNS:
        raise _socket.gaierror("NXDOMAIN")
    return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in _FAKE_DNS[host]]


@pytest.fixture
def fake_dns(monkeypatch):
    monkeypatch.setattr(uc.socket, "getaddrinfo", _fake_getaddrinfo)


def _head_chain(chain):
    """chain: {요청 URL: (상태코드, Location)} → requests.head 대체 mock (요청된 URL 기록)"""
    called = []

    def fake_head(url, **kwargs):
        called.append(url)
        status, loc = chain.get(url, (200, None))
        r = mock.Mock()
        r.status_code = status
        r.headers = {"Location": loc} if loc else {}
        return r
    return fake_head, called


BLOCKED_TARGETS = [
    "http://127.0.0.1/admin",
    "http://10.1.2.3/",
    "http://172.16.5.5/",
    "http://192.168.0.1/router",
    "http://169.254.169.254/latest/meta-data/",      # 클라우드 메타데이터
    "http://100.64.1.1/",                              # CGNAT 공유 대역
    "http://0.0.0.0/",
    "http://localhost:8080/",
    "http://api.localhost/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",                      # IPv4 매핑 IPv6
    "http://[fe80::1]/",
    "http://2130706433/",                              # 127.0.0.1 의 10진수 표기
    "http://0x7f000001/",                              # 127.0.0.1 의 16진수 표기
    "http://user@127.0.0.1/",                          # userinfo 로 위장
    "http://internal.test/",                           # DNS 가 사설 IP 로 풀리는 도메인
    "http://rebind-mix.test/",                         # 공인·내부 주소가 섞인 도메인
    "http://no-such-host.test/",                       # DNS 실패 → 요청하지 않음
]


@pytest.mark.parametrize("target", BLOCKED_TARGETS)
def test_redirect_to_internal_is_not_requested(fake_dns, target):
    fake_head, called = _head_chain({"http://me2.do/abc": (302, target)})
    with mock.patch.object(uc.requests, "head", side_effect=fake_head):
        final = uc.resolve_redirect("http://me2.do/abc", timeout=2)
    assert called == ["http://me2.do/abc"], f"내부 주소로 요청이 나감: {called}"
    assert final == target          # 목적지는 결과에 남겨서 판정에 쓰이게 한다


def test_relative_location_to_internal(fake_dns):
    """Location 이 프로토콜 상대 경로(//127.0.0.1/..)여도 차단"""
    fake_head, called = _head_chain({"http://me2.do/abc": (302, "//127.0.0.1/x")})
    with mock.patch.object(uc.requests, "head", side_effect=fake_head):
        final = uc.resolve_redirect("http://me2.do/abc", timeout=2)
    assert called == ["http://me2.do/abc"]
    assert final == "http://127.0.0.1/x"


def test_internal_in_middle_of_chain(fake_dns):
    """공인 → 공인 → 내부 순서면 앞 두 홉만 요청"""
    fake_head, called = _head_chain({
        "http://me2.do/abc": (301, "http://bit.ly/x"),
        "http://bit.ly/x": (302, "http://169.254.169.254/"),
    })
    with mock.patch.object(uc.requests, "head", side_effect=fake_head):
        final = uc.resolve_redirect("http://me2.do/abc", timeout=2)
    assert called == ["http://me2.do/abc", "http://bit.ly/x"]
    assert final == "http://169.254.169.254/"


def test_public_chain_still_followed(fake_dns):
    """정상 공인 목적지는 기존처럼 끝까지 따라간다"""
    fake_head, called = _head_chain({
        "http://me2.do/abc": (302, "http://evil-public.test/login"),
        "http://evil-public.test/login": (302, "https://93.184.216.37/final"),
    })
    with mock.patch.object(uc.requests, "head", side_effect=fake_head):
        final = uc.resolve_redirect("http://me2.do/abc", timeout=2)
    assert called == ["http://me2.do/abc", "http://evil-public.test/login", "https://93.184.216.37/final"]
    assert final == "https://93.184.216.37/final"


def test_start_url_internal_not_requested(fake_dns):
    with mock.patch.object(uc.requests, "head") as h:
        assert uc.resolve_redirect("http://127.0.0.1:6379/", timeout=2) == "http://127.0.0.1:6379/"
    h.assert_not_called()


def test_slow_dns_respects_deadline(monkeypatch):
    def slow_dns(*a, **k):
        _time.sleep(1.5)
        return []
    monkeypatch.setattr(uc.socket, "getaddrinfo", slow_dns)
    t0 = _time.monotonic()
    with mock.patch.object(uc.requests, "head") as h:
        final = uc.resolve_redirect("http://me2.do/abc", timeout=0.3)
    assert _time.monotonic() - t0 < 1.0, "DNS 가 느려도 시간 상한을 지켜야 한다"
    assert final == "http://me2.do/abc"
    h.assert_not_called()


def test_analyze_url_with_internal_redirect(fake_dns):
    """analyze_url 전체 경로: 내부 주소로는 요청하지 않고, 목적지는 IP 규칙으로 판정된다"""
    fake_head, called = _head_chain({"http://me2.do/abc": (302, "http://169.254.169.254/latest/meta-data/")})
    with mock.patch.object(uc.requests, "head", side_effect=fake_head), \
         mock.patch.object(uc.requests, "get") as g:
        r = uc.analyze_url("http://me2.do/abc", network=True, max_budget_sec=3)
    assert called == ["http://me2.do/abc"]
    assert r["final_url"] == "http://169.254.169.254/latest/meta-data/"
    assert r["is_redirected"] is True
    assert r["vt_status"] == "skipped_ip"
    assert any("IP" in f for f in r["risk_factors"])
    g.assert_not_called()


# ---------------------------------------------------------------- 5) VirusTotal 분당 호출 가드
import threading as _threading  # noqa: E402

_REAL_BACKOFF = uc._vt_backoff      # fixture 가 no-op 로 바꾸기 전 원본


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def guard(monkeypatch):
    """가드를 켜고(기본 4회/분), 시계를 테스트가 직접 움직일 수 있게 한다."""
    clock = _Clock()
    monkeypatch.setattr(uc, "_vt_now", clock)
    monkeypatch.setattr(uc, "_vt_backoff", _REAL_BACKOFF)
    monkeypatch.delenv("VT_MAX_PER_MIN", raising=False)
    return clock


def _vt(domain="a-test.com"):
    return uc.check_virustotal_domain(domain)


def test_guard_blocks_fifth_call(guard):
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        codes = [_vt(f"d{i}-test.com")["code"] for i in range(5)]
    assert codes == ["checked"] * 4 + ["rate_limited"]
    assert g.call_count == 4, "5번째는 VT 로 요청이 나가면 안 된다"


def test_guard_window_slides(guard):
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        for i in range(4):            # t=1000,1010,1020,1030
            assert _vt()["code"] == "checked"
            guard.t += 10
        guard.t = 1059.0
        assert _vt()["code"] == "rate_limited"
        guard.t = 1060.1              # 첫 호출(t=1000)이 창 밖으로 빠짐
        assert _vt()["code"] == "checked"
        assert _vt()["code"] == "rate_limited"
    assert g.call_count == 5


def test_guard_env_override(guard, monkeypatch):
    monkeypatch.setenv("VT_MAX_PER_MIN", "2")
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        codes = [_vt()["code"] for _ in range(3)]
    assert codes == ["checked", "checked", "rate_limited"] and g.call_count == 2


def test_guard_disabled_with_zero(guard, monkeypatch):
    monkeypatch.setenv("VT_MAX_PER_MIN", "0")
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        codes = {_vt()["code"] for _ in range(10)}
    assert codes == {"checked"} and g.call_count == 10


def test_sent_requests_count_even_if_they_fail(guard):
    """시간 초과·404 도 VT 로 요청은 나갔으므로 횟수에 들어간다"""
    with mock.patch.object(uc.requests, "get", side_effect=requests.exceptions.Timeout()) as g:
        codes = [_vt()["code"] for _ in range(5)]
    assert codes == ["timeout"] * 4 + ["rate_limited"] and g.call_count == 4


def test_no_key_not_counted(guard, monkeypatch):
    monkeypatch.setattr(uc, "VIRUSTOTAL_API_KEY", "")
    for _ in range(10):
        assert _vt()["code"] == "no_key"
    monkeypatch.setattr(uc, "VIRUSTOTAL_API_KEY", FAKE_KEY)
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        codes = [_vt()["code"] for _ in range(5)]
    assert codes == ["checked"] * 4 + ["rate_limited"] and g.call_count == 4


def test_cache_hit_not_counted(guard):
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        for _ in range(10):
            uc._query_external_parallel("cached-test.com", max_budget_sec=1.0)
        assert g.call_count == 1
        for i in range(3):
            _, vt, _ = uc._query_external_parallel(f"other{i}-test.com", max_budget_sec=1.0)
            assert vt["code"] == "checked"
        _, vt, _ = uc._query_external_parallel("one-more-test.com", max_budget_sec=1.0)
    assert vt["code"] == "rate_limited" and g.call_count == 4


def test_guard_result_not_cached(guard):
    """가드에 걸린 결과를 캐시하면 TTL(10분) 동안 VT 없이 판정되므로 캐시하지 않는다"""
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)):
        for i in range(4):
            _vt(f"fill{i}-test.com")
        _, vt, _ = uc._query_external_parallel("late-test.com", max_budget_sec=1.0)
        assert vt["code"] == "rate_limited"
        assert "late-test.com" not in uc._EXTERNAL_DOMAIN_CACHE
        guard.t += 61
        _, vt, hit = uc._query_external_parallel("late-test.com", max_budget_sec=1.0)
    assert vt["code"] == "checked" and hit is False


def test_real_429_pauses_for_a_minute(guard):
    """VT 가 실제로 429 를 주면 60초 동안 요청하지 않는다(일일 한도 소진·키 공유 대비)"""
    with mock.patch.object(uc.requests, "get", return_value=_resp(429)) as g:
        assert _vt()["code"] == "rate_limited"
        guard.t += 30
        assert _vt()["code"] == "rate_limited"
        assert g.call_count == 1
    guard.t += 31
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        assert _vt()["code"] == "checked"
        assert g.call_count == 1


def test_guard_is_thread_safe(guard):
    """동시에 20개 요청이 와도 VT 로는 정확히 4건만 나간다"""
    barrier = _threading.Barrier(20)
    codes = []

    def worker(i):
        barrier.wait()
        codes.append(_vt(f"t{i}-test.com")["code"])

    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)) as g:
        threads = [_threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert g.call_count == 4
    assert codes.count("checked") == 4 and codes.count("rate_limited") == 16


def test_analyze_url_when_guard_hit(guard):
    """analyze_url 결과: rate_limited 상태, virustotal 은 None(깨끗함으로 보이지 않음)"""
    with mock.patch.object(uc.requests, "get", return_value=_resp(200, VT_CLEAN)):
        for i in range(4):
            _vt(f"fill{i}-test.com")
        r = uc.analyze_url("https://mygarden-test.net/", network=True)
    assert r["vt_status"] == "rate_limited"
    assert r["virustotal"] is None and r["vt_checked"] is False
    assert "분당" in r["vt_info"]
