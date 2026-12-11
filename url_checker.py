# -*- coding: utf-8 -*-
import io
import sys
import os
import re
import socket
import ipaddress
import time
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from urllib.parse import urlparse, unquote, urljoin
import requests

# 윈도우 터미널 UTF-8 출력 보정
try:
    if sys.stdout.encoding.lower() != 'utf-8':
        sys.stdout = io.TextIOWrapper(sys.stdout.detach(), encoding='utf-8')
    if sys.stderr.encoding.lower() != 'utf-8':
        sys.stderr = io.TextIOWrapper(sys.stderr.detach(), encoding='utf-8')
except Exception:
    pass

# VirusTotal API 키 설정 (환경 변수 우선, 없으면 아래 문자열 직접 입력)
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "여기에_발급받은_VIRUSTOTAL_API_KEY_입력")

# 외부 조회(RDAP·VirusTotal) 도메인 단위 캐시 — 중복 조회 방지
#   URL_CACHE_TTL  : 보관 시간(초). 기본 600. 0 이면 캐시를 끈다(순수 성능 측정용). 환경변수는 호출 때마다 읽는다.
#   URL_CACHE_MAX  : 최대 보관 도메인 수. 기본 2000. 넘치면 만료된 것부터, 그래도 넘치면 오래된 것부터 버린다.
# 값 형식: {host: (만료 시각(monotonic), (age_res, vt_res))}
_EXTERNAL_DOMAIN_CACHE = {}
_CACHE_LOCK = threading.Lock()


def _env_number(name: str, default: float) -> float:
    try:
        return max(0.0, float(os.environ.get(name, default)))
    except ValueError:
        return default


def _cache_get(host: str):
    if _env_number("URL_CACHE_TTL", 600) <= 0:
        return None
    with _CACHE_LOCK:
        item = _EXTERNAL_DOMAIN_CACHE.get(host)
        if item is None:
            return None
        if item[0] <= time.monotonic():
            del _EXTERNAL_DOMAIN_CACHE[host]
            return None
        return item[1]


def _cache_put(host: str, value: tuple) -> None:
    ttl = _env_number("URL_CACHE_TTL", 600)
    if ttl <= 0:
        return
    limit, now = int(_env_number("URL_CACHE_MAX", 2000)), time.monotonic()
    with _CACHE_LOCK:
        _EXTERNAL_DOMAIN_CACHE[host] = (now + ttl, value)
        if limit > 0 and len(_EXTERNAL_DOMAIN_CACHE) > limit:
            for k in [k for k, v in _EXTERNAL_DOMAIN_CACHE.items() if v[0] <= now]:
                del _EXTERNAL_DOMAIN_CACHE[k]
            while len(_EXTERNAL_DOMAIN_CACHE) > limit:          # dict 는 삽입 순서를 유지하므로 첫 항목이 가장 오래된 것
                del _EXTERNAL_DOMAIN_CACHE[next(iter(_EXTERNAL_DOMAIN_CACHE))]

# ==============================================================================
# 1. URL 정규표현식 (ML 학습 전처리용 vs URL 위험도 추출용 완전 분리)
# ==============================================================================

# [절대 수정 금지] ML 모델(model.pkl) 학습 당시 사용한 원본 전처리 정규식 (재학습 방지)
ML_URL_PATTERN = re.compile(
    r'(?:https?:\/\/|www\.)[a-zA-Z0-9.\-_]+(?::\d+)?(?:\/[^\s가-힣]*)?'
    r'|[a-zA-Z0-9.-]+\.(?:com|net|org|kr|xyz|top|site|online|run|club|cc|me)(?:\/[^\s가-힣]*)?',
    re.IGNORECASE
)

# URL 위험도 분석 추출 전용 정규식 (ML 입력에는 관여하지 않음)
EXTRACT_URL_PATTERN = re.compile(
    r'(?:https?:\/\/|www\.)[a-zA-Z0-9.\-_]+(?::\d+)?(?:\/[^\s가-힣]*)?'
    r'|[a-zA-Z0-9.\-_]+\.[a-zA-Z]{2,10}(?::\d+)?(?:\/[^\s가-힣]*)?',
    re.IGNORECASE
)

# ==============================================================================
# 2. 룰셋 및 블랙/화이트리스트 정의
# ==============================================================================

SUSPICIOUS_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'club', 'site', 'online',
    'run', 'buzz', 'work', 'cc', 'icu', 'fit', 'surf', 'monster', 'vip',
    'rest', 'live', 'link', 'click', 'sbs', 'cfd', 'shop', 'support',
    'loan', 'stream', 'download', 'racing', 'date', 'party', 'review', 'tokyo',
    'info', 'biz', 'mobi', 'pro', 'asia', 'pw', 'ws', 'la', 'to', 'bid',
    'win', 'faith', 'science', 'accountant', 'men', 'trade', 'webcam', 'gdn',
    'mom', 'xin', 'kim', 'red', 'blue', 'pink', 'host', 'space', 'website',
    'press', 'tech', 'store', 'fun', 'world', 'today', 'life', 'guru', 'zone',
    'digital', 'network', 'cloud'
}

SHORTENER_DOMAINS = {
    'bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'is.gd',
    'me2.do', 'han.gl', 'vvd.bz', 'vo.la', 'url.kr', 'vo.kr',
    'shorturl.at', 'rb.gy', 'ow.ly', 'buff.ly', 'rebrand.ly',
    'tiny.cc', 'bl.ink', 's.id', 'gg.gg', 'zrr.kr', 'tuney.kr',
    'buly.kr', 'asq.kr', 'bit.do', 'goo.gl'
}

FREE_HOSTING_DOMAINS = {
    'firebaseapp.com', 'web.app', 'vercel.app', 'netlify.app',
    'pages.dev', 'glitch.me', 'github.io', 'workers.dev',
    'appspot.com', 'herokuapp.com', 'forms.gle', 'notion.site'
}

SPOOF_KEYWORDS = [
    'loan', 'fund', 'support', 'subsidy', 'credit', 'bokjiro', 'finance',
    'grant', 'benefit', 'voucher', 'relief', 'refund', 'debt', 'interest',
    '대출', '지원금', '보조금', '생계자금', '정책자금', '소상공인', '긴급지원',
    '한도조회', '저금리', '대환', '정부지원', '복지', '환급', '상환', '채무',
    'cj', 'post', 'epost', 'parcel', 'delivery', 'fedex', 'dhl', 'ups',
    'logistics', 'daehan', 'hanjin', 'lotte', 'logen', 'track', 'tracking',
    'shipping', 'freight', 'customs', 'unipass', 'cargo', 'address',
    '택배', '배송', '운송장', '송장', '통관', '관세', '반송', '주소지',
    '미수령', '보관중', '물류', '우체국',
    'bank', 'card', 'kb', 'kbstar', 'nh', 'nonghyup', 'shinhan', 'woori',
    'hana', 'ibk', 'kakao', 'kakaobank', 'toss', 'pay', 'naverpay', 'kakaopay',
    'samsung', 'hyundai', 'lottecard', 'bccard', 'transfer', 'billing',
    'invoice', 'payment', 'receipt', 'approve', 'approval', 'overseas',
    '은행', '카드', '결제', '승인', '계좌', '이체', '출금', '한도', '연체',
    '미납', '청구서', '영수증', '해외결제', '거래정지',
    'police', 'gov', 'court', 'scourt', 'spo', 'nts', 'hometax', 'wetax',
    'nhis', 'nps', 'kisa', 'fss', 'fine', 'penalty', 'ticket', 'violation',
    'summons', 'warrant', 'tax', 'health', 'checkup', 'minwon',
    '경찰', '검찰', '법원', '출석', '사건', '과태료', '범칙금', '위반',
    '단속', '국세청', '세금', '연말정산', '건강보험', '건보', '검진', '민원', '정부24',
    'wedding', 'marry', 'invitation', 'invit', 'bride', 'groom',
    'bugo', 'funeral', 'obituary', 'rip', 'condolence', 'memorial',
    '청첩장', '결혼', '모바일청첩장', '부고', '부고장', '조문', '별세', '장례', '빈소', '발인',
    'login', 'signin', 'verify', 'verification', 'secure', 'security',
    'auth', 'account', 'update', 'cert', 'certificate', 'password', 'passwd',
    'reset', 'unlock', 'suspend', 'alert', 'warning', 'install', 'app',
    'skt', 'kt', 'lgu', 'uplus', 'telecom',
    '로그인', '인증', '본인인증', '보안', '업데이트', '차단', '정지', '해제',
    '비밀번호', '계정', '설치', '어플', '앱설치'
]

TRUSTED_DOMAINS = [
    "naver.com", "kakao.com", "daum.net", "google.com", "google.co.kr",
    "apple.com", "microsoft.com", "gov.kr", "epost.go.kr", "post.go.kr",
    "police.go.kr", "spo.go.kr", "scourt.go.kr", "hometax.go.kr", "nts.go.kr",
    "wetax.go.kr", "customs.go.kr", "nhis.or.kr", "nps.or.kr", "comwel.or.kr",
    "ei.go.kr", "fss.or.kr", "kisa.or.kr", "cjlogistics.com", "hanjin.co.kr",
    "hanjin.com", "lotteglogis.com", "ilogen.com", "logen.com", "kdexp.com",
    "daesinlogistics.co.kr", "cupost.co.kr", "cvsnet.co.kr", "kbstar.com",
    "shinhan.com", "wooribank.com", "hanabank.com", "nhbank.com", "nonghyup.com",
    "ibk.co.kr", "kakaobank.com", "toss.im", "tossbank.com", "kbanknow.com",
    "sc.co.kr", "citi.co.kr", "suhyup-bank.com", "epostbank.go.kr",
    "shinhancard.com", "kbcard.com", "samsungcard.com", "hyundaicard.com",
    "lottecard.co.kr", "wooricard.com", "hanacard.co.kr", "bccard.com",
    "nhcard.co.kr", "kiwoom.com", "miraeasset.com", "nhqv.com",
    "samsungpop.com", "kbsec.com", "shinhansec.com", "koreainvestment.com",
    "daishin.com", "sktelecom.com", "tworld.co.kr", "kt.com", "lguplus.com",
    "uplus.co.kr", "sk7mobile.com", "ktmmobile.com", "uplussave.com",
    "coupang.com", "gmarket.co.kr", "auction.co.kr", "11st.co.kr", "ssg.com",
    "lotteon.com", "musinsa.com", "kurly.com", "interpark.com", "kream.co.kr",
    "oliveyoung.co.kr", "starbucks.co.kr", "baemin.com", "yogiyo.co.kr",
    "yanolja.com", "goodchoice.kr", "cgv.co.kr", "lottecinema.co.kr",
    "megabox.co.kr", "yes24.com", "kyobobook.co.kr", "aladin.co.kr",
    "gsshop.com", "hmall.com", "daiso.co.kr", "korail.com", "letskorail.com",
    "srail.or.kr", "barunsoncard.com", "bojagicard.com", "itscard.co.kr",
    "cardq.co.kr", "deardeer.kr", "premierpaper.co.kr", "fromtoday.co.kr",
    "fillmaker.com", "e-skyn.go.kr", "samga.co.kr", "maeumbugo.co.kr",
    "k-bugo.com", "snuh.org", "amc.seoul.kr", "samsunghospital.com", "yuhs.or.kr"
]


# ==============================================================================
# 3. 전처리 및 보조 검증 함수
# ==============================================================================

def strip_urls_for_ml(text: str) -> str:
    if not isinstance(text, str):
        return ""
    return ML_URL_PATTERN.sub("[URL]", text)


def extract_urls(text: str) -> list:
    if not isinstance(text, str):
        return []
    matches = EXTRACT_URL_PATTERN.findall(text)
    urls = []
    trailing_chars = '.,;:!?)>"\''
    for url in matches:
        url = url.rstrip(trailing_chars)
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        urls.append(url)
    return urls


# 리다이렉트 추적용 SSRF 방어 ------------------------------------------------------------
# 서버가 단축 URL 의 Location 을 따라가며 직접 HEAD 요청을 보내므로, 공격자가 Location 을
# 127.0.0.1·사설망·클라우드 메타데이터(169.254.169.254) 등으로 돌리면 서버 내부를 찌를 수 있다.
# 그래서 매 홉마다 '요청을 보내기 전에' 호스트를 DNS 로 풀어 모든 주소가 공인 IP 인지 확인한다.
_DNS_POOL = ThreadPoolExecutor(max_workers=4)


def _ip_is_public(ip: ipaddress._BaseAddress) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)        # ::ffff:127.0.0.1 같은 IPv4 매핑 주소
    if mapped is not None:
        ip = mapped
    return ip.is_global and not ip.is_multicast


def _host_is_safe_to_request(host: str, timeout: float) -> bool:
    """host 가 가리키는 모든 IP 가 공인 주소이면 True. DNS 실패·시간 초과도 False(요청하지 않음).
    10진수(2130706433)·16진수(0x7f000001) 같은 변형 IP 표기도 getaddrinfo 가 실제 주소로 풀어 준다."""
    if not host:
        return False
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        return _ip_is_public(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        infos = _DNS_POOL.submit(socket.getaddrinfo, host, None).result(timeout=max(0.05, timeout))
    except Exception:
        return False
    addrs = set()
    for info in infos:
        try:
            addrs.add(ipaddress.ip_address(info[4][0].split("%")[0]))
        except ValueError:
            return False
    return bool(addrs) and all(_ip_is_public(a) for a in addrs)


def resolve_redirect(url: str, timeout: float = 0.8, max_hops: int = 5) -> str:
    """단축 URL 의 최종 목적지를 돌려준다. Location 헤더만 읽고 목적지 서버에는 접속하지 않는다.

    예전에는 requests.head(allow_redirects=True) 로 목적지까지 따라갔는데, 목적지가 차단·폐쇄돼 응답이 없으면
    예외가 나서 원래 단축 URL 을 그대로 돌려줬다(리다이렉트 정보 소실 → '목적지 불명' 으로만 처리됨).
    피싱 사이트는 신고로 차단되는 경우가 많아 그 상황이 흔하다. 지금은 홉마다 Location 만 읽는다.
    timeout 은 전체 시간 상한이다(홉마다 남은 시간만큼만 기다림).

    SSRF 방어: 각 홉에 요청하기 전에 _host_is_safe_to_request() 로 확인하고, 내부 주소면 요청하지 않고
    그 주소를 그대로 돌려준다(최종 목적지로 표시돼 IP 규칙 등으로 판정되지만 서버는 접속하지 않음).
    남는 한계: 확인 후 실제 요청 사이에 DNS 응답이 바뀌는 DNS rebinding 은 막지 못한다.
    """
    headers = {
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15'
    }
    deadline = time.monotonic() + timeout
    current = url
    for _ in range(max_hops):
        left = deadline - time.monotonic()
        if left <= 0:
            break
        if not _host_is_safe_to_request(urlparse(current).hostname or "", left):
            break                                   # 내부·사설 주소 또는 DNS 실패 → 요청하지 않음
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            resp = requests.head(current, headers=headers, allow_redirects=False, timeout=left)
        except requests.RequestException:
            break                                   # 지금까지 알아낸 주소(current)를 돌려준다
        loc = resp.headers.get('Location')
        if resp.status_code not in (301, 302, 303, 307, 308) or not loc:
            break
        nxt = urljoin(current, loc)
        if urlparse(nxt).scheme not in ('http', 'https'):
            break                                   # 앱 스킴(intent:// 등)은 따라가지 않음
        current = nxt
    return current


def is_ip_address(domain: str) -> bool:
    clean_host = domain.split(':')[0].strip('[]')
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        pass
    if clean_host.isdigit() and len(clean_host) >= 8:
        return True
    if clean_host.startswith('0x') and '.' in clean_host:
        return True
    return False


def is_trusted_official_domain(host: str) -> bool:
    """공식 화이트리스트 검증 (.go.kr/.mil.kr 및 대학 공식 루트·www 도메인만 허용)"""
    if host.endswith(('.go.kr', '.mil.kr')):
        return True
    if re.fullmatch(r'(?:www\.)?[a-z0-9\-]+\.ac\.kr', host):
        return True
    return any(host == trusted or host.endswith('.' + trusted) for trusted in TRUSTED_DOMAINS)


def _get_apex_domain(host: str) -> str:
    parts = host.split('.')
    if len(parts) <= 2:
        return host
    multi_slds = {'co.kr', 'or.kr', 'go.kr', 'ac.kr', 'ne.kr', 're.kr', 'pe.kr', 'co.jp', 'or.jp', 'co.uk'}
    if '.'.join(parts[-2:]) in multi_slds and len(parts) >= 3:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def check_domain_age_rdap(host: str, timeout: float = 0.8) -> dict:
    apex = _get_apex_domain(host)
    rdap_url = f"https://rdap.org/domain/{apex}"
    try:
        res = requests.get(rdap_url, timeout=timeout, headers={"User-Agent": "SMSGuard-Detection-Agent/1.0"})
        if res.status_code != 200:
            return {"checked": False}
        data = res.json()
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                reg_str = ev["eventDate"].replace("Z", "+00:00")
                reg_dt = datetime.fromisoformat(reg_str)
                if reg_dt.tzinfo is None:
                    reg_dt = reg_dt.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - reg_dt).days
                return {"checked": True, "age_days": age_days, "is_new": 0 <= age_days <= 30}
        return {"checked": False}
    except Exception:
        return {"checked": False}


def match_smart_keywords(target_text: str) -> list:
    matched = []
    tokens = set(re.split(r'[^a-zA-Z0-9가-힣]+', target_text.lower()))
    for kw in SPOOF_KEYWORDS:
        if re.search(r'[가-힣]', kw):
            if kw in target_text:
                matched.append(kw)
        elif len(kw) <= 3:
            if kw in tokens:
                matched.append(kw)
        else:
            if kw in target_text:
                matched.append(kw)
    return list(dict.fromkeys(matched))


# VirusTotal 분당 호출 가드 ---------------------------------------------------------------
# 무료 키는 분당 4회 제한이라, 넘기면 VT 가 429 를 주고 그동안의 조회가 전부 실패한다(시연 중 위험).
# 최근 60초 동안 실제로 보낸 요청 수를 세어 상한에 닿으면 요청하지 않고 rate_limited 를 돌려준다.
#   VT_MAX_PER_MIN : 분당 최대 호출 수. 기본 4. 0 이면 가드를 끈다(유료 키 등). 호출 때마다 읽는다.
# VT 가 실제로 429 를 주면(일일 한도 소진·다른 프로세스와 키 공유 등) 60초 동안 호출을 멈춘다.
# 캐시 적중·키 미설정은 요청을 보내지 않으므로 횟수에 들어가지 않는다.
_VT_WINDOW_SEC = 60.0
_VT_CALL_TIMES = []          # 최근 요청 시각(monotonic)
_VT_BLOCKED_UNTIL = 0.0      # VT 가 429 를 준 뒤 호출을 멈추는 시각
_VT_LOCK = threading.Lock()


def _vt_now() -> float:
    return time.monotonic()


def _vt_try_acquire() -> bool:
    """요청 1회 분량의 자리를 확보하면 True. 확인과 기록을 한 번에 해서 동시 요청에서도 상한을 넘지 않는다."""
    limit = int(_env_number("VT_MAX_PER_MIN", 4))
    now = _vt_now()
    with _VT_LOCK:
        if now < _VT_BLOCKED_UNTIL:
            return False
        if limit <= 0:
            return True
        _VT_CALL_TIMES[:] = [t for t in _VT_CALL_TIMES if now - t < _VT_WINDOW_SEC]
        if len(_VT_CALL_TIMES) >= limit:
            return False
        _VT_CALL_TIMES.append(now)
        return True


def _vt_backoff() -> None:
    global _VT_BLOCKED_UNTIL
    with _VT_LOCK:
        _VT_BLOCKED_UNTIL = _vt_now() + _VT_WINDOW_SEC


def check_virustotal_domain(domain: str, timeout: float = 0.8) -> dict:
    """반환 dict 의 code 는 analyze_url() 결과의 vt_status 로 그대로 전달된다.
    checked / not_found / no_key / rate_limited / timeout / error"""
    if not VIRUSTOTAL_API_KEY or "여기에_" in VIRUSTOTAL_API_KEY:
        return {"success": False, "code": "no_key", "reason": "API 키 미설정 (자체 4-Layer 엔진 단독 처리)"}

    if not _vt_try_acquire():
        return {"success": False, "code": "rate_limited", "reason": "분당 호출 한도 도달로 조회 생략"}

    vt_url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY,
        "User-Agent": "SMSGuard-Detection-Agent/1.0"
    }
    try:
        res = requests.get(vt_url, headers=headers, timeout=timeout)
        if res.status_code == 200:
            data = res.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "success": True,
                "code": "checked",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            }
        elif res.status_code == 404:
            return {"success": False, "code": "not_found", "reason": "VirusTotal DB 미등록 도메인"}
        elif res.status_code == 429:
            _vt_backoff()
            return {"success": False, "code": "rate_limited", "reason": "HTTP 429"}
        else:
            return {"success": False, "code": "error", "reason": f"HTTP {res.status_code}"}
    except requests.exceptions.Timeout:
        return {"success": False, "code": "timeout", "reason": "API 응답 시간 초과"}
    except Exception as e:
        return {"success": False, "code": "error", "reason": str(e)}


def _query_external_parallel(host: str, max_budget_sec: float = 1.2) -> tuple:
    """RDAP와 VirusTotal을 병렬 실행하고 도메인 단위로 캐싱하여 응답 시간 상한을 보장.
    반환: (age_res, vt_res, cache_hit) — cache_hit 은 캐시에서 꺼냈으면 True, 실제로 조회했으면 False"""
    cached = _cache_get(host)
    if cached is not None:
        return cached[0], cached[1], True

    pool = ThreadPoolExecutor(max_workers=2)
    fut_rdap = pool.submit(check_domain_age_rdap, host, 0.8)
    fut_vt = pool.submit(check_virustotal_domain, host, 0.8)
    wait([fut_rdap, fut_vt], timeout=max_budget_sec)

    age_res = fut_rdap.result() if fut_rdap.done() and not fut_rdap.exception() else {"checked": False}
    vt_res = (
        fut_vt.result()
        if fut_vt.done() and not fut_vt.exception()
        else {"success": False, "code": "timeout", "reason": "병렬 조회 시간 상한 초과"}
    )
    pool.shutdown(wait=False, cancel_futures=True)

    # VirusTotal 이 일시 실패(429·분당 가드·시간 초과 등)한 결과는 캐시하지 않는다. 캐시하면 TTL 동안 같은 도메인이
    # VirusTotal 없이 판정돼 verified/unverified 상태가 달라진다. 키 미설정·DB 미등록은 재조회해도 같으므로 캐시한다.
    vt_stable = vt_res.get("success") or vt_res.get("code") in ("no_key", "not_found")
    if vt_stable and (age_res.get("checked") or vt_res.get("success")):
        _cache_put(host, (age_res, vt_res))
    return age_res, vt_res, False


# ==============================================================================
# 4. 핵심 4-Layer 정밀 검증 엔진
# ==============================================================================

def analyze_url(url: str, network: bool = True, max_budget_sec: float = 1.5) -> dict:
    """개별 URL 보안 분석 (4-Layer 정적 엔진 + 화이트리스트 + 병렬 RDAP/VT 연동)"""
    analysis_start = time.perf_counter()
    decoded_raw_url = unquote(url)

    initial_parsed = urlparse(decoded_raw_url if decoded_raw_url.startswith(('http://', 'https://')) else 'http://' + decoded_raw_url)
    initial_host = (initial_parsed.hostname or initial_parsed.netloc).lower()

    if is_trusted_official_domain(initial_host):
        total_latency = round((time.perf_counter() - analysis_start) * 1000, 2)
        return {
            "original_url": url,
            "final_url": url,
            "is_redirected": False,
            "risk_score": 0,
            "risk_level": "정상 (안전)",
            "risk_factors": ["공식 인증 도메인 화이트리스트 통과"],
            "virustotal": None,
            "vt_checked": False,
            "vt_info": "공식 화이트리스트 조기 통과로 외부 API 조회 생략",
            "vt_status": "skipped_whitelist",
            "latency_ms": total_latency,
            "timing_ms": total_latency,
            "external_mode": "network" if network else "offline",
            "cache_hit": None
        }

    is_known_shortener = (
        initial_host in SHORTENER_DOMAINS
        or any(initial_host.endswith('.' + s) for s in SHORTENER_DOMAINS)
    )

    if is_known_shortener and network:
        final_url = resolve_redirect(decoded_raw_url, timeout=min(0.7, max_budget_sec * 0.5))
    else:
        final_url = decoded_raw_url

    final_url = unquote(final_url)
    parsed = urlparse(final_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or parsed.netloc).lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full_target = f"{host}{path}?{query}"

    risk_factors = []
    risk_score = 0

    if is_ip_address(host):
        risk_factors.append("도메인 대신 숫자/변형 IP 주소 직접 사용")
        risk_score += 50

    host_parts = host.split('.')
    tld = host_parts[-1] if len(host_parts) > 1 else ''
    is_bad_tld = tld in SUSPICIOUS_TLDS
    if is_bad_tld:
        risk_factors.append(f"고위험 최상위 도메인(.{tld}) 사용")
        risk_score += 40

    if any(trusted in host for trusted in TRUSTED_DOMAINS) and not is_trusted_official_domain(host):
        risk_factors.append("공식 기관 도메인을 위장 도용한 서브도메인 사칭 구조 감지")
        risk_score += 50

    if is_known_shortener:
        risk_factors.append(f"추적 회피형 단축 URL({host}) 사용")
        risk_score += 35

    is_free_cloud = any(host == cloud or host.endswith('.' + cloud) for cloud in FREE_HOSTING_DOMAINS)
    if is_free_cloud:
        risk_factors.append(f"무료 클라우드/PaaS 호스팅 서비스({host}) 악용 감지")
        risk_score += 40

    dangerous_exts = ['.apk', '.exe', '.zip', '.rar', '.scr', '.bat', '.msi', '.dmg', '.ipa', '.jar']
    if any(ext in path or ext in query for ext in dangerous_exts):
        risk_factors.append("실행형/압축 악성 파일(.apk 등) 다운로드 유도 경로 감지")
        risk_score += 65

    if host.startswith('xn--') or '.xn--' in host:
        risk_factors.append("유사 문자 시각 기만(퓨니코드 호모그래프) 도메인 감지")
        risk_score += 50

    if '@' in final_url:
        risk_factors.append("URL 난독화를 위한 @ 기호 포함")
        risk_score += 35

    if host.count('-') >= 3:
        risk_factors.append("기관 사칭 기만 목적의 과도한 하이픈(-) 사용")
        risk_score += 25
    elif host.count('-') == 2:
        risk_factors.append("다중 하이픈(-) 도메인 구조 감지")
        risk_score += 15

    kr_second_level = ('.co.kr', '.or.kr', '.go.kr', '.ac.kr', '.ne.kr', '.re.kr', '.pe.kr')
    min_sub_parts = 5 if host.endswith(kr_second_level) else 4
    if len(host_parts) >= min_sub_parts and not is_ip_address(host):
        risk_factors.append("신뢰 기관 위장용 다중 서브도메인 사용")
        risk_score += 20

    if parsed.port and parsed.port not in [80, 443]:
        risk_factors.append(f"비표준 네트워크 포트({parsed.port}) 사용")
        risk_score += 25

    if scheme == 'http' and not is_trusted_official_domain(host):
        risk_score += 15
        risk_factors.append("보안 암호화(HTTPS)가 적용되지 않은 평문 연결")

    matched_kw = match_smart_keywords(full_target)
    if matched_kw:
        kw_preview = ', '.join(matched_kw[:4])
        if len(matched_kw) >= 2:
            risk_factors.append(f"비공식 경로 내 다중 사칭 키워드({kw_preview}) 집중 매칭")
            risk_score += 60
        else:
            risk_factors.append(f"비공식 경로 내 기관 사칭 의심 키워드({kw_preview}) 매칭")
            risk_score += 45

    if is_known_shortener and matched_kw:
        risk_factors.append("단축 URL과 사칭 키워드의 복합 악용 감지 (+30)")
        risk_score += 30
    elif is_bad_tld and matched_kw:
        risk_factors.append("고위험 도메인(.xyz/.top 등)과 사칭 키워드의 복합 악용 감지 (+20)")
        risk_score += 20
    elif is_free_cloud and matched_kw:
        risk_factors.append("무료 클라우드 호스팅과 사칭 키워드의 복합 악용 감지 (+25)")
        risk_score += 25

    vt_checked = False
    vt_info = ""
    vt_payload = None
    # vt_status: 'checked' 만 VirusTotal 결과가 근거로 쓰인 상태.
    #   skipped_* = 의도적 생략(실패 아님) / not_found·no_key·rate_limited·timeout·error = 외부 조회 미확인
    vt_status = "skipped_budget"
    cache_hit = None            # None: 외부 조회를 하지 않음 / True: 캐시에서 가져옴 / False: 실제로 조회함
    elapsed = time.perf_counter() - analysis_start
    remaining_budget = max(0.0, max_budget_sec - elapsed)

    if is_ip_address(host):
        vt_status = "skipped_ip"
        vt_info = "숫자 IP 주소 감지로 외부 API 조회 생략 (최적화)"
    elif not network:
        vt_status = "skipped_offline"
        vt_info = "1차 빠른 분석 모드 (외부 조회 생략)"
    elif risk_score >= 50:
        vt_status = "skipped_high_risk"
        vt_info = "자체 4-Layer 고위험 패턴 감지로 외부 API 조회 생략 (최적화)"
    elif remaining_budget <= 0.1:
        vt_status = "skipped_budget"
        vt_info = "응답 시간 상한 도달로 외부 조회 생략"
    else:
        age_res, vt_res, cache_hit = _query_external_parallel(host, max_budget_sec=remaining_budget)
        # 캐시에 code 없이 저장된 옛 값이 있어도 안전하도록 success 로 보정
        vt_status = vt_res.get("code") or ("checked" if vt_res.get("success") else "error")

        if age_res.get("checked") and age_res.get("is_new"):
            risk_factors.append(f"개설된 지 {age_res['age_days']}일 된 신규 등록 도메인 감지 (제로데이 피싱 의심)")
            risk_score += 45

        if vt_res.get("success"):
            vt_checked = True
            vt_payload = vt_res
            malicious_cnt = vt_res["malicious"]
            suspicious_cnt = vt_res["suspicious"]

            if malicious_cnt > 0:
                risk_factors.append(f"VirusTotal {malicious_cnt}개 보안 엔진에서 악성(Malicious) 판정")
                risk_score += 60
            elif suspicious_cnt > 0:
                risk_factors.append(f"VirusTotal {suspicious_cnt}개 보안 엔진에서 의심(Suspicious) 판정")
                risk_score += 30
            else:
                vt_info = "VirusTotal 분석 결과 정상 (Clean)"
        else:
            vt_info = f"VirusTotal 미조회 ({vt_res.get('reason', '알 수 없음')})"

    final_score = min(risk_score, 100)

    if final_score >= 75:
        risk_level = "사칭·스미싱 확실 (위험)"
    elif final_score >= 50:
        risk_level = "고위험 의심 (경고)"
    elif final_score >= 25:
        risk_level = "잠재적 위험 (주의)"
    else:
        risk_level = "정상 (안전)"

    total_latency = round((time.perf_counter() - analysis_start) * 1000, 2)

    return {
        "original_url": url,
        "final_url": final_url,
        "is_redirected": url != final_url,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_factors": risk_factors,
        "virustotal": vt_payload,
        "vt_checked": vt_checked,
        "vt_info": vt_info,
        "vt_status": vt_status,
        "latency_ms": total_latency,
        "timing_ms": total_latency,
        "external_mode": "network" if network else "offline",
        "cache_hit": cache_hit
    }


def check_message_urls(text: str, network: bool = True, max_total_sec: float = 1.5) -> dict:
    """문자 메시지 전체 URL 추출 및 종합 위험도 평가 (전체 시간 상한 1.5초)"""
    start_all = time.perf_counter()
    urls = extract_urls(text)

    if not urls:
        return {
            "has_url": False,
            "url_count": 0,
            "max_risk_score": 0,
            "results": [],
            "total_latency_ms": round((time.perf_counter() - start_all) * 1000, 2)
        }

    results = []
    for u in urls:
        rem = max(0.0, max_total_sec - (time.perf_counter() - start_all))
        results.append(analyze_url(u, network=network, max_budget_sec=rem))

    max_risk = max(r["risk_score"] for r in results)

    return {
        "has_url": True,
        "url_count": len(urls),
        "max_risk_score": max_risk,
        "results": results,
        "total_latency_ms": round((time.perf_counter() - start_all) * 1000, 2)
    }


if __name__ == "__main__":
    import json
    sample_sms = "[국제발신] 긴급생계지원금 한도조회 안내: http://me2.do/gov-loan-apply"
    print("--- 테스트 메시지 분석 시작 ---")
    analysis = check_message_urls(sample_sms)
    print(json.dumps(analysis, indent=2, ensure_ascii=False))