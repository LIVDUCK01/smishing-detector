# -*- coding: utf-8 -*-
"""시연·발표 직전 서버 워밍업 (Render 무료 플랜은 15분 무요청 시 휴면, 첫 요청 약 30~50초).
1) GET / 을 응답이 올 때까지 재시도 (서버 기동 대기)
2) 대표 문자를 /diagnose 로 몇 건 보내 모델과 도메인 캐시를 데운다 (캐시는 메모리라 서버가 재시작되면 사라짐)

  python warmup.py
  python warmup.py --base https://smishing-detector-91tv.onrender.com --expect-hash 83bd9dc
  python warmup.py --msgs demo_messages.txt      # 시연에 쓸 문자(한 줄에 하나)를 미리 조회해 캐시를 채운다

주의: VirusTotal 무료 키는 분당 4회라서, 외부 조회가 필요한 문자는 기본 16초 간격으로 보낸다(--sleep).
"""
import argparse, sys, time
import requests

DEFAULT_MSGS = [
    '[Web발신] 안녕하세요, 오늘 회의는 3시에 시작합니다.',                      # 링크 없음 (모델만 데움)
    '[국민은행] 고객님의 계좌 정보가 변경되었습니다. https://www.kbstar.com',    # 공식 도메인 (화이트리스트 경로)
    '[CJ대한통운] 고객님의 택배가 주소 오류로 반송 처리되었습니다. http://dummy-parcel-addr.xyz',  # 고위험 (정적 규칙 경로)
]


def wake(base, tries, wait):
    s = requests.Session()
    t0 = time.perf_counter()
    for i in range(1, tries + 1):
        try:
            r = s.get(base + '/', timeout=wait)
            if r.status_code == 200:
                d = r.json()
                print(f'[{time.perf_counter() - t0:5.1f}s] 서버 응답 (시도 {i}) model_loaded={d.get("model_loaded")} commit_hash={d.get("commit_hash")}')
                return s, d
            print(f'[{time.perf_counter() - t0:5.1f}s] HTTP {r.status_code}, 다시 시도 ({i}/{tries})')
        except Exception as e:
            print(f'[{time.perf_counter() - t0:5.1f}s] 대기 중… ({i}/{tries}) {type(e).__name__}')
        time.sleep(3)
    return s, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='https://smishing-detector-91tv.onrender.com')
    ap.add_argument('--msgs', default='', help='시연용 문자 파일(UTF-8, 한 줄에 한 건)')
    ap.add_argument('--sleep', type=float, default=16.0, help='문자 사이 대기(초)')
    ap.add_argument('--tries', type=int, default=20)
    ap.add_argument('--expect-hash', default='')
    a = ap.parse_args()
    base = a.base.rstrip('/')

    s, info = wake(base, a.tries, 30)
    if not info:
        print('!! 서버가 응답하지 않습니다. Render 대시보드에서 상태와 로그를 확인하세요.')
        return 1
    if not info.get('model_loaded'):
        print('!! model_loaded=false. 서버 로그를 확인하세요.')
        return 1
    if a.expect_hash and not str(info.get('commit_hash', '')).startswith(a.expect_hash):
        print(f'!! 배포 해시가 기대값({a.expect_hash})과 다릅니다: {info.get("commit_hash")}')

    msgs = DEFAULT_MSGS
    if a.msgs:
        with open(a.msgs, encoding='utf-8-sig') as f:
            msgs = [ln.strip() for ln in f if ln.strip()]
    print(f'\n워밍업 문자 {len(msgs)}건 전송')
    bad = 0
    for i, m in enumerate(msgs, 1):
        t0 = time.perf_counter()
        try:
            r = s.post(base + '/diagnose', json={'message': m}, timeout=40)
            d = r.json()
            ms = (time.perf_counter() - t0) * 1000
            print(f'[{i}/{len(msgs)}] HTTP {r.status_code} verdict={d.get("verdict")} server={d.get("response_time_ms")}ms client={ms:.0f}ms cache_hit={d.get("cache_hit")} | {m[:30]}')
            if r.status_code != 200 or d.get('analysis_failed'):
                bad += 1
        except Exception as e:
            bad += 1
            print(f'[{i}/{len(msgs)}] 실패: {e}')
        if a.sleep and i < len(msgs):
            time.sleep(a.sleep)
    print('\n워밍업 완료.' if not bad else f'\n워밍업 완료 (문제 {bad}건 — 위 로그 확인)')
    return 0 if not bad else 1


if __name__ == '__main__':
    sys.exit(main())
