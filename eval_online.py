# -*- coding: utf-8 -*-
"""
온라인 평가 — 배포(또는 로컬) 서버의 /diagnose 를 그대로 호출한다. 즉 VirusTotal·RDAP·리다이렉트 추적이 실제로 도는 경로를 측정한다.
  python eval_online.py --base https://smishing-detector-91tv.onrender.com --expect-hash 83bd9dc
옵션
  --eval        평가셋 CSV (기본 data_prep/eval_set_121.csv)
  --only-url    링크 있는 행만 (외부 조회가 의미 있는 행. 기본 켜짐; 전체는 --all)
  --sleep       요청 사이 대기(초). VirusTotal 무료 키는 분당 4회라 기본 16초. 서버의 VT_MAX_PER_MIN 가드가 있어 0으로 해도 깨지진 않지만 vt_status 가 rate_limited 로 많이 나온다.
  --expect-hash 서버 응답의 commit_hash 가 이 값으로 시작하지 않으면 경고
결과: eval_online_result.csv + 콘솔 요약
핵심 확인: vt_status 분포에 'checked' 가 있어야 VirusTotal이 실제로 근거로 쓰인 것. 전부 no_key 면 Render 환경변수 이름 문제.
"""
import argparse, collections, csv, time
import requests

def ok(v, e):
    return {'안전': v == '안전', '주의': v == '주의', '주의이상': v in ('주의', '위험'), '위험': v == '위험'}[e]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='http://127.0.0.1:8001')
    ap.add_argument('--eval', default='data_prep/eval_set_121.csv')
    ap.add_argument('--all', action='store_true')
    ap.add_argument('--sleep', type=float, default=16.0)
    ap.add_argument('--expect-hash', default='')
    ap.add_argument('--out', default='eval_online_result.csv')
    a = ap.parse_args()

    with open(a.eval, encoding='utf-8-sig', newline='') as f:
        ev = list(csv.DictReader(f))
    if not a.all:
        ev = [r for r in ev if str(r['has_url']).lower() == 'true']
    s = requests.Session()
    print(f'서버 깨우는 중… (콜드 스타트 최대 60초)')
    h = s.get(a.base + '/', timeout=90).json()
    print('commit_hash =', h.get('commit_hash'), '| model_loaded =', h.get('model_loaded'))
    if a.expect_hash and not str(h.get('commit_hash', '')).startswith(a.expect_hash):
        print(f'!! 기대한 배포 해시 {a.expect_hash} 와 다릅니다. 이 결과는 최종 배포본의 근거가 아닙니다.')

    rows = []
    for i, r in enumerate(ev, 1):
        t0 = time.perf_counter()
        try:
            d = s.post(a.base + '/diagnose', json={'message': r['content']}, timeout=40).json()
        except Exception as e:
            d = {'verdict': '요청실패', 'error': str(e)}
        ms = (time.perf_counter() - t0) * 1000
        ext = d.get('external_lookup') or {}
        rows.append({
            'id': r['id'], 'category': r['category'], 'label': r['label_name'], 'expected': r['expected_verdict'],
            'verdict': d.get('verdict'), 'match': ok(d.get('verdict') or '', r['expected_verdict']),
            'link_status': d.get('link_status'), 'vt_statuses': '|'.join(map(str, ext.get('vt_statuses', []))),
            'cache_hit': d.get('cache_hit'), 'analysis_failed': d.get('analysis_failed'),
            'server_ms': d.get('response_time_ms'), 'client_ms': round(ms, 1), 'commit_hash': d.get('commit_hash'),
            'content': r['content'][:80]})
        print(f'[{i}/{len(ev)}] {r["expected_verdict"]}→{d.get("verdict")} vt={rows[-1]["vt_statuses"] or "-"} {ms:.0f}ms')
        if a.sleep and i < len(ev):
            time.sleep(a.sleep)

    with open(a.out, 'w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)

    n = len(rows)
    print(f'\n== 온라인 평가 {n}건 | 기대판정 일치 {sum(r["match"] for r in rows)}/{n} ({sum(r["match"] for r in rows)/n:.0%})')
    print('분석 실패:', sum(1 for r in rows if r['analysis_failed']), '건')
    c = collections.Counter(v for r in rows for v in r['vt_statuses'].split('|') if v)
    print('vt_status 분포:', dict(c))
    if not c.get('checked'):
        print('!! vt_status=checked 가 0건입니다. VirusTotal 이 근거로 쓰이지 않았으니 환경변수 VIRUSTOTAL_API_KEY(1번)를 먼저 확인하세요.')
    for r in rows:
        if not r['match']:
            print(f'  불일치 [{r["expected"]}→{r["verdict"]}] vt={r["vt_statuses"]} | {r["content"]}')
    print('상세:', a.out)

if __name__ == '__main__':
    main()
