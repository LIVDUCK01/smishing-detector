# -*- coding: utf-8 -*-
"""우회 기법 강건성 실험: 링크 있는 스미싱 문자에 우회 변형을 가했을 때 탐지율이 어떻게 변하는지 측정(오프라인).
프로젝트 루트에서 실행:  python robust_eval.py --eval data_prep/eval_blind.csv
"""
import argparse, os, re, sys
import pandas as pd, joblib
sys.path.insert(0, os.getcwd())
from evaluate import load_checker, KEYWORDS
from hybrid_logic import decide
try:
    from normalize_detect import normalize_for_detection
except ImportError:
    normalize_for_detection = None

KEYS = ['택배', '배송', '반송', '주소', '확인', '인증', '결제', '승인', '계좌', '대출', '과태료', '환급', '지원금', '통지서',
        '건강검진', '청첩장', '부고', '설치', '즉시', '취소', '신청', '발송', '조회', '미수령', '재배송']
CHO = 'ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ'
JUNG = 'ㅏㅐㅑㅒㅓㅔㅕㅖㅗㅘㅙㅚㅛㅜㅝㅞㅟㅠㅡㅢㅣ'
JONG = ' ㄱㄲㄳㄴㄵㄶㄷㄹㄺㄻㄼㄽㄾㄿㅀㅁㅂㅄㅅㅆㅇㅈㅊㅋㅌㅍㅎ'
URL_RE = re.compile(r'(https?://\S+|www\.\S+)', re.I)


def jamo(ch):
    c = ord(ch) - 0xAC00
    if not 0 <= c < 11172:
        return ch
    return CHO[c // 588] + JUNG[(c % 588) // 28] + (JONG[c % 28] if c % 28 else '')


def each_key(t, f):
    pat = re.compile('|'.join(sorted(KEYS, key=len, reverse=True)))
    return pat.sub(lambda m: f(m.group(0)), t)


def to_full(s):
    return ''.join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in s)


T = {
    '특수문자 삽입 (과.태.료)': lambda t: each_key(t, lambda k: '.'.join(k)),
    '공백 삽입 (택 배)': lambda t: each_key(t, lambda k: ' '.join(k)),
    '자모 분리 (택ㅂㅐ)': lambda t: each_key(t, lambda k: k[0] + jamo(k[1]) + k[2:]),
    'URL 난독화 (hxxp, [.])': lambda t: URL_RE.sub(lambda m: m.group(0).replace('http', 'hxxp').replace('.', '[.]'), t),
    'URL 공백 (h t t p://)': lambda t: URL_RE.sub(lambda m: re.sub(r'^(https?)(://)', lambda x: ' '.join(x.group(1)) + x.group(2), m.group(0)), t),
    'URL 전각문자': lambda t: URL_RE.sub(lambda m: to_full(m.group(0)), t),
    'URL 스킴 제거 (도메인만)': lambda t: URL_RE.sub(lambda m: re.sub(r'^https?://', '', m.group(0)), t),
}
T['복합 (자모+URL 난독화)'] = lambda t: T['URL 난독화 (hxxp, [.])'](T['자모 분리 (택ㅂㅐ)'](t))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--eval', default='data_prep/eval_blind.csv')
    ap.add_argument('--out', default='.')
    ap.add_argument('--normalize', action='store_true', help='탐지 전 URL 난독화 정규화(normalize_detect.py) 적용')
    a = ap.parse_args()
    ev = pd.read_csv(a.eval, encoding='utf-8-sig')
    ev = ev[(ev.label_name == '스미싱') & (ev.has_url.astype(str) == 'True')]
    mod = load_checker('url_checker.py', False)
    model, vec = joblib.load('model.pkl'), joblib.load('vectorizer.pkl')
    cl = list(model.classes_)
    col = cl.index(2) if len(cl) > 2 else cl.index(1)
    strip = mod.strip_urls_for_ml

    def judge(t):
        if a.normalize:
            t = normalize_for_detection(t)
        ml = float(model.predict_proba(vec.transform([strip(t)]))[0][col] * 100)
        ur = mod.check_message_urls(t, network=False)
        h = decide(ml, ur.get('has_url', False), ur.get('max_risk_score', 0), ur.get('results', []), text=t)
        return {'키워드': '주의' if any(k in t for k in KEYWORDS) else '안전',
                'ML단독': '위험' if ml >= 70 else ('주의' if ml >= 35 else '안전'),
                '하이브리드': h['verdict'], 'has_url': ur.get('has_url', False)}

    rows = []
    variants = [('원문(변형 없음)', lambda t: t)] + list(T.items())
    for name, f in variants:
        for _, r in ev.iterrows():
            t2 = f(r.content)
            j = judge(t2)
            rows.append({'변형': name, 'id': r.id, 'changed': t2 != r.content, **j, 'text': t2})
    d = pd.DataFrame(rows)
    d.to_csv(os.path.join(a.out, 'robust_detail.csv'), index=False, encoding='utf-8-sig')
    out = []
    for name, _ in variants:
        g = d[d.변형 == name]
        out.append({'변형': name, '건수': len(g), '실제로 바뀐 건수': int(g.changed.sum()),
                    '키워드 탐지율': f'{(g.키워드 != "안전").mean():.0%}',
                    'ML단독 탐지율': f'{(g.ML단독 != "안전").mean():.0%}',
                    '하이브리드 탐지율(주의이상)': f'{(g.하이브리드 != "안전").mean():.0%}',
                    '하이브리드 위험판정률': f'{(g.하이브리드 == "위험").mean():.0%}',
                    'URL 인식률': f'{g.has_url.mean():.0%}'})
    res = pd.DataFrame(out)
    res.to_csv(os.path.join(a.out, 'robust_summary.csv'), index=False, encoding='utf-8-sig')
    print(f'대상: 링크 있는 스미싱 {len(ev)}건 ({a.eval}) | 오프라인(정적 규칙)\n')
    print(res.to_string(index=False))


if __name__ == '__main__':
    main()
