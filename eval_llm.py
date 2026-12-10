# -*- coding: utf-8 -*-
"""
LLM zero-shot 판정 비교 스크립트 (오프라인 비교용 — 실시간 서버 경로에는 넣지 않는다)

  같은 평가셋을 LLM 에게 '예시 없이(zero-shot)' 판정시키고, evaluate.py 와 같은 지표로 채점한다.
  문자 본문만 모델에 보낸다(정답 라벨·카테고리는 보내지 않는다).

프로젝트 루트에서 실행:
  # 1) API 로 자동 실행 (키는 환경변수로. 코드·레포에 절대 넣지 말 것)
  PowerShell:  $env:ANTHROPIC_API_KEY="키"
               python eval_llm.py --provider anthropic --model <모델명> --eval data_prep/eval_blind.csv
  지원: anthropic(ANTHROPIC_API_KEY) / openai(OPENAI_API_KEY, --base-url 로 호환 서비스도 가능) / gemini(GEMINI_API_KEY)

  # 2) API 가 없을 때: 웹 채팅에 붙여넣는 수동 방식
  python eval_llm.py --eval data_prep/eval_blind.csv --export-prompts prompts.txt     # 프롬프트 파일 생성
  (prompts.txt 의 내용을 채팅에 붙여넣고, 답을 answers.txt 로 저장: 한 줄에 "번호 판정")
  python eval_llm.py --eval data_prep/eval_blind.csv --import-preds answers.txt       # 채점

옵션: --limit N(앞 N건만 시험 실행)  --delay 초(호출 간격)  --exclude-category 링크없음(기본, 빈 문자열이면 제외 안 함)
      --no-temperature (temperature 인자를 받지 않는 모델용)
결과: llm_<provider>_<평가셋이름>.csv (문자별 판정·지연 시간·원문 응답) + 콘솔 요약표
※ 외부 API 로 문자 본문이 전송된다. 평가셋은 가상 도메인이지만, 실제 사용자 문자는 보내지 말 것.
"""
import argparse, os, re, statistics, sys, time
import pandas as pd
import requests

SYSTEM_PROMPT = """너는 휴대폰으로 받은 문자 메시지를 분류하는 분류기다. 아래 기준으로 문자 하나를 판정하고, 판정 단어 하나만 출력한다.

- 안전: 정상 문자 (실제 서비스의 알림, 카드·은행 승인·입출금 알림, 인증번호, 예약·공지, 일상 대화)
- 주의: 스팸·광고 (도박, 구인·재택알바, 대출·투자 광고 등). 귀찮은 문자지만 금전·정보를 빼내려는 사칭은 아닌 것
- 위험: 스미싱. 택배·금융사·기관·지인 등을 사칭해 링크 클릭, 앱 설치, 송금, 개인정보 입력을 유도하는 것

문자에 적힌 내용만 보고 판단한다. 링크나 발신자가 사칭하는 기관의 공식 주소처럼 보이는지도 판단 근거로 삼는다.
출력은 반드시 '안전', '주의', '위험' 중 정확히 한 단어만 쓴다. 설명은 쓰지 않는다."""

VERDICTS = ('안전', '주의', '위험')
EXPECT_MAP = {'안전': '안전', '주의': '주의이상', '주의이상': '주의이상', '위험': '위험'}


def user_prompt(content):
    return f"문자 메시지:\n{content}\n\n판정(안전/주의/위험 중 한 단어):"


def parse_verdict(text):
    if not text:
        return None
    t = re.sub(r'[\s\.\,\!\'\"`*\[\]()]+', '', text)
    if t in VERDICTS:
        return t
    m = re.search(r'(안전|주의|위험)', text)
    return m.group(1) if m else None


def _post(url, headers, payload, tries=3):
    """일시 오류(429/5xx)는 간격을 두고 최대 tries번까지만 시도한다. 실패하면 서버가 준 오류 내용을 그대로 예외로 올린다."""
    for i in range(tries):
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=90)
        except requests.RequestException:
            if i == tries - 1:
                raise
            time.sleep(2 ** (i + 1))
            continue
        if r.status_code in (429, 500, 502, 503, 529) and i < tries - 1:
            ra = r.headers.get('Retry-After', '')
            wait = float(ra) if ra.replace('.', '', 1).isdigit() else (15 * (i + 1) if r.status_code == 429 else 2 ** (i + 2))
            time.sleep(min(wait, 60))
            continue
        if not r.ok:
            raise RuntimeError(f'{r.status_code} {r.text[:300]}')
        return r.json()


def call_anthropic(a, content):
    payload = {'model': a.model, 'max_tokens': 16, 'system': SYSTEM_PROMPT,
               'messages': [{'role': 'user', 'content': user_prompt(content)}]}
    if not a.no_temperature:
        payload['temperature'] = 0
    j = _post('https://api.anthropic.com/v1/messages',
              {'x-api-key': os.environ['ANTHROPIC_API_KEY'], 'anthropic-version': '2023-06-01'}, payload)
    return ''.join(b.get('text', '') for b in j.get('content', []))


def call_openai(a, content):
    base = (a.base_url or 'https://api.openai.com/v1').rstrip('/')
    payload = {'model': a.model, 'messages': [{'role': 'system', 'content': SYSTEM_PROMPT},
                                              {'role': 'user', 'content': user_prompt(content)}]}
    if not a.no_temperature:
        payload['temperature'] = 0
    j = _post(base + '/chat/completions', {'Authorization': 'Bearer ' + os.environ['OPENAI_API_KEY']}, payload)
    return j['choices'][0]['message']['content']


def call_gemini(a, content):
    """REST(generateContent) 방식. google_search 등 도구는 켜지 않는다(zero-shot 공정성)."""
    payload = {'systemInstruction': {'parts': [{'text': SYSTEM_PROMPT}]},
               'contents': [{'role': 'user', 'parts': [{'text': user_prompt(content)}]}]}
    gc = {}
    if not a.no_temperature:
        gc['temperature'] = 0
    if a.thinking_level:
        gc['thinkingConfig'] = {'thinkingLevel': a.thinking_level}
    if gc:
        payload['generationConfig'] = gc
    j = _post(f'https://generativelanguage.googleapis.com/v1beta/models/{a.model}:generateContent',
              {'x-goog-api-key': os.environ['GEMINI_API_KEY']}, payload)
    try:
        text = ''.join(p.get('text', '') for p in j['candidates'][0]['content']['parts'])
    except (KeyError, IndexError):
        text = ''
    if not text.strip():      # 빈 응답이면 원인을 볼 수 있게 응답 원문 일부를 남긴다
        return 'EMPTY ' + str(j)[:400]
    return text


def call_gemini_sdk(a, content):
    """google-genai SDK(interactions) 방식. pip install google-genai 필요. 도구(google_search)는 켜지 않는다."""
    from google import genai
    if not hasattr(call_gemini_sdk, 'client'):
        call_gemini_sdk.client = genai.Client(api_key=os.environ.get('GEMINI_API_KEY'))
    cfg = {'max_output_tokens': 1024}
    if a.thinking_level:
        cfg['thinking_level'] = a.thinking_level
    it = call_gemini_sdk.client.interactions.create(
        model=a.model if a.model.startswith('models/') else 'models/' + a.model,
        input=SYSTEM_PROMPT + '\n\n' + user_prompt(content), generation_config=cfg)
    return str(it.steps[-1])


def call_mock(a, content):
    """파이프라인 점검용 가짜 판정. 결과에 의미 없음(발표 수치로 쓰지 말 것)."""
    return '위험' if re.search(r'https?://\S+\.(top|xyz|cc|site|online|kr)', content) else '안전'


PROVIDERS = {'anthropic': call_anthropic, 'openai': call_openai, 'gemini': call_gemini,
             'gemini-sdk': call_gemini_sdk, 'mock': call_mock}


def ok(verdict, expected):
    return {'안전': verdict == '안전', '주의이상': verdict in ('주의', '위험'), '위험': verdict == '위험'}[expected]


def load_eval(a):
    ev = pd.read_csv(a.eval, encoding='utf-8-sig')
    ev['expected'] = ev['expected_verdict'].map(EXPECT_MAP)
    if a.exclude_category:
        ev = ev[~ev['category'].astype(str).str.contains(a.exclude_category)]
    if a.limit:
        ev = ev.head(a.limit)
    return ev.reset_index(drop=True)


def summarize(df, title):
    failed = df[df['pred'].isna()]
    d = df[df['pred'].notna()].copy()             # 파싱 실패 건은 채점에서 제외하고 따로 센다
    if failed is not None and len(failed):
        print(f"\n!! 판정 파싱 실패 {len(failed)}건 (전체 {len(df)}건) — 아래 수치는 파싱된 {len(d)}건 기준")
        for _, r in failed.head(3).iterrows():
            print(f"   id {r['id']} 원문 응답: {str(r.get('raw'))[:200]!r}")
    if not len(d):
        print('채점할 판정이 없습니다.')
        return
    y = (d['expected'] != '안전')
    p = (d['pred'] != '안전')
    tp, fp, fn, tn = int((y & p).sum()), int((~y & p).sum()), int((y & ~p).sum()), int((~y & ~p).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    normal, bad = d[d['expected'] == '안전'], d[d['expected'] != '안전']
    print(f'\n=== {title} | {len(d)}건 (정상 {len(normal)}, 스팸·스미싱 {len(bad)}) ===')
    print(f"기대판정 일치율(3단계)        {d.apply(lambda r: ok(r['pred'], r['expected']), axis=1).mean():.1%}")
    print(f"정상 오탐률(주의이상)         {(normal['pred'] != '안전').mean():.1%}")
    print(f"정상 위험오탐률               {(normal['pred'] == '위험').mean():.1%}")
    print(f"스팸·스미싱 탐지율(주의이상)  {(bad['pred'] != '안전').mean():.1%}")
    print(f"[이진] Accuracy {(tp + tn) / len(d):.3f} | Precision {prec:.3f} | Recall {rec:.3f} | F1 {f1:.3f} | FP {fp} | FN {fn}")
    if 'latency_ms' in d and d['latency_ms'].notna().any():
        lat = d['latency_ms'].dropna().tolist()
        q = statistics.quantiles(lat, n=20)[18] if len(lat) >= 20 else max(lat)
        print(f'응답시간(ms)  p50 {statistics.median(lat):.0f} | p95 {q:.0f} | max {max(lat):.0f}   ※ 호출 환경·네트워크에 따라 달라짐')
    wrong = d[~d.apply(lambda r: ok(r['pred'], r['expected']), axis=1)]
    if len(wrong):
        print(f'\n[기대와 다른 {len(wrong)}건]')
        for _, r in wrong.iterrows():
            print(f"  [{r['expected']}→{r['pred']}] {str(r['content'])[:70]}")


def run_api(a, ev):
    fn = PROVIDERS[a.provider]
    rows, consec = [], 0
    try:
        for n, (_, r) in enumerate(ev.iterrows(), 1):
            t0 = time.perf_counter()
            for attempt in range(1 + a.parse_retries):
                try:
                    raw = fn(a, r['content'])
                except Exception as e:                       # 호출 오류는 여기서 다시 보내지 않는다(_post 가 이미 재시도함)
                    raw = f'ERROR: {e}'
                    break
                v = parse_verdict(raw)                       # 응답은 왔는데 판정을 못 읽은 경우만 다시 시도
                if v is not None:
                    break
            v = parse_verdict(raw) if not raw.startswith('ERROR') else None
            ms = (time.perf_counter() - t0) * 1000
            rows.append({'id': r['id'], 'category': r.get('category'), 'content': r['content'], 'expected': r['expected'],
                         'pred': v, 'pred_raw_failed': int(v is None), 'latency_ms': round(ms, 1), 'raw': raw})
            print(f"\r진행 {n}/{len(ev)}", end='', flush=True)
            consec = consec + 1 if raw.startswith('ERROR') else 0
            if consec >= a.max_errors:
                print(f"\n연속 {consec}건 호출 오류로 중단합니다 (한도 초과/서버 과부하 가능). 마지막 오류:\n  {raw[:300]}")
                print("잠시(몇 분) 기다린 뒤 --resume 을 붙여 다시 실행하면 성공한 건은 건너뛰고 이어서 돌립니다.")
                break
            if a.delay:
                time.sleep(a.delay)
    except KeyboardInterrupt:
        print('\n중단됨 — 지금까지의 결과만 채점합니다.')
    print()
    return pd.DataFrame(rows)


def export_prompts(a, ev):
    lines = [SYSTEM_PROMPT, '', '아래 문자들을 각각 독립적으로 판정해 주세요. 답은 한 줄에 "번호 판정" 형식으로만 써 주세요.',
             '(예시 형식: 12 안전)', '']
    for _, r in ev.iterrows():
        lines.append(f"{r['id']}. {str(r['content']).strip()}")
    with open(a.export_prompts, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    print(f'{len(ev)}건을 {a.export_prompts} 로 저장했습니다. 50건 이하로 나눠 붙여넣으면 안정적입니다.')


def import_preds(a, ev):
    pred = {}
    for line in open(a.import_preds, encoding='utf-8-sig'):
        m = re.match(r'^\s*(\d+)\s*[\.\,\:\)\-\s]\s*(안전|주의|위험)', line)
        if m:
            pred[int(m.group(1))] = m.group(2)
    ev = ev.copy()
    ev['pred'] = ev['id'].astype(int).map(pred)
    ev['pred_raw_failed'] = ev['pred'].isna().astype(int)
    ev['latency_ms'] = None
    return ev[['id', 'category', 'content', 'expected', 'pred', 'pred_raw_failed', 'latency_ms']]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--eval', default='data_prep/eval_blind.csv')
    ap.add_argument('--provider', choices=list(PROVIDERS), default=None)
    ap.add_argument('--model', default=None)
    ap.add_argument('--base-url', default=None, help='openai 호환 서비스 주소 (예: https://.../v1)')
    ap.add_argument('--delay', type=float, default=0.0)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--exclude-category', default='링크없음')
    ap.add_argument('--no-temperature', action='store_true')
    ap.add_argument('--thinking-level', default=None, help='gemini 추론 수준 (예: low). 낮추면 빨라진다')
    ap.add_argument('--parse-retries', type=int, default=1, help='응답은 왔지만 판정을 못 읽었을 때 재시도 횟수')
    ap.add_argument('--max-errors', type=int, default=3, help='연속 호출 오류가 이 횟수에 이르면 중단')
    ap.add_argument('--resume', action='store_true', help='이전 결과 파일에서 성공한 건은 건너뛰고 이어서 실행')
    ap.add_argument('--export-prompts', default=None)
    ap.add_argument('--import-preds', default=None)
    ap.add_argument('--out', default='.')
    a = ap.parse_args()

    ev = load_eval(a)
    if a.export_prompts:
        return export_prompts(a, ev)
    if a.import_preds:
        res, tag = import_preds(a, ev), 'manual'
    else:
        if not a.provider:
            sys.exit('--provider(anthropic/openai/gemini) 를 지정하거나, API 가 없으면 --export-prompts / --import-preds 를 쓰세요.')
        if a.provider != 'mock' and not a.model:
            sys.exit('--model 을 지정하세요 (사용하는 서비스의 모델명).')
        tag = a.provider
        out0 = os.path.join(a.out, f'llm_{tag}_{os.path.splitext(os.path.basename(a.eval))[0]}.csv')
        prior = None
        if a.resume and os.path.exists(out0):
            old = pd.read_csv(out0, encoding='utf-8-sig')
            prior = old[old['pred'].notna()]
            ev = ev[~ev['id'].isin(prior['id'])]
            print(f'이전 결과 {len(prior)}건은 건너뛰고 나머지 {len(ev)}건을 실행합니다.')
        res = run_api(a, ev)
        if prior is not None:
            res = pd.concat([prior, res], ignore_index=True)
    name = os.path.splitext(os.path.basename(a.eval))[0]
    out = os.path.join(a.out, f'llm_{tag}_{name}.csv')
    res.to_csv(out, index=False, encoding='utf-8-sig')
    summarize(res, f'LLM zero-shot ({tag}{"/" + a.model if a.model else ""}) · {name}')
    print(f'\n상세 결과: {out}')


if __name__ == '__main__':
    main()
