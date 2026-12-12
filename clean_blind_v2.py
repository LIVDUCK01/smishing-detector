# -*- coding: utf-8 -*-
"""
eval_blind_v2.csv 측정 전 정리 (규칙·코드는 건드리지 않고 데이터 형식만 바로잡는다)
  1) [https://x](https://x) 마크다운 링크 → https://x  (복사 과정에서 생긴 서식. 그대로면 URL이 2번 잡힘)
  2) 기존 평가셋(eval_blind.csv, eval_set_121.csv 등)과 문구가 겹치는 행 제외
실행(프로젝트 루트):  python clean_blind_v2.py
출력: data_prep/eval_blind_v2_clean.csv + 변경 내역 콘솔 출력
"""
import csv, glob, re, os

SRC = os.path.join('data_prep', 'eval_blind_v2.csv')
DST = os.path.join('data_prep', 'eval_blind_v2_clean.csv')
MD = re.compile(r'\[(https?://[^\]\s]+)\]\((https?://[^)\s]+)\)')
norm = lambda t: re.sub(r'\s+', '', t)

def load(p):
    with open(p, encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

rows = load(SRC)
seen = set()
for p in glob.glob(os.path.join('data_prep', '*.csv')) + glob.glob('*.csv'):
    if os.path.basename(p).startswith('eval_blind_v2'):
        continue
    try:
        for r in load(p):
            t = r.get('content') or r.get('text')
            if t:
                seen.add(norm(MD.sub(r'\1', t)))
    except Exception:
        pass

out, md_fixed, dropped = [], 0, []
for r in rows:
    t = r['content']
    t2 = MD.sub(r'\1', t)
    if t2 != t:
        md_fixed += 1
    if norm(t2) in seen:
        dropped.append(r['id']); continue
    r['content'] = t2
    out.append(r)

with open(DST, 'w', encoding='utf-8-sig', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader(); w.writerows(out)
print(f'원본 {len(rows)}건 → 정리본 {len(out)}건')
print(f'마크다운 링크 {md_fixed}건 복원, 기존 세트와 겹쳐 제외한 id: {dropped}')
