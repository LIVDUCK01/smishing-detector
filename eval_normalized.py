# -*- coding: utf-8 -*-
"""
evaluate.py 와 같은 표를 '서버와 같은 경로'로 뽑는다: main_hybrid.py 처럼 판정 전에 normalize_for_detection 을 적용한다.
  (ML 입력, URL 검사, decide 의 text 모두 정규화된 문자 사용. 탐지 규칙·코드는 건드리지 않는다 — evaluate.py 를 그대로 불러 쓴다.)
프로젝트 루트에서:
  python eval_normalized.py --eval data_prep\\eval_blind_v2_linked.csv --out $env:TEMP
인자는 evaluate.py 와 같다(--eval, --out, --online ...).
"""
import sys, os
sys.path.insert(0, os.getcwd())
import evaluate
from normalize_detect import normalize_for_detection as nz

_orig_load = evaluate.load_checker
_orig_decide = evaluate.decide


def load_checker(path, online):
    mod = _orig_load(path, online)
    chk, strip = mod.check_message_urls, mod.strip_urls_for_ml
    mod.check_message_urls = lambda t, *a, **k: chk(nz(t), *a, **k)
    mod.strip_urls_for_ml = lambda t: strip(nz(t))
    return mod


evaluate.load_checker = load_checker
evaluate.decide = lambda ml, hu, us, det, text='': _orig_decide(ml, hu, us, det, text=nz(text))

if __name__ == '__main__':
    print('[서버 경로: 판정 전 normalize_for_detection 적용]')
    evaluate.main()
