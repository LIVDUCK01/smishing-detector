# -*- coding: utf-8 -*-
"""탐지용 문자 정규화: URL 난독화(hxxp, [.], 전각 문자, 'h t t p://')를 풀어서 URL 추출기가 인식하게 한다.
원문(화면 표시·기록용)은 그대로 두고, URL 추출과 문구 ML 입력에만 정규화한 문자열을 쓴다.
한글 자모(ㅂㅐ 등)는 건드리지 않는다(NFKC 를 쓰면 자모가 바뀌므로 전각 ASCII 만 반각으로 바꾼다)."""
import re

_DEFANG = [(re.compile(r'hxxp', re.I), 'http'), (re.compile(r'\[\s*\.\s*\]|\(\s*\.\s*\)|\[dot\]|\(dot\)', re.I), '.'),
           (re.compile(r'\[\s*:\s*\]'), ':')]
_SPACED_SCHEME = re.compile(r'h\s*t\s*t\s*p\s*(s?)\s*:\s*/\s*/', re.I)


def normalize_for_detection(text: str) -> str:
    t = ''.join(chr(ord(c) - 0xFEE0) if 0xFF01 <= ord(c) <= 0xFF5E else c for c in text)   # 전각 ASCII → 반각
    for pat, rep in _DEFANG:
        t = pat.sub(rep, t)
    return _SPACED_SCHEME.sub(lambda m: 'http' + m.group(1).lower() + '://', t)
