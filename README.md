# SMS GUARD ? 실시간 하이브리드 스미싱 탐지 시스템

URL 정적 규칙·화이트리스트 검증(`url_checker.py`)과 문구 머신러닝(`model.pkl`), 계층형 판정 로직(`hybrid_logic.py`)을 결합한 실시간 스미싱 탐지 API 및 웹 서비스입니다.

## 1. 환경 설치

### 서버 구동용 (Render 배포 및 로컬 API 실행)
```bash
pip install -r requirements.txt

### 우회 기법 강건성 평가 (`robust_eval.py`)
URL 난독화(`hxxp`, `[.]`, 전각 문자 등) 및 문구 변형에 대한 탐지율 변화를 측정합니다.
```bash
# 정규화 적용 전 기준 측정
python robust_eval.py --eval data_prep/eval_blind.csv

# URL 난독화 정규화(normalize_detect.py) 적용 후 측정
python robust_eval.py --eval data_prep/eval_blind.csv --normalize