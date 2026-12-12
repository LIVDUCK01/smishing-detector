# SMS GUARD — 실시간 하이브리드 스미싱 탐지 시스템

URL 정적 규칙·화이트리스트 검증(`url_checker.py`)과 문구 머신러닝(`model.pkl`), 계층형 판정 로직(`hybrid_logic.py`)을 결합한 실시간 스미싱 탐지 API 및 웹 서비스입니다.

- 데이터 출처·정제 과정·라벨 기준 상세 문서: [`data_prep/DATASET_GUIDE.md`](data_prep/DATASET_GUIDE.md)

## 1. 환경 설치

### 서버 구동용 (Render 배포 및 로컬 API 실행)
```bash
pip install -r requirements.txt
```

### 평가 스크립트용
평가 스크립트(`evaluate.py`, `eval_llm.py`, `robust_eval.py`)는 pandas가 필요합니다.
```bash
pip install -r requirements-eval.txt
```

## 2. 서버 실행 방법

### 로컬 API 서버 실행 (`main_hybrid.py`)
```bash
uvicorn main_hybrid:app --host 0.0.0.0 --port 8001
```
- 기본 엔드포인트:
  - `GET /` : 서버 상태, 모델 로드 여부, 배포 커밋 해시(`commit_hash`) 확인
  - `POST /diagnose` (`?fast=true|false`) : 스미싱 판정 요청
- 프론트엔드 확인: 서버 실행 후 `index.html`을 브라우저로 열거나 정적 서버로 띄워 검사 실행 시 **1차 결과(`fast=true`)**와 **최종 결과(`fast=false`)** 소요 시간이 화면 하단에 표시됩니다.

### Render 배포 환경변수
- `RENDER_GIT_COMMIT` : Render 배포 시 자동 주입되는 커밋 해시 (미설정 시 `"unknown"` 반환)
- `VIRUSTOTAL_API_KEY` : VirusTotal 외부 조회용 API 키 (선택)

### 예외·오류 방어 테스트 실행
```bash
python -m pytest tests -q
```

## 3. 오프라인 정량 평가 (`evaluate.py`)

```bash
python evaluate.py --eval data_prep/eval_blind.csv
```

## 4. LLM zero-shot 비교 (`eval_llm.py`)

평가셋의 문자 본문만 LLM에 주고(예시 없음) 안전·주의·위험을 판정시킨 뒤 같은 지표로 채점합니다. 링크 없는 스미싱은 기본으로 제외합니다.

```bash
# API 키는 환경변수로만 넣고, 코드나 레포에 올리지 않습니다 (PowerShell)
$env:GEMINI_API_KEY="발급받은키"
python eval_llm.py --provider gemini --model gemini-3.5-flash-lite --eval data_prep/eval_blind.csv --delay 5
python eval_llm.py --provider gemini --model gemini-3.5-flash-lite --eval data_prep/eval_set_121.csv --delay 5
```

- 중간에 멈추면 같은 명령에 `--resume`을 붙여 이어서 실행합니다.
- API를 쓸 수 없으면 `--export-prompts prompts.txt`로 프롬프트를 내보내 채팅에 붙여넣고, 답을 `answers.txt`("번호 판정" 형식)로 저장한 뒤 `--import-preds answers.txt`로 채점합니다.
- 결과는 `llm_<서비스>_<평가셋>.csv`로 저장됩니다.

## 5. 우회 기법 강건성 평가 (`robust_eval.py`)

URL 난독화(`hxxp`, `[.]`, 전각 문자 등) 및 문구 변형에 대한 탐지율 변화를 측정합니다.
```bash
# 정규화 적용 전 기준 측정
python robust_eval.py --eval data_prep/eval_blind.csv

# URL 난독화 정규화(normalize_detect.py) 적용 후 측정
python robust_eval.py --eval data_prep/eval_blind.csv --normalize


## 6. 웹 서비스 배포 및 프론트엔드

### 배포된 웹 서비스
- **서비스명:** Smishing Guard
- **접속 URL:** https://smishing-detect-2026.web.app/
- **배포 플랫폼:** Firebase Hosting
- **지원 환경:** PC 및 모바일 웹 브라우저

### 프론트엔드 소스코드
- **GitHub 저장소:** https://github.com/KyungHo0607/CapstoneDesign2_VibeCoding_2026_Front
- **사용 기술:** HTML, CSS, JavaScript
- **배포 파일 위치:** `public/` (프론트엔드 저장소 기준)
- **Firebase 배포 설정:** `firebase.json` (프론트엔드 저장소 기준)
```
실행하면 `robust_summary.csv`, `robust_detail.csv`가 생성됩니다. 이 파일들은 실행 결과이므로 레포에 올리지 않습니다.
