const API_BASE = "[http://127.0.0.1:8001](http://127.0.0.1:8001)";

const form = document.getElementById("scanForm");
const input = document.getElementById("msgInput");
const submitBtn = document.getElementById("submitBtn");
const resultSection = document.getElementById("result");
const errorMsg = document.getElementById("errorMsg");

const verdictBox = document.getElementById("verdictBox");
const verdictLabel = document.getElementById("verdictLabel");
const verdictDetail = document.getElementById("verdictDetail");

const signalBox = document.getElementById("signalBox");
const signalList = document.getElementById("signalList");

const mlScoreEl = document.getElementById("mlScore");
const mlMeterEl = document.getElementById("mlMeter");
const urlScoreEl = document.getElementById("urlScore");
const urlMeterEl = document.getElementById("urlMeter");
const urlListEl = document.getElementById("urlList");
const timingEl = document.getElementById("timing");

const VERDICT_LEVEL = {
  "위험": "danger",
  "주의": "warn",
  "안전": "safe",
  "분석 실패": "danger",
};

async function requestDiagnose(message, fast) {
  const res = await fetch(`${API_BASE}/diagnose?fast=${fast}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message }),
  });

  if (!res.ok) {
    throw new Error(`서버 응답 오류 (${res.status})`);
  }

  return await res.json();
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();

  const message = input.value.trim();
  if (!message) return;

  setLoading(true);
  hideError();

  const clientStart = performance.now();

  try {
    const fastData = await requestDiagnose(message, true);
    const firstElapsedMs = Math.round(performance.now() - clientStart);

    if (fastData.analysis_failed || fastData.verdict === "분석 실패") {
      renderResult(fastData, { firstMs: firstElapsedMs, finalMs: firstElapsedMs });
      return;
    }

    if (fastData.has_url) {
      renderResult(fastData, { firstMs: firstElapsedMs, finalMs: null });
      const finalData = await requestDiagnose(message, false);
      const finalElapsedMs = Math.round(performance.now() - clientStart);
      renderResult(finalData, { firstMs: firstElapsedMs, finalMs: finalElapsedMs });
    } else {
      renderResult(fastData, { firstMs: firstElapsedMs, finalMs: firstElapsedMs });
    }
  } catch (err) {
    showError(
      err.message.includes("Failed to fetch")
        ? "서버에 연결할 수 없습니다. main_hybrid.py(uvicorn)가 실행 중인지 확인하세요."
        : err.message
    );
  } finally {
    setLoading(false);
  }
});

function renderResult(data, timingInfo) {
  resultSection.classList.remove("result--hidden");

  const isFailed = data.analysis_failed || data.verdict === "분석 실패";
  const level = VERDICT_LEVEL[data.verdict] || "warn";
  verdictBox.dataset.level = level;
  verdictLabel.textContent = isFailed ? "분석 실패" : `${data.verdict} 판정`;
  verdictDetail.textContent = data.verdict_detail || data.error || "";

  signalList.innerHTML = "";
  const signals = Array.isArray(data.signals) ? data.signals : [];
  signals.forEach((s) => {
    const li = document.createElement("li");
    li.textContent = s;
    signalList.appendChild(li);
  });
  signalBox.classList.toggle("signals--hidden", signals.length === 0);

  mlScoreEl.textContent = isFailed ? "-" : `${data.ml_probability}%`;
  mlMeterEl.style.width = isFailed ? "0%" : `${Math.min(data.ml_probability, 100)}%`;

  urlScoreEl.textContent = isFailed ? "-" : `${data.url_score}점`;
  urlMeterEl.style.width = isFailed ? "0%" : `${Math.min(data.url_score, 100)}%`;

  urlListEl.innerHTML = "";
  if (data.has_url && Array.isArray(data.url_details) && data.url_details.length) {
    data.url_details.forEach((item) => {
      const div = document.createElement("div");
      div.className = "urlItem";

      const urlLine = document.createElement("div");
      urlLine.className = "urlItem__url";
      urlLine.textContent = item.is_redirected
        ? `${item.original_url} → ${item.final_url}`
        : item.original_url;
      div.appendChild(urlLine);

      if (item.risk_factors && item.risk_factors.length) {
        const ul = document.createElement("ul");
        ul.className = "urlItem__factors";
        item.risk_factors.forEach((f) => {
          const li = document.createElement("li");
          li.textContent = f;
          ul.appendChild(li);
        });
        div.appendChild(ul);
      }

      urlListEl.appendChild(div);
    });
  }

  if (timingInfo) {
    const firstText = `1차 결과 ${timingInfo.firstMs}ms`;
    const finalText = timingInfo.finalMs !== null
      ? `최종 결과 ${timingInfo.finalMs}ms`
      : "외부 검증 중...";
    const serverText = data.response_time_ms !== undefined ? ` (서버 ${data.response_time_ms}ms)` : "";
    timingEl.textContent = `${firstText} · ${finalText}${serverText}`;
  } else {
    timingEl.textContent = `처리 시간 ${data.response_time_ms}ms`;
  }
}

function setLoading(isLoading) {
  submitBtn.disabled = isLoading;
  submitBtn.textContent = isLoading ? "검사 중..." : "검사하기";
}

function showError(text) {
  errorMsg.textContent = text;
  errorMsg.classList.remove("errorMsg--hidden");
}

function hideError() {
  errorMsg.classList.add("errorMsg--hidden");
}
