import requests, json, os, sys
from datetime import datetime, timedelta
from sentence_transformers import SentenceTransformer

LOKI_URL = os.environ.get("LOKI_URL", "http://loki-gateway.loki.svc.cluster.local")
CHROMA_URL = os.environ.get("CHROMA_URL", "http://chromadb.rag.svc.cluster.local:8000")
PROM_URL = os.environ.get("PROM_URL", "http://kube-prometheus-stack-prometheus.mon.svc.cluster.local:9090")
TEMPO_URL = os.environ.get("TEMPO_URL", "http://tempo-query-frontend.tempo.svc.cluster.local:3200")
ANTHROPIC_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
SLACK_WEBHOOK = os.environ.get("SLACK_WEBHOOK", "")
LOKI_HEADERS = {"X-Scope-OrgID": "fake"}

model = SentenceTransformer("all-MiniLM-L6-v2")

SEV_EMOJI = {"Critical": "🚨", "High": "🔴", "Medium": "🟡", "Low": "🟢"}
SEV_LEVEL = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

def send_slack(severity, agent_name, cause, action, details=""):
    emoji = SEV_EMOJI.get(severity, "⚪")
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": f"{emoji} [{severity}] {agent_name} 이상 감지"}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*원인*\n{cause}"},
            {"type": "mrkdwn", "text": f"*즉각 조치*\n{action}"}
        ]},
        {"type": "context", "elements": [
            {"type": "mrkdwn", "text": f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 환경: dev-onbloc"}
        ]}
    ]
    if details:
        blocks.insert(2, {"type": "section", "text": {"type": "mrkdwn", "text": f"```{details[:300]}```"}})

    if not SLACK_WEBHOOK:
        return False
    r = requests.post(SLACK_WEBHOOK, json={"blocks": blocks}, timeout=10)
    print(f"  Slack 발송: {r.status_code} ({severity})")
    return r.status_code == 200

def get_collection_id(name):
    r = requests.get(f"{CHROMA_URL}/api/v2/tenants/default_tenant/databases/default_database/collections")
    cols = r.json() if r.status_code == 200 and r.text.strip() else []
    for c in (cols if isinstance(cols, list) else []):
        if c.get("name") == name:
            return c.get("id")
    r = requests.post(f"{CHROMA_URL}/api/v2/tenants/default_tenant/databases/default_database/collections",
        json={"name": name})
    return r.json().get("id")

def search_similar(query, col_id, n=5):
    emb = model.encode([query]).tolist()
    r = requests.post(
        f"{CHROMA_URL}/api/v2/tenants/default_tenant/databases/default_database/collections/{col_id}/query",
        json={"query_embeddings": emb, "n_results": n, "include": ["documents","metadatas","distances"]})
    return r.json()

def claude_analyze(prompt):
    r = requests.post("https://api.anthropic.com/v1/messages",
        headers={"Content-Type": "application/json",
                 "x-api-key": ANTHROPIC_KEY,
                 "anthropic-version": "2023-06-01"},
        json={"model": "claude-haiku-4-5-20251001", "max_tokens": 600,
              "messages": [{"role": "user", "content": prompt}]},
        timeout=60)
    return r.json()["content"][0]["text"] if r.status_code == 200 else None

def parse_json_result(text):
    if not text:
        return None
    try:
        start = text.find("{")
        end = text.rfind("}") + 1
        if start >= 0 and end > start:
            return json.loads(text[start:end])
    except:
        pass
    return {"severity": "Medium", "cause": text[:100], "action": "수동 확인 필요"}

# ── Agent 1: 로그 분석 ────────────────────────────────
def log_agent(col_id):
    print("\n" + "="*50)
    print("🔍 Agent 1: 로그 분석")
    print("="*50)
    error_logs = []
    for ns in ["dev-stage-gnoscan-v2", "dev-gnoscan-v2"]:
        end = int(datetime.now().timestamp())
        start = int((datetime.now() - timedelta(hours=3)).timestamp())
        try:
            r = requests.get(f"{LOKI_URL}/loki/api/v1/query_range",
                headers=LOKI_HEADERS,
                params={"query": '{namespace="'+ns+'"} |= "ERROR"',
                        "limit": 5, "start": str(start)+"000000000",
                        "end": str(end)+"000000000", "direction": "backward"},
                timeout=60)
            if r.status_code == 200 and r.text.strip():
                for s in r.json().get("data",{}).get("result",[]):
                    for ts, line in s.get("values",[])[:2]:
                        error_logs.append({"line": line, "ns": ns})
        except:
            print(f"  {ns} 타임아웃")

    if not error_logs:
        print("  에러 없음")
        return None

    target = error_logs[0]["line"]
    print(f"  감지: {target[:100]}")
    similar = search_similar(target, col_id)
    docs = similar.get("documents",[[]])[0]
    metas = similar.get("metadatas",[[]])[0]
    ctx = "\n".join([f"- [{m.get('severity')}] {d[:150]}" for d, m in zip(docs, metas)])

    result = parse_json_result(claude_analyze(f"""로그 분석. JSON만 응답.

에러: {target[:300]}
유사 사례:
{ctx}

{{"severity":"Critical/High/Medium/Low","cause":"한줄원인","action":"즉각조치"}}"""))

    return result

# ── Agent 2: Prometheus 메트릭 분석 ───────────────────
def metrics_agent(col_id):
    print("\n" + "="*50)
    print("📊 Agent 2: Prometheus 메트릭 분석")
    print("="*50)
    anomalies = []

    queries = [
        ("재시작 급증", 'increase(kube_pod_container_status_restarts_total{namespace=~"dev-.*"}[30m]) > 3'),
        ("CrashLoopBackOff", 'kube_pod_container_status_waiting_reason{reason="CrashLoopBackOff",namespace=~"dev-.*"} == 1'),
        ("OOMKilled", 'kube_pod_container_status_last_terminated_reason{reason="OOMKilled",namespace=~"dev-.*"} == 1'),
    ]

    for label, query in queries:
        try:
            r = requests.get(f"{PROM_URL}/api/v1/query", params={"query": query}, timeout=15)
            if r.status_code == 200:
                for res in r.json().get("data",{}).get("result",[])[:3]:
                    m = res.get("metric", {})
                    val = res.get("value", [None, "0"])[1]
                    anomaly = f"{label}: pod={m.get('pod','')} ns={m.get('namespace','')} value={val}"
                    print(f"  ⚠️  {anomaly}")
                    anomalies.append(anomaly)
        except Exception as e:
            print(f"  {label} 실패: {e}")

    if not anomalies:
        print("  이상 없음")
        return None

    similar = search_similar(anomalies[0], col_id)
    docs = similar.get("documents",[[]])[0]
    ctx = "\n".join([f"- {d[:150]}" for d in docs[:3]])

    result = parse_json_result(claude_analyze(f"""Prometheus 메트릭 분석. JSON만 응답.

이상 메트릭:
{chr(10).join(anomalies[:5])}
관련 로그:
{ctx}

{{"severity":"Critical/High/Medium/Low","cause":"한줄원인","action":"즉각조치","metric_summary":"메트릭요약"}}"""))

    return result

# ── Agent 3: Tempo 트레이스 분석 ──────────────────────
def traces_agent(col_id):
    print("\n" + "="*50)
    print("🔎 Agent 3: Tempo 트레이스 분석")
    print("="*50)
    try:
        r = requests.get(f"{TEMPO_URL}/api/search",
            params={"limit": 5, "tags": "status.code=STATUS_CODE_ERROR"}, timeout=15)
        traces = r.json().get("traces", []) if r.status_code == 200 else []

        if not traces:
            r2 = requests.get(f"{TEMPO_URL}/api/search",
                params={"limit": 5, "minDuration": "1s"}, timeout=15)
            traces = r2.json().get("traces", []) if r2.status_code == 200 else []

        if not traces:
            print("  트레이스 없음")
            return None

        t = traces[0]
        summary = f"service={t.get('rootServiceName','')} duration={t.get('durationMs','')}ms"
        print(f"  분석: {summary}")

        result = parse_json_result(claude_analyze(f"""트레이스 분석. JSON만 응답.

트레이스: {json.dumps(t, ensure_ascii=False)[:400]}

{{"severity":"Critical/High/Medium/Low","cause":"한줄원인","action":"즉각조치"}}"""))

        return result
    except Exception as e:
        print(f"  Tempo 실패: {e}")
        return None

# ── 오케스트레이터 + Slack 발송 ───────────────────────
def orchestrator(log_r, metrics_r, traces_r):
    print("\n" + "="*50)
    print("🤖 오케스트레이터: 종합 분석 + Slack 발송")
    print("="*50)

    results = {
        "로그 분석": log_r,
        "메트릭 분석": metrics_r,
        "트레이스 분석": traces_r
    }

    active = {k: v for k, v in results.items() if v}

    if not active:
        print("  모든 에이전트: 이상 없음 ✅")
        send_slack("Low", "Multi-Agent RAG", "모든 서비스 정상", "조치 불필요")
        return

    # 최고 심각도 계산
    max_sev = max(
        (v.get("severity", "Low") for v in active.values() if isinstance(v, dict)),
        key=lambda s: SEV_LEVEL.get(s, 0),
        default="Low"
    )

    print(f"  최종 심각도: {max_sev}")

    # 에이전트별 Slack 발송 (High 이상만)
    for agent_name, r in active.items():
        if not isinstance(r, dict):
            continue
        sev = r.get("severity", "Low")
        cause = r.get("cause", "")
        action = r.get("action", "")
        print(f"  [{agent_name}] {sev} - {cause}")

        if SEV_LEVEL.get(sev, 0) >= SEV_LEVEL.get("Medium", 0):
            send_slack(sev, agent_name, cause, action)

    # 종합 요약 발송
    summary_lines = [f"• {k}: {v.get('severity','?')} - {v.get('cause','')[:80]}"
                     for k, v in active.items() if isinstance(v, dict)]
    if summary_lines:
        send_slack(max_sev, "종합 요약",
                   f"{len(active)}개 에이전트 이상 감지",
                   "\n".join(summary_lines))

# ── 메인 ──────────────────────────────────────────────
if __name__ == "__main__":
    print("🚀 Multi-Agent RAG 파이프라인 시작")
    col_id = get_collection_id("blockchain_logs")
    print(f"컬렉션: {col_id}")

    log_r = log_agent(col_id)
    metrics_r = metrics_agent(col_id)
    traces_r = traces_agent(col_id)
    orchestrator(log_r, metrics_r, traces_r)
    print("\n✅ 완료")
