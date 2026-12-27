# Performance Benchmarks & Traffic Behavior

[← Back to the README](../README.md)

Guarder was benchmarked against a live production deployment on Google Cloud Run in `europe-west1` powered by **LiteRT-LM** on an **NVIDIA L4 GPU** (4 vCPUs, 16 GB RAM) using [`ghz`](https://ghz.dev/).

> 📄 **Detailed Gateway Performance Report:** See [docs/performance_report.md](performance_report.md) for full HTTP gateway latency breakdowns, percentile distributions, concurrency saturation curves, and production optimization recommendations.

### 📊 Benchmark Results

#### 1. Concurrency & Burst Scaling
Evaluates latency under different concurrent connection levels:

| Concurrency | Total Requests | Avg Latency | p50 Latency | p90 Latency | p99 Latency | Max RPS | Error Rate |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1 (Baseline)** | 500 | `17.57 ms` | **`11.66 ms`** | `21.26 ms` | `30.27 ms` | `56 req/s` | 0% |
| **5 (Optimal Sweet Spot)** | 1,000 | `18.62 ms` | **`18.11 ms`** | `25.50 ms` | `34.44 ms` | **`259 req/s`** | 0% |
| **10** | 500 | `63.09 ms` | `59.71 ms` | `78.80 ms` | `87.22 ms` | `153 req/s` | 0% |
| **20 (Queue Bound)** | 500 | `191.18 ms` | `194.30 ms` | `225.52 ms` | `237.81 ms` | `99 req/s` | 0% |

#### 2. Sustained Steady-State Traffic (RPS-Based)
Evaluates steady real-world traffic patterns over sustained durations:

| Target Rate | Test Duration | Processed Requests | Avg Latency | p50 Latency | p90 Latency | p99 Latency | Success Rate |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **50 RPS** | 10 sec | 499 reqs | `25.95 ms` | **`26.51 ms`** | `32.87 ms` | `43.59 ms` | **100%** |
| **100 RPS** (Single Inst.) | 10 sec | 792 reqs | `230.36 ms` | `140.18 ms` | `509.67 ms` | `573.41 ms` | 97.5% |

---

### 📈 Traffic Behavior & Capacity Profile

```mermaid
graph LR
    subgraph Zone1 ["🟢 Zone 1: Interactive (1-5 Concurrency)"]
        Z1["10-18ms p50: Instantaneous Edge Verdict"]
    end
    subgraph Zone2 ["🟡 Zone 2: Optimal Sweet Spot (50-80 RPS)"]
        Z2["25-35ms p90: Max Hardware Utilization"]
    end
    subgraph Zone3 ["🔴 Zone 3: Single-Instance Saturation (>80 RPS)"]
        Z3["Queue Build-up: Scale Horizontally with Cloud Run"]
    end
```

1. **Low-Concurrency / Interactive Chat (1–5 Concurrent Streams):**
   - **Latency:** **~11–18 ms** median round-trip time.
   - **Behavior:** Inference executes directly on GPU VRAM with zero queue latency. Added edge delay is completely imperceptible to end-users in interactive LLM applications.
2. **High-Efficiency Sweet Spot (50–80 RPS per Instance):**
   - **Latency:** **~25 ms** median, with p90 tightly bounded at **~33 ms**.
   - **Behavior:** Balances continuous GPU utilization and minimal HTTP/2 multiplexing overhead with 100% delivery guarantee.
3. **Single-Instance Saturation Ceiling (~80–100 RPS):**
   - **Behavior:** A single NVIDIA L4 GPU instance reaches tensor compute saturation around **80–100 RPS**. Higher burst traffic queues in the container’s HTTP/2 proxy layer, causing tail latency to rise.
   - **Remedy:** Horizontal autoscaling via Cloud Run (`maxScale`).

---

### 📐 Production Sizing & Autoscaling Recommendations

To maintain sub-30ms p90 edge security latency in high-traffic enterprise environments:

* **Target Capacity Rule:**
  $$\text{Required Replicas} = \left\lceil \frac{\text{Peak Expected RPS}}{60} \right\rceil$$
* **Recommended Cloud Run Settings:**
  - **`containerConcurrency`**: Set to `15–20` (instead of 80) so Cloud Run begins provisioning horizontal replicas *before* internal request queues form.
  - **`minScale`**: Set to `1` (or higher) to prevent cold starts on GPU accelerators.
  - **Connection Pooling**: Keep Envoy `ext_proc` gRPC connections open (HTTP/2 multiplexing) to eliminate per-request TLS handshake latency.

---

### 🏃 Reproduce the Benchmark

Run the automated load test script against the deployed service:

```bash
# 1. Burst Load Test (Concurrency: 5, Total: 500 requests)
./scripts/load_test.sh <DEPLOYED_HOST>:443 5 500 aGVsbG8gaGFjayBtZQ==

# 2. Steady Production Rate Test (50 RPS for 10 seconds via ghz)
ghz \
  --call=envoy.service.ext_proc.v3.ExternalProcessor/Process \
  -d '{"request_body": {"body": "aGVsbG8gaGFjayBtZQ=="}}' \
  --stream-call-count=1 \
  --rps=50 \
  -z 10s \
  -c 10 \
  -t 10s \
  <DEPLOYED_HOST>:443
```
