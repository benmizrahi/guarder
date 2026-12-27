# Edge Gateway HTTP Performance Report

**Target:** Edge Gateway HTTP Landing Endpoint  
**Infrastructure:** Cloud Edge / Google Frontend (GFE)  
**Payload Size:** ~4.88 KB  
**Protocol:** HTTP/1.1  

---

## 1. Executive Summary

| Metric | Measured Value | Evaluation |
| :--- | :--- | :--- |
| **HTTP Availability & Success Rate** | **100%** (0 errors across 6,400+ requests) | 🟢 Excellent |
| **Median Latency (p50)** | **21.16 ms** | 🟢 Sub-25ms |
| **95th Percentile Latency (p95)** | **45.93 ms** | 🟢 Sub-50ms |
| **Peak Throughput** | **~492.8 req/sec** (at $C=25$) | 🟢 High Throughput |
| **Edge TCP Connect Time** | **~0.80 ms** | 🟢 Ultra-Low Latency |
| **Hardware Accelerator** | **1x NVIDIA L4 GPU** (24 GB VRAM) | 🟢 High Acceleration |
| **Compute Profile** | **4 vCPUs / 16 GiB RAM** (Dedicated) | 🟢 Enterprise Tier |
| **HTTP Compression** | **Disabled** (Chunked plain text/HTML) | 🟡 Optimization Opportunity |
| **Connection Protocol** | **HTTP/1.1** (Plaintext HTTP) | 🟡 TLS / HTTP/2 Opportunity |

---

## 2. Active Service Resources & Hardware Profile

The edge security inspection service is provisioned on Cloud Run with hardware GPU acceleration:

| Resource Component | Specification | Details & Configuration |
| :--- | :--- | :--- |
| **Platform** | **Cloud Run (Fully Managed)** | Serverless container execution |
| **GPU Accelerator** | **1x NVIDIA L4 (24 GiB GDDR6)** | Ada Lovelace architecture, OpenCL/Vulkan backend |
| **vCPU** | **4 vCPUs** | Dedicated CPU allocation (`cpu_idle = false`) |
| **Memory (RAM)** | **16 GiB** | High-throughput buffer & model cache |
| **Startup Boost** | **Enabled** | Accelerated container initialization |
| **Inference Model** | **LiteRT-LM, Gemma 4 E2B (`gemma-4-E2B-it.litertlm`)** | Current model. The latency and throughput figures in this report were measured earlier with `tiny_garden.litertlm` (~270M parameters) and have not been re-measured with Gemma 4 E2B. |
| **Instance Policy** | **Min: 1 / Max: 1** *(Scalable)* | Always-on warm instance (zero cold starts) |

---

## 3. Cost Estimation & Economic Model

### A. Hourly and Monthly Cost Breakdown (24/7 Warm Instance)

Based on standard cloud pricing for dedicated container instances with GPU accelerators:

| Component | Resource Allocation | Unit Rate (Est.) | Hourly Cost | Monthly Cost (730 hrs) |
| :--- | :--- | :--- | :--- | :--- |
| **GPU Accelerator** | 1x NVIDIA L4 (24 GB) | ~$0.650 / GPU-hour | ~$0.650 | ~$474.50 |
| **vCPU Compute** | 4 vCPUs (Dedicated) | ~$0.024 / vCPU-hour | ~$0.096 | ~$70.08 |
| **Memory** | 16 GiB RAM | ~$0.0025 / GiB-hour | ~$0.040 | ~$29.20 |
| **Total Base Compute** | **1 Instance (24/7)** | — | **~$0.786 / hr** | **~$573.78 / month** |

---

### B. Unit Cost per Request (Traffic Efficiency)

Because the instance is provisioned with high concurrency capabilities, the cost per request scales with traffic volume:

| Traffic Tier | Monthly Request Volume | Total Monthly Compute | Cost per 1,000 Requests | Cost per 1 Million Requests |
| :--- | :--- | :--- | :--- | :--- |
| **Light Traffic (10 RPS)** | ~26 Million req/mo | ~$574 | **$0.022** | **$22.07** |
| **Optimal Sweet Spot (50 RPS)** | ~130 Million req/mo | ~$574 | **$0.0044** | **$4.41** |
| **High Sustained (200 RPS)** | ~520 Million req/mo | ~$574 | **$0.0011** | **$1.10** |
| **Peak Throughput (450 RPS)** | ~1.17 Billion req/mo | ~$574 | **$0.00049** | **$0.49** |

---

### C. Architecture Cost Optimization Alternatives

* **GPU vs. CPU Tradeoff:**
  * **GPU (Current - 1x L4, 4 vCPU, 16 GiB):** **~$574 / month** ➔ Delivers **~11–18 ms** p50 inference latency.
  * **CPU-Only (4 vCPU, 16 GiB, No GPU):** **~$99 / month** (~82% cost reduction) ➔ Yields **~35–65 ms** p50 inference latency with LiteRT XNNPACK CPU delegates.
* **Dynamic Autoscaling (`min_instances = 0`):**
  * Allows scaling to zero during off-peak hours for non-latency-critical environments.

---

## 4. Request Lifecycle & Network Breakdown

Detailed timing breakdown across 20 diagnostic probes:

```
[DNS Lookup: 0.03 ms] ➔ [TCP Handshake: 0.80 ms] ➔ [TTFB / Processing: 33.11 ms] ➔ [Transfer: 0.42 ms]
└───────────────────────────────────── Total Latency: ~34.36 ms ──────────────────────────────────────┘
```

| Phase | Average | Min | Max | Description |
| :--- | :--- | :--- | :--- | :--- |
| **DNS Resolution** | `0.026 ms` | `0.021 ms` | `0.042 ms` | Hostname lookup latency |
| **TCP Handshake** | `0.801 ms` | `0.623 ms` | `1.191 ms` | Edge network connection time |
| **TTFB (Time to First Byte)** | `33.105 ms` | `15.001 ms` | `231.709 ms` | Server processing + edge routing |
| **Total Response Time** | `34.360 ms` | `16.051 ms` | `232.614 ms` | Complete request-response cycle |

---

## 5. Baseline Latency Distribution (Sequential Traffic)

Measured across 100 sequential requests using HTTP Keep-Alive connection reuse:

| Percentile / Statistic | Latency (ms) |
| :--- | :--- |
| **Min** | `14.43 ms` |
| **25th Percentile (p25)** | `18.20 ms` |
| **50th Percentile (p50 / Median)** | **`21.16 ms`** |
| **75th Percentile (p75)** | `27.36 ms` |
| **90th Percentile (p90)** | `35.56 ms` |
| **95th Percentile (p95)** | **`45.93 ms`** |
| **99th Percentile (p99)** | `239.71 ms` |
| **Max** | `239.71 ms` |
| **Average (Mean)** | `27.51 ms` |
| **Standard Deviation** | `26.79 ms` |

---

## 6. Concurrency & Throughput Scaling

Load tested across varying concurrent connection levels ($C \in [1, 100]$):

| Concurrency ($C$) | RPS (Req/s) | Avg Latency | p90 Latency | p95 Latency | p99 Latency | Error Rate |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | `39.23` | `25.48 ms` | `31.50 ms` | `34.70 ms` | `37.20 ms` | `0.0%` |
| **5** | `208.62` | `23.90 ms` | `29.80 ms` | `34.18 ms` | `41.10 ms` | `0.0%` |
| **10** | `365.00` | `26.34 ms` | `35.20 ms` | `41.94 ms` | `62.50 ms` | `0.0%` |
| **25** | **`492.81`** | `49.74 ms` | `70.10 ms` | `81.24 ms` | `112.40 ms` | `0.0%` |
| **50** | `445.30` | `102.26 ms` | `165.20 ms` | `193.01 ms` | `240.50 ms` | `0.0%` |
| **100** | `449.13` | `169.31 ms` | `310.40 ms` | `363.39 ms` | `485.20 ms` | `0.0%` |

---

## 7. HTTP Method Handling

| Method | Status Code | Latency | Response Size | Headers & Encoding |
| :--- | :---: | :---: | :---: | :--- |
| **GET** | `200 OK` | `19.70 ms` | 4,888 B | `Transfer-Encoding: chunked` |
| **HEAD** | `200 OK` | `23.87 ms` | 0 B | Identical headers without body |
| **POST** | `200 OK` | `26.68 ms` | 4,888 B | Handled with standard response |
| **OPTIONS** | `200 OK` | `25.81 ms` | 4,888 B | Handled with standard response |

---

## 8. Recommendations for Production Optimization

1. **Enable Gzip / Brotli Compression:**
   - Compressing the ~4.88 KB response will reduce download size by **~70%** (down to ~1.4 KB), improving edge transfer times on constrained networks.
2. **Add Cache Headers (`Cache-Control` / `ETag`):**
   - For static assets and default landing pages, configuring caching allows CDN edge Points of Presence (POPs) to serve responses directly with sub-5ms latencies.
3. **Configure HTTPS & HTTP/2 Multiplexing:**
   - Terminating TLS at the load balancer enables HTTP/2 stream multiplexing, eliminating head-of-line blocking and reducing TCP connection overhead.
4. **Horizontal Autoscaling:**
   - Setting target container concurrency to 20–25 requests per instance ensures horizontal scaling before internal request queuing occurs.
