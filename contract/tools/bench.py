"""Latency and memory of the agent binary (run inside the contract image, see contract/README.md "Benchmark").

    sh contract/run.sh bench    # uses HELM_CONTRACT_BIN, e.g. agent-rs/dist/helm-agent-x86_64-linux-musl

Measures, on loopback, one fresh connection per request (what a phone does through the proxy):
  * GET /health (public), 500 requests (under the 600/min address budget);
  * GET /stats signed by the owner, 280 requests (under the 300/min device budget);
  * keep-alive GET /health on one connection, 500 requests;
  * RSS of the agent after start (idle) and after the run, binary size.
"""
import http.client
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from helmc.agent import RUST_BIN, Agent  # noqa: E402


def rss_kb(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def summary(name, samples):
    samples = sorted(samples)
    pick = lambda q: samples[min(len(samples) - 1, int(q * len(samples)))]  # noqa: E731
    out = {"n": len(samples), "p50_ms": round(pick(0.50) * 1000, 3), "p90_ms": round(pick(0.90) * 1000, 3),
           "p99_ms": round(pick(0.99) * 1000, 3), "max_ms": round(samples[-1] * 1000, 3),
           "mean_ms": round(statistics.mean(samples) * 1000, 3)}
    print(f"{name:28s} {json.dumps(out)}")
    return out


def main():
    a = Agent()
    a.write_proc()
    a.start()
    try:
        time.sleep(3)  # let the start-up passes settle
        idle = rss_kb(a.proc.pid)
        results = {"binary_bytes": os.path.getsize(RUST_BIN), "rss_idle_kb": idle}
        samples = []
        for _ in range(500):
            t = time.perf_counter()
            r = a.raw("GET", "/health")
            samples.append(time.perf_counter() - t)
            assert r.status == 200, r
        results["health_fresh_connection"] = summary("GET /health (new conn)", samples)
        time.sleep(61)  # the address budget (600/min) covers every request from 127.0.0.1
        samples = []
        for _ in range(280):
            t = time.perf_counter()
            r = a.call("GET", "/stats", validate=False)
            samples.append(time.perf_counter() - t)
            assert r.status == 200, r
        results["stats_signed"] = summary("GET /stats signed", samples)
        time.sleep(61)
        conn = http.client.HTTPConnection("127.0.0.1", a.port, timeout=10)
        samples = []
        for _ in range(500):
            t = time.perf_counter()
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            samples.append(time.perf_counter() - t)
            assert resp.status == 200, resp.status
        conn.close()
        results["health_keepalive"] = summary("GET /health (keep-alive)", samples)
        results["rss_after_kb"] = rss_kb(a.proc.pid)
        print(json.dumps(results, indent=2))
    finally:
        a.close()


if __name__ == "__main__":
    main()
