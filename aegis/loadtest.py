"""Bounded localhost-only health endpoint smoke/load test; never an attack tool."""
import argparse
import concurrent.futures
import time
from urllib.parse import urlparse
from urllib.request import urlopen

def validate_target(url: str, requests: int, concurrency: int):
    parsed = urlparse(url)
    if parsed.scheme != 'http' or parsed.hostname not in {'127.0.0.1', '::1', 'localhost'}:
        raise ValueError('Load test target must be a local loopback HTTP URL')
    if parsed.path != '/health' or parsed.query or parsed.username or parsed.password:
        raise ValueError('Only the /health endpoint is permitted')
    if not 1 <= requests <= 10000:
        raise ValueError('requests must be between 1 and 10000')
    if not 1 <= concurrency <= 50 or concurrency > requests:
        raise ValueError('concurrency must be between 1 and min(requests, 50)')
    return url

def _probe(url: str):
    started = time.perf_counter()
    with urlopen(url, timeout=3) as response:
        body = response.read(4096)
        if response.status != 200 or b'"status":"ok"' not in body.replace(b' ', b''):
            raise RuntimeError('Health endpoint returned an unexpected response')
    return (time.perf_counter() - started) * 1000

def run(url: str, requests: int = 100, concurrency: int = 5):
    validate_target(url, requests, concurrency)
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        latencies = list(pool.map(lambda _: _probe(url), range(requests)))
    elapsed = time.perf_counter() - started
    ordered = sorted(latencies)
    return {'requests': requests, 'concurrency': concurrency, 'success': len(latencies),
            'duration_seconds': round(elapsed, 3), 'requests_per_second': round(requests / elapsed, 2),
            'latency_ms_avg': round(sum(latencies) / len(latencies), 2),
            'latency_ms_p95': round(ordered[min(len(ordered)-1, int(len(ordered)*0.95))], 2)}

def main():
    parser = argparse.ArgumentParser(description='Safe local AEGIS health endpoint smoke test')
    parser.add_argument('--url', default='http://127.0.0.1:8787/health')
    parser.add_argument('--requests', type=int, default=100)
    parser.add_argument('--concurrency', type=int, default=5)
    args = parser.parse_args()
    print(run(args.url, args.requests, args.concurrency))

if __name__ == '__main__': main()