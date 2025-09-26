# src/cli.py
import json
import time
import csv
from pathlib import Path
import typer
from concurrent.futures import ProcessPoolExecutor, as_completed
from .kafka_check import run_kafka_check

from .compiler import compile_patterns
from .scanner import load_engine, stream_redact_to_file
# --- add near top ---
from .kafka_io import kafka_scan
from .http_api import make_app
from .archive_scan import scan_har_file, scan_zip_file
import uvicorn
from .http_service import init_app as http_init_app
from .synth import run_synth, StdoutSink, FileSink, KafkaSink

# Optional JSON redaction (if present in your project)
try:
    from .jsonscan import redact_json_text  # type: ignore
except Exception:  # pragma: no cover
    redact_json_text = None

app = typer.Typer(add_completion=False)

# ---------------------- helpers ----------------------
def _ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)

def _rel_out_path(in_file: Path, in_root: Path, out_root: Path) -> Path:
    rel = in_file.relative_to(in_root)
    return out_root / rel

def _safe_read_text(p: Path, encoding: str = "utf-8", errors: str = "ignore") -> str:
    return p.read_text(encoding=encoding, errors=errors)

# ---------------------- compile ----------------------
@app.command()
def compile(
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    out_dir: str = typer.Option("dfa_cache", "--out-dir"),
):
    """Compile regex fallback and SuperDFA tables."""
    compile_patterns(patterns, out_dir)
    typer.echo(f"Compiled DFAs -> {out_dir}")

# ---------------------- scan (single) ----------------------
@app.command()
def scan(
    inp: str = typer.Option(..., "--inp", help="Input file path"),
    out: str = typer.Option(..., "--out", help="Output file path or '-' for stdout"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding (e.g., utf-8, cp1252)"),
):
    """Stream-redact a single text file."""
    engine, cfg = load_engine(dfa_dir, patterns, conf)
    stream_redact_to_file(inp, out, engine, cfg, with_counts=False, encoding=encoding)
    typer.echo(f"Wrote redacted -> {out}")

# ---------------------- scan-metrics (shared core) ----------------------
def _scan_metrics_impl(
    inp: str,
    out: str,
    metrics_out: str,
    patterns: str,
    dfa_dir: str,
    conf: str,
    encoding: str | None,
):
    engine, cfg = load_engine(dfa_dir, patterns, conf)

    t0 = time.perf_counter()
    stats = stream_redact_to_file(inp, out, engine, cfg, with_counts=True, encoding=encoding)
    elapsed = max(1e-9, time.perf_counter() - t0)

    input_bytes = int(stats.get("bytes_in", 0))
    mb = input_bytes / (1024 * 1024) if input_bytes else 0.0
    throughput = (mb / elapsed) if elapsed > 0 else 0.0

    try:
        import psutil  # type: ignore
        rss_mb = psutil.Process().memory_info().rss / (1024 * 1024)
    except Exception:
        rss_mb = None

    payload = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "policy_version": cfg.get("policy_version", "NA"),
        "in_file": inp,
        "out_file": out,
        "input_bytes": input_bytes,
        "elapsed_seconds": round(elapsed, 6),
        "throughput_mb_s": round(throughput, 3),
        "rss_mb": round(rss_mb, 2) if rss_mb is not None else None,
        "counts": stats.get("counts", {}),
    }

    Path(Path(metrics_out).parent).mkdir(parents=True, exist_ok=True)
    Path(metrics_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    typer.echo(f"Wrote redacted -> {out}")
    typer.echo(f"Wrote metrics  -> {metrics_out}")

    # Append to policy_runs.csv
    csv_path = Path("metrics", "policy_runs.csv")
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    columns = [
        "timestamp", "policy_version", "in_file", "out_file", "input_bytes",
        "EMAIL", "CARD", "AWS_AKID", "PAN", "AADHAAR", "IFSC", "JWT",
    ]
    counts = payload.get("counts") or {}
    row = {
        "timestamp": payload["timestamp"],
        "policy_version": payload["policy_version"],
        "in_file": payload["in_file"],
        "out_file": payload["out_file"],
        "input_bytes": input_bytes,
        "EMAIL": int(counts.get("EMAIL", 0)),
        "CARD": int(counts.get("CARD", 0)),
        "AWS_AKID": int(counts.get("AWS_AKID", 0)),
        "PAN": int(counts.get("PAN", 0)),
        "AADHAAR": int(counts.get("AADHAAR", 0)),
        "IFSC": int(counts.get("IFSC", 0)),
        "JWT": int(counts.get("JWT", 0)),
    }
    write_header = not csv_path.exists()
    with csv_path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        if write_header:
            w.writeheader()
        w.writerow(row)

# dash + underscore aliases
@app.command(name="scan-metrics")
def scan_metrics_dash(
    inp: str = typer.Option(..., "--inp", help="Input file path"),
    out: str = typer.Option(..., "--out", help="Output file path"),
    metrics_out: str = typer.Option(..., "--metrics-out", help="Write JSON metrics here"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding (e.g., utf-8, cp1252)"),
):
    """Redact and emit metrics JSON plus append a CSV policy log."""
    _scan_metrics_impl(inp, out, metrics_out, patterns, dfa_dir, conf, encoding)

@app.command(name="scan_metrics")
def scan_metrics_underscore(
    inp: str = typer.Option(..., "--inp", help="Input file path"),
    out: str = typer.Option(..., "--out", help="Output file path"),
    metrics_out: str = typer.Option(..., "--metrics-out", help="Write JSON metrics here"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding (e.g., utf-8, cp1252)"),
):
    """Alias for scan-metrics with underscores."""
    _scan_metrics_impl(inp, out, metrics_out, patterns, dfa_dir, conf, encoding)

# ---------------------- json-scan (dash + underscore) ----------------------
@app.command(name="json-scan")
def json_scan_dash(
    inp: str = typer.Option(..., "--inp", help="Input JSON file"),
    out: str = typer.Option(..., "--out", help="Output JSON file"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding (default utf-8-sig)"),
):
    """Redact secrets inside a JSON document (string values)."""
    if redact_json_text is None:
        raise typer.Exit(code=2)
    engine, cfg = load_engine(dfa_dir, patterns, conf)
    enc = encoding or cfg.get("input_encoding", "utf-8-sig")
    data = Path(inp).read_text(encoding=enc, errors=cfg.get("io_errors", "ignore"))
    out_text = redact_json_text(data, engine, cfg)
    Path(out).write_text(out_text, encoding="utf-8")
    typer.echo(f"Wrote JSON-redacted -> {out}")

@app.command(name="json_scan")
def json_scan_underscore(
    inp: str = typer.Option(..., "--inp", help="Input JSON file"),
    out: str = typer.Option(..., "--out", help="Output JSON file"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding (default utf-8-sig)"),
):
    """Alias for json-scan with underscores."""
    json_scan_dash(inp=inp, out=out, patterns=patterns, dfa_dir=dfa_dir, conf=conf, encoding=encoding)

# ---------------------- scan-batch (multicore) ----------------------
def _worker_scan(args: tuple) -> dict:
    """Worker function for ProcessPoolExecutor."""
    inp, out, patterns, dfa_dir, conf, encoding = args
    t0 = time.perf_counter()
    engine, cfg = load_engine(dfa_dir, patterns, conf)
    stats = stream_redact_to_file(inp, out, engine, cfg, with_counts=True, encoding=encoding)
    elapsed = max(1e-9, time.perf_counter() - t0)
    input_bytes = int(stats.get("bytes_in", 0))
    mb = input_bytes / (1024 * 1024) if input_bytes else 0.0
    throughput = (mb / elapsed) if elapsed > 0 else 0.0
    return {
        "in_file": inp,
        "out_file": out,
        "input_bytes": input_bytes,
        "elapsed_seconds": elapsed,
        "throughput_mb_s": throughput,
        "counts": stats.get("counts", {}),
    }

@app.command(name="scan-batch")
def scan_batch_dash(
    in_dir: str = typer.Option(..., "--in-dir", help="Directory to scan recursively"),
    out_dir: str = typer.Option(..., "--out-dir", help="Directory to write redacted outputs"),
    glob: str = typer.Option("*.log", "--glob", help="Glob pattern (e.g., *.log)"),
    parallel: int = typer.Option(1, "--parallel", help="Number of worker processes"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding for all files"),
):
    """Scan many files in parallel; preserves directory structure under out_dir."""
    in_root = Path(in_dir)
    out_root = Path(out_dir)
    _ensure_dir(out_root)

    inputs = sorted(in_root.rglob(glob))
    if not inputs:
        typer.echo("No input files matched.", err=True)
        raise typer.Exit(code=2)

    tasks = []
    for src in inputs:
        dst = _rel_out_path(src, in_root, out_root)
        _ensure_dir(dst.parent)
        tasks.append((str(src), str(dst), patterns, dfa_dir, conf, encoding))

    results = []
    if parallel <= 1:
        for t in tasks:
            results.append(_worker_scan(t))
    else:
        with ProcessPoolExecutor(max_workers=parallel) as ex:
            futs = [ex.submit(_worker_scan, t) for t in tasks]
            for f in as_completed(futs):
                results.append(f.result())

    # write batch CSV
    csv_path = Path("metrics", "batch_runs.csv")
    _ensure_dir(csv_path.parent)
    columns = ["in_file", "out_file", "input_bytes", "elapsed_seconds", "throughput_mb_s",
               "EMAIL", "CARD", "AWS_AKID", "PAN", "AADHAAR", "IFSC", "JWT"]
    write_header = not csv_path.exists()
    with csv_path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        if write_header:
            w.writeheader()
        for r in results:
            counts = r.get("counts") or {}
            row = {k: r.get(k, "") for k in columns[:5]}
            for k in columns[5:]:
                row[k] = int(counts.get(k, 0))
            w.writerow(row)

    typer.echo(f"Processed {len(results)} file(s). CSV -> {csv_path}")

@app.command(name="scan_batch")
def scan_batch_underscore(
    in_dir: str = typer.Option(..., "--in-dir"),
    out_dir: str = typer.Option(..., "--out-dir"),
    glob: str = typer.Option("*.log", "--glob"),
    parallel: int = typer.Option(1, "--parallel"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding"),
):
    """Alias for scan-batch with underscores."""
    scan_batch_dash(in_dir, out_dir, glob, parallel, patterns, dfa_dir, conf, encoding)

# ---------------------- bench (throughput suite) ----------------------
def _synthesize_file(src: Path, dst: Path, target_mb: int, encoding: str = "utf-8") -> int:
    """Create ~target_mb file by repeating src content."""
    text = src.read_text(encoding=encoding, errors="ignore")
    if not text:
        text = "sample line\n"
    block = text.encode(encoding)
    target_bytes = target_mb * 1024 * 1024
    written = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(dst, "wb") as f:
        while written < target_bytes:
            chunk = block if written + len(block) <= target_bytes else block[: (target_bytes - written)]
            f.write(chunk)
            written += len(chunk)
    return written

def _bench_once(inp: Path, out: Path, patterns: str, dfa_dir: str, conf: str, encoding: str | None) -> dict:
    engine, cfg = load_engine(dfa_dir, patterns, conf)
    t0 = time.perf_counter()
    stats = stream_redact_to_file(str(inp), str(out), engine, cfg, with_counts=True, encoding=encoding)
    elapsed = max(1e-9, time.perf_counter() - t0)
    input_bytes = int(stats.get("bytes_in", 0))
    mb = input_bytes / (1024 * 1024) if input_bytes else 0.0
    throughput = (mb / elapsed) if elapsed > 0 else 0.0
    return {
        "in_file": str(inp), "out_file": str(out),
        "size_mb": round(mb, 3), "elapsed_seconds": elapsed,
        "throughput_mb_s": throughput, "counts": stats.get("counts", {}),
    }

@app.command(name="bench")
def bench_dash(
    source: str = typer.Option("data/sample.log", "--source", help="Seed text to repeat"),
    sizes: str = typer.Option("50,250,1000", "--sizes", help="Comma-separated MB sizes, e.g., 50,250,1000"),
    work_dir: str = typer.Option("bench", "--work-dir", help="Where synthetic inputs/outputs live"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding", help="Encoding for reading seed and scanning"),
):
    """Create big files (50/250/1000 MB), scan them, and write metrics/throughput.csv."""
    sizes_mb = [int(s.strip()) for s in sizes.split(",") if s.strip()]
    src = Path(source)
    wdir = Path(work_dir)
    _ensure_dir(wdir)

    # synthesize inputs
    synth_inputs = []
    for mb in sizes_mb:
        inp = wdir / f"in_{mb}mb.log"
        out = wdir / f"out_{mb}mb.redacted.log"
        if not inp.exists():
            _synthesize_file(src, inp, mb)
        synth_inputs.append((inp, out, mb))

    # run scans sequentially (benchmarks are clearer single-threaded)
    results = []
    for inp, out, mb in synth_inputs:
        res = _bench_once(inp, out, patterns, dfa_dir, conf, encoding)
        results.append(res)
        # write per-size JSON
        jpath = Path("metrics") / f"bench_{mb}mb.json"
        _ensure_dir(jpath.parent)
        jpath.write_text(json.dumps(res, indent=2), encoding="utf-8")
        typer.echo(f"Bench {mb}MB -> {jpath}")

    # append throughput.csv
    csv_path = Path("metrics", "throughput.csv")
    _ensure_dir(csv_path.parent)
    columns = ["size_mb", "elapsed_seconds", "throughput_mb_s", "in_file", "out_file"]
    write_header = not csv_path.exists()
    with csv_path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        if write_header:
            w.writeheader()
        for r in results:
            w.writerow({
                "size_mb": r["size_mb"],
                "elapsed_seconds": r["elapsed_seconds"],
                "throughput_mb_s": r["throughput_mb_s"],
                "in_file": r["in_file"],
                "out_file": r["out_file"],
            })
    typer.echo(f"Throughput CSV -> {csv_path}")

@app.command(name="bench-suite")
def bench_suite_alias(
    source: str = typer.Option("data/sample.log", "--source"),
    sizes: str = typer.Option("50,250,1000", "--sizes"),
    work_dir: str = typer.Option("bench", "--work-dir"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding"),
):
    """Alias for bench (same options)."""
    bench_dash(source, sizes, work_dir, patterns, dfa_dir, conf, encoding)

# ---------- kafka-scan / kafka_scan ----------
@app.command(name="kafka-scan")
def kafka_scan_dash(
    bootstrap: str = typer.Option(..., "--bootstrap", help="Kafka bootstrap servers"),
    in_topic: str = typer.Option(..., "--in-topic"),
    out_topic: str = typer.Option(..., "--out-topic"),
    group_id: str = typer.Option("logshield", "--group-id"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding"),
):
    """Consume from in-topic, redact, produce to out-topic (at-least-once)."""
    kafka_scan(bootstrap, in_topic, out_topic, group_id, dfa_dir, patterns, conf, encoding)

@app.command(name="kafka_scan")
def kafka_scan_underscore(
    bootstrap: str = typer.Option(..., "--bootstrap"),
    in_topic: str = typer.Option(..., "--in-topic"),
    out_topic: str = typer.Option(..., "--out-topic"),
    group_id: str = typer.Option("logshield", "--group-id"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding"),
):
    kafka_scan(bootstrap, in_topic, out_topic, group_id, dfa_dir, patterns, conf, encoding)

# ---------- serve (FastAPI) ----------
@app.command(name="serve")
def serve_api(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
):
    """Run a FastAPI redaction service."""
    app_api = make_app(dfa_dir, patterns, conf)
    uvicorn.run(app_api, host=host, port=port, log_level="info")


# ---------- scan-archive / scan_archive ----------
@app.command(name="scan-archive")
def scan_archive_dash(
    inp: str = typer.Option(..., "--inp"),
    out: str = typer.Option(..., "--out"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding"),
):
    """Redact a .har file or a .zip bundle of logs/json/har."""
    ext = Path(inp).suffix.lower()
    if ext == ".har":
        scan_har_file(inp, out, dfa_dir, patterns, conf, encoding)
    elif ext == ".zip":
        scan_zip_file(inp, out, dfa_dir, patterns, conf, encoding)
    else:
        typer.echo("Unsupported archive type. Use .har or .zip", err=True)
        raise typer.Exit(code=2)

@app.command(name="scan_archive")
def scan_archive_underscore(
    inp: str = typer.Option(..., "--inp"),
    out: str = typer.Option(..., "--out"),
    patterns: str = typer.Option("patterns.yml", "--patterns"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir"),
    conf: str = typer.Option("redactor_config.yml", "--conf"),
    encoding: str = typer.Option(None, "--encoding"),
):
    scan_archive_dash(inp, out, patterns, dfa_dir, conf, encoding)

@app.command("kafka-check")
def kafka_check_cmd(
    bootstrap: str = typer.Option(..., "--bootstrap", help="Bootstrap servers, e.g., localhost:9092"),
    in_topic: str = typer.Option(..., "--in-topic", help="Raw input topic"),
    out_topic: str = typer.Option(..., "--out-topic", help="Redacted output topic"),
    group_id: str = typer.Option(..., "--group-id", help="Consumer group to inspect"),
    create_missing: bool = typer.Option(False, "--create-missing", help="Create missing topics"),
    partitions: int = typer.Option(1, "--partitions", help="Partitions for auto-created topics"),
    replication: int = typer.Option(1, "--replication", help="Replication factor for auto-created topics"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON summary"),
):
    code = run_kafka_check(
        bootstrap=bootstrap,
        in_topic=in_topic,
        out_topic=out_topic,
        group_id=group_id,
        create_missing=create_missing,
        partitions=partitions,
        replication=replication,
        json_out=json_out,
    )
    raise typer.Exit(code)

@app.command("serve")
def serve_api(
    host: str = typer.Option("0.0.0.0", "--host", help="Bind host"),
    port: int = typer.Option(8088, "--port", help="Bind port"),
    dfa_dir: str = typer.Option("dfa_cache", "--dfa-dir", help="DFA cache dir"),
    patterns: str = typer.Option("patterns.yml", "--patterns", help="Patterns YAML"),
    conf: str = typer.Option("redactor_config.yml", "--conf", help="Redactor config"),
    encoding: str = typer.Option(None, "--encoding", help="Override input encoding (e.g., utf-8-sig)"),
    workers: int = typer.Option(1, "--workers", help="Uvicorn workers (keep 1 unless you benchmark thread-safety)"),
):
    """
    Start the LogShield HTTP redaction service.
    """
    # Initialize engine/config inside this process
    http_init_app(dfa_dir=dfa_dir, patterns=patterns, conf_yml=conf, input_encoding=encoding)

    # Defer import so uvicorn is optional until you run this command
    import uvicorn
    uvicorn.run("src.http_service:app", host=host, port=port, workers=workers, log_level="info")

@app.command("synth")
def synth_cmd(
    to_kafka: bool = typer.Option(False, "--to-kafka", help="Send to Kafka topic"),
    bootstrap: str = typer.Option("localhost:9092", "--bootstrap", help="Kafka bootstrap"),
    topic: str = typer.Option("logs.raw", "--topic", help="Destination topic (when --to-kafka)"),
    out: str = typer.Option("-", "--out", help="File path or '-' for stdout (when not --to-kafka)"),
    rps: float = typer.Option(200.0, "--rps", help="Lines per second"),
    jitter: float = typer.Option(0.2, "--jitter", help="Cadence jitter 0..1"),
    duration: int = typer.Option(None, "--duration", help="Stop after N seconds (default: run forever)"),
    seed: int = typer.Option(None, "--seed", help="Optional RNG seed"),
):
    """
    Continuously generate synthetic log lines (varied PII/secrets + noise).
    Use --to-kafka to produce into a Kafka topic, otherwise write to stdout or file.
    """
    if to_kafka:
        sink = KafkaSink(bootstrap, topic)
    else:
        sink = StdoutSink() if out == "-" else FileSink(out)
    run_synth(sink=sink, rps=rps, jitter=jitter, duration_sec=duration, seed=seed)

if __name__ == "__main__":
    app()
