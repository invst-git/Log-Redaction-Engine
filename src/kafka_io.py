# src/kafka_io.py
from __future__ import annotations

import threading
from collections import deque
from typing import Optional

from confluent_kafka import Consumer, Producer, KafkaError
from .scanner import load_engine, redact_text


def kafka_scan(
    bootstrap: str,
    in_topic: str,
    out_topic: str,
    group_id: str,
    dfa_dir: str,
    patterns: str,
    conf_yml: str,
    encoding: Optional[str] = None,
    max_inflight: int = 5,
) -> None:
    """
    Consume text messages from `in_topic`, redact, and produce to `out_topic`.
    At-least-once: commit source offsets only after the corresponding produce succeeds.
    """

    # ---- Load engine & policy ----
    engine, cfg = load_engine(dfa_dir, patterns, conf_yml)

    # Input decode & normalization
    enc_in = encoding or cfg.get("input_encoding", "utf-8")
    io_err = cfg.get("io_errors", "ignore")
    strip_bom = bool(cfg.get("strip_bom", True))
    norm_nl = bool(cfg.get("normalize_newlines", True))

    # Output encode & newline policy (no BOM by default)
    enc_out = cfg.get("output_encoding", "utf-8")
    out_nl = (cfg.get("output_newlines", "LF") or "LF").upper()  # "LF" | "CRLF"

    # ---- Kafka clients ----
    consumer = Consumer(
        {
            "bootstrap.servers": bootstrap,
            "group.id": group_id,
            "enable.auto.commit": False,  # manual commit after delivery
            "auto.offset.reset": "earliest",
        }
    )

    producer = Producer(
        {
            "bootstrap.servers": bootstrap,
            "enable.idempotence": True,                # dedupe on retry
            "acks": "all",
            "retries": 2147483647,
            "max.in.flight.requests.per.connection": max_inflight,
            "linger.ms": 5,                            # small batching
            # "debug": "broker,topic,msg",             # uncomment for deep debug
        }
    )

    # Queue of source messages to commit (thread-safe via lock)
    pending_commits = deque()
    lock = threading.Lock()

    def _normalize_incoming(text: str) -> str:
        if strip_bom:
            text = text.replace("\ufeff", "")
        if norm_nl:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        return text

    def _format_outgoing(text: str) -> bytes:
        if out_nl == "CRLF":
            text = text.replace("\n", "\r\n")
        # encode WITHOUT BOM unless explicitly configured otherwise
        return text.encode(enc_out, errors="ignore")

    def _make_delivery_cb(src_msg):
        """Bind the source message so we can commit it when produce succeeds."""
        def _delivery_cb(err, _pmsg):
            if err is not None:
                # Do not commit on failure; message will be retried.
                print(f"[kafka-scan] produce delivery error: {err}")
                return
            with lock:
                pending_commits.append(src_msg)
        return _delivery_cb

    consumer.subscribe([in_topic])

    try:
        while True:
            # Service any produce deliveries
            producer.poll(0)

            # Commit any offsets for messages whose outputs were delivered
            while True:
                try:
                    src = pending_commits.popleft()
                except IndexError:
                    break
                try:
                    consumer.commit(src, asynchronous=False)
                except Exception as e:
                    print(f"[kafka-scan] commit failed (will retry later): {e}")

            # Poll for next input
            msg = consumer.poll(0.5)
            if msg is None:
                continue
            if msg.error():
                # Ignore benign EOF; log others
                if msg.error().code() != KafkaError._PARTITION_EOF:
                    print(f"[kafka-scan] consumer error: {msg.error()}")
                continue

            try:
                raw = msg.value() or b""
                text = _normalize_incoming(raw.decode(enc_in, errors=io_err))

                red = redact_text(text, engine, cfg)
                out_bytes = _format_outgoing(red)

                # Don’t forward headers (type quirks); keep the original key.
                producer.produce(
                    out_topic,
                    value=out_bytes,
                    key=msg.key(),
                    headers=None,
                    on_delivery=_make_delivery_cb(msg),
                )

            except Exception as e:
                # Visible diagnostics; we won't commit so it can be retried later
                print(f"[kafka-scan] processing error: {e}")
                continue

    except KeyboardInterrupt:
        pass
    finally:
        try:
            producer.flush(5.0)
        finally:
            # Commit any deliveries that succeeded during flush
            while True:
                try:
                    src = pending_commits.popleft()
                except IndexError:
                    break
                try:
                    consumer.commit(src, asynchronous=False)
                except Exception as e:
                    print(f"[kafka-scan] final commit failed: {e}")
            consumer.close()
