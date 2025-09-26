# src/kafka_check.py
from __future__ import annotations

import time
import json
from typing import List, Dict, Any, Tuple

from confluent_kafka.admin import AdminClient, NewTopic
from confluent_kafka import Consumer, TopicPartition


def _topic_exists(md, topic: str) -> bool:
    return topic in md.topics and not md.topics[topic].error


def _topic_partitions(md, topic: str) -> int:
    return len(md.topics[topic].partitions) if topic in md.topics else 0


def _ensure_topics(
    admin: AdminClient,
    topics: List[str],
    partitions: int = 1,
    rf: int = 1,
    create_missing: bool = False,
) -> Tuple[Any, List[str], List[str]]:
    md = admin.list_topics(timeout=5)
    missing = [t for t in topics if not _topic_exists(md, t)]
    created: List[str] = []
    if create_missing and missing:
        new = [NewTopic(t, num_partitions=partitions, replication_factor=rf) for t in missing]
        fs = admin.create_topics(new)
        for t, f in fs.items():
            f.result()  # raise on error
            created.append(t)
        md = admin.list_topics(timeout=5)
    return md, missing, created


def _watermarks(bootstrap: str, topic: str):
    c = Consumer({
        "bootstrap.servers": bootstrap,
        "group.id": f"logshield-wm-{int(time.time()*1000)}",
        "enable.auto.commit": False,
        "auto.offset.reset": "latest",
    })
    try:
        md = c.list_topics(topic, timeout=5)
        if topic not in md.topics or md.topics[topic].error:
            return []
        parts = sorted(md.topics[topic].partitions.keys())
        out = []
        for p in parts:
            low, high = c.get_watermark_offsets(TopicPartition(topic, p), timeout=5, cached=False)
            out.append({"partition": p, "low": int(low), "high": int(high)})
        return out
    finally:
        c.close()


def _group_lag(bootstrap: str, group_id: str, topic: str) -> Dict[str, Any]:
    c = Consumer({
        "bootstrap.servers": bootstrap,
        "group.id": group_id,
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
        "session.timeout.ms": 10000,
    })
    try:
        md = c.list_topics(topic, timeout=5)
        if topic not in md.topics or md.topics[topic].error:
            return {"total_lag": None, "by_partition": []}
        parts = sorted(md.topics[topic].partitions.keys())
        tps = [TopicPartition(topic, p) for p in parts]
        committed = c.committed(tps, timeout=5)

        highs = {}
        for p in parts:
            _, high = c.get_watermark_offsets(TopicPartition(topic, p), timeout=5, cached=False)
            highs[p] = int(high)

        byp = []
        total = 0
        for tp in committed:
            high = highs.get(tp.partition, 0)
            committed_offset = int(tp.offset)
            if committed_offset < 0:  # OFFSET_INVALID
                lag = max(0, high)
            else:
                lag = max(0, high - committed_offset)
            byp.append({
                "partition": tp.partition,
                "committed": committed_offset,
                "high": high,
                "lag": lag,
            })
            total += lag
        return {"total_lag": int(total), "by_partition": byp}
    finally:
        c.close()


def run_kafka_check(
    bootstrap: str,
    in_topic: str,
    out_topic: str,
    group_id: str,
    create_missing: bool = False,
    partitions: int = 1,
    replication: int = 1,
    json_out: bool = False,
) -> int:
    admin = AdminClient({"bootstrap.servers": bootstrap})

    # connectivity
    try:
        md = admin.list_topics(timeout=5)
        cluster_id = md.cluster_id
        brokers = sorted(md.brokers.keys())
        connected = True
    except Exception as e:
        payload = {"connected": False, "error": str(e)}
        print(json.dumps(payload, indent=2))
        return 2

    # topics
    md, missing, created = _ensure_topics(
        admin, [in_topic, out_topic], partitions=partitions, rf=replication, create_missing=create_missing
    )

    topics_info = {
        t: {"exists": _topic_exists(md, t), "partitions": _topic_partitions(md, t) if _topic_exists(md, t) else 0}
        for t in [in_topic, out_topic]
    }

    wm_in = _watermarks(bootstrap, in_topic) if topics_info[in_topic]["exists"] else []
    wm_out = _watermarks(bootstrap, out_topic) if topics_info[out_topic]["exists"] else []
    lag = _group_lag(bootstrap, group_id, in_topic) if topics_info[in_topic]["exists"] else {"total_lag": None, "by_partition": []}

    result = {
        "connected": connected,
        "cluster_id": cluster_id,
        "brokers": brokers,
        "topics": topics_info,
        "created_topics": created,
        "missing_topics": missing,
        "watermarks": {in_topic: wm_in, out_topic: wm_out},
        "group": {"id": group_id, "lag": lag},
    }

    if json_out:
        print(json.dumps(result, indent=2))
    else:
        print(f"Connected: {connected} | cluster_id={cluster_id} | brokers={','.join(brokers)}")
        for t in [in_topic, out_topic]:
            ti = topics_info[t]
            print(f"Topic {t}: {'OK' if ti['exists'] else 'MISSING'} (partitions={ti['partitions']})")
        if created:
            print(f"Created topics: {', '.join(created)}")
        print("Input watermarks:")
        for wm in wm_in:
            print(f"  p{wm['partition']}: low={wm['low']} high={wm['high']}")
        print("Output watermarks:")
        for wm in wm_out:
            print(f"  p{wm['partition']}: low={wm['low']} high={wm['high']}")
        print(f"Group '{group_id}' total lag: {lag['total_lag']}")
        for bp in lag["by_partition"]:
            print(f"  p{bp['partition']}: committed={bp['committed']} high={bp['high']} lag={bp['lag']}")

    # non-zero if missing topics and not created
    if missing and not created:
        return 3
    return 0
