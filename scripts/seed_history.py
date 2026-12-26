"""Seed Qdrant with the synthetic scan records in data/seed."""

import json
import os
from pathlib import Path

from dotenv import load_dotenv
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams, PointStruct
import hashlib

load_dotenv()

COLLECTION = os.environ.get("QDRANT_COLLECTION", "scan_history")
VECTOR_SIZE = 384

SCANS_PATH = Path("data/seed/historical_scans.json")


def _fake_vector(text: str) -> list[float]:
    """Placeholder: Qdrant needs a vector, but lookups only filter by payload."""
    h = int(hashlib.md5(text.encode()).hexdigest(), 16)
    return [(((h >> i) & 0xFF) / 255.0) for i in range(VECTOR_SIZE)]


def seed():
    scans = json.loads(SCANS_PATH.read_text())
    client = QdrantClient(url=os.environ["QDRANT_URL"])
    if client.collection_exists(COLLECTION):
        client.delete_collection(COLLECTION)
    client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=VECTOR_SIZE, distance=Distance.COSINE),
    )
    points = [
        PointStruct(
            id=i,
            vector=_fake_vector(f"{s['service']}-{s['cve']}"),
            payload=s,
        )
        for i, s in enumerate(scans)
    ]
    client.upsert(collection_name=COLLECTION, points=points)
    print(f"Seeded {len(points)} scan records into Qdrant")


if __name__ == "__main__":
    seed()
