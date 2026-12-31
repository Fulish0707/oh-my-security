import json
import logging
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from rag.embedder import Embedder

logger = logging.getLogger("blue-core.rag.loader")

DEFAULT_KB_DIR = Path(__file__).resolve().parent / "knowledge_base"


def _load_static_docs(kb_dir: Path) -> list[dict]:
    docs: list[dict] = []
    for path in sorted(kb_dir.glob("*.json")):
        with path.open("r", encoding="utf-8") as f:
            items = json.load(f)
        if not isinstance(items, list):
            raise ValueError(f"Expected JSON list in {path}")
        for item in items:
            docs.append(item)
    return docs


def seed_knowledge_base(
    client: QdrantClient,
    collection_name: str,
    embedder: Embedder,
    kb_dir: Path = DEFAULT_KB_DIR,
    force: bool = False,
    extra_docs: list[dict] | None = None,
) -> int:
    """Idempotently seed static MITRE/policy docs into Qdrant.

    Never called at runtime on external logs or AI outputs (prevents RAG data poisoning).
    """
    exists = client.collection_exists(collection_name)
    if exists and not force:
        info = client.get_collection(collection_name)
        if (info.points_count or 0) > 0:
            logger.info(
                "Qdrant collection '%s' already seeded (%d points); operating Read-Only.",
                collection_name,
                info.points_count,
            )
            return 0

    if not exists:
        client.create_collection(
            collection_name=collection_name,
            vectors_config=VectorParams(size=embedder.dim, distance=Distance.COSINE),
        )
    elif force:
        client.delete_collection(collection_name=collection_name)
        client.create_collection(
            collection_name=collection_name,
            vectors_config=VectorParams(size=embedder.dim, distance=Distance.COSINE),
        )

    docs = _load_static_docs(kb_dir)
    if extra_docs:
        docs.extend(d for d in extra_docs if isinstance(d, dict) and d.get("id"))
    if not docs:
        return 0

    texts = [
        f"{d.get('mitre_id', '')} {d.get('title', '')}. {d.get('content', '')}"
        for d in docs
    ]
    vectors = embedder.embed(texts)

    points: list[PointStruct] = []
    for doc, vec in zip(docs, vectors):
        point_id = str(uuid5(NAMESPACE_URL, f"mini-soc-kb:{doc['id']}"))
        points.append(
            PointStruct(
                id=point_id,
                vector=vec,
                payload={
                    "doc_id": doc["id"],
                    "mitre_id": doc.get("mitre_id", ""),
                    "category": doc.get("category", "general"),
                    "title": doc.get("title", ""),
                    "content": doc.get("content", ""),
                    "recommended_action": doc.get("recommended_action", "ALERT_ONLY"),
                },
            )
        )

    client.upsert(collection_name=collection_name, points=points)
    logger.info(
        "Seeded %d static security knowledge docs into '%s'.",
        len(points),
        collection_name,
    )
    return len(points)
