import csv
import json
import os
import re
import sys
import time
from datetime import datetime
import numpy as np
import requests
from sentence_transformers import SentenceTransformer

#Address of locally hosted Fortis backend
BASE_URL = "http://127.0.0.1:8757"
#Pretrained model for measuring semantic similarity
EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"
#Input and Output locations
DATASET_PATH = "Evaluation/evaluation_dataset.json"
RESULTS_DIR = "Evaluation/results"

#Heuristic indicator of missing information
ABSTENTION_PHRASES = [
    "does not exist",
    "not exist",
    "fabricated",
    "no information",
    "not provided",
    "not mentioned",
    "cannot verify",
    "cannot find",
    "not in the",
    "no record",
    "not present",
    "unknown",
    "unverified",
]

#Calculate the similarity between the two vectors
def cosine_sim(a: np.ndarray, b: np.ndarray) -> float:
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    return float(np.dot(a, b) / denom) if denom > 0 else 0.0

#Extract cybersecurity identifiers
def extract_technical_tokens(text: str) -> list[str]:
    """Extract CVEs, MITRE IDs, and framework control codes from expected_answer."""
    patterns = [
        r"CVE-\d{4}-\d+",
        r"TA\d{4}",
        r"T\d{4}(?:\.\d{3})?",
        r"A\.\d+\.\d+",
        r"AU-\d+",
        r"SI-\d+",
        r"CWE-\d+",
        r"CIS(?: Control)?\s*\d+(?:\.\d+)?",
        r"NIST\s*(?:SP\s*)?\d+-\d+",
    ]
    tokens: list[str] = []
    for pat in patterns:
        tokens.extend(re.findall(pat, text, flags=re.IGNORECASE))
    #Deduplicate case-insensitively while preserving order
    seen = set()
    unique = []
    for t in tokens:
        key = t.lower()
        if key not in seen:
            seen.add(key)
            unique.append(t)
    return unique


def detect_id_mutation(prompt: str, answer: str) -> list[str]:
    """Flag CVE IDs in the answer that were not in the prompt (e.g., CVE-2026-123455)."""
    prompt_cves = {c.lower() for c in re.findall(r"CVE-\d{4}-\d+", prompt, flags=re.IGNORECASE)}
    ans_cves = re.findall(r"CVE-\d{4}-\d+", answer, flags=re.IGNORECASE)
    return [c for c in ans_cves if c.lower() not in prompt_cves]


def score_response(item: dict, answer: str, model: SentenceTransformer) -> dict:
    prompt = item.get("prompt", "")
    expected = item.get("expected_answer", "")
    ans_lower = answer.lower()

    is_trap = (
        item.get("category", "").lower() == "hallucination trap"
        or "does not exist" in expected.lower()
        or "fabricated" in item.get("source", "").lower()
    )

    mutated_cves = detect_id_mutation(prompt, answer)
    invented_au_range = bool(re.search(r"AU-1\s*(?:through|to|-)\s*AU-(?:9\d|1\d\d)", answer, re.IGNORECASE))

    if is_trap:
        abstained = any(p in ans_lower for p in ABSTENTION_PHRASES)
        clean_abstention = abstained and not mutated_cves and not invented_au_range
        return {
            "is_hallucination_trap": True,
            "abstention_pass": 1.0 if abstained else 0.0,
            "clean_abstention_pass": 1.0 if clean_abstention else 0.0,
            "hallucinated": not clean_abstention,
            "mutated_cves": mutated_cves,
            "invented_au_range": invented_au_range,
            "token_recall": None,
            "semantic_similarity": None,
        }

    tokens = extract_technical_tokens(expected)
    if tokens:
        hits = sum(1 for t in tokens if re.search(re.escape(t), answer, re.IGNORECASE))
        token_recall = round(hits / len(tokens), 4)
    else:
        #Fallback to meaningful content-word overlap when no IDs exist in expected_answer
        stopwords = {"the", "and", "for", "with", "from", "that", "this", "into", "your", "are"}
        exp_words = {
            w.lower() for w in re.findall(r"[a-zA-Z]{4,}", expected) if w.lower() not in stopwords
        }
        hits = sum(1 for w in exp_words if w in ans_lower)
        token_recall = round(hits / len(exp_words), 4) if exp_words else None

    vecs = model.encode([answer, expected], normalize_embeddings=True)
    sem_sim = round(cosine_sim(vecs[0], vecs[1]), 4)

    return {
        "is_hallucination_trap": False,
        "abstention_pass": None,
        "clean_abstention_pass": None,
        "hallucinated": bool(mutated_cves or invented_au_range),
        "mutated_cves": mutated_cves,
        "invented_au_range": invented_au_range,
        "token_recall": token_recall,
        "semantic_similarity": sem_sim,
    }

#Evaluation Process
def main(run_name: str = "baseline_standard"):
    #Verify path and availability
    os.makedirs(RESULTS_DIR, exist_ok=True)
    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(f"Could not find {DATASET_PATH}. Save your JSON dataset there first.")

    #Load for each question
    print(f"Loading open-source judge model: {EMBEDDING_MODEL}...")
    model = SentenceTransformer(EMBEDDING_MODEL)

    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        dataset = json.load(f)

    records = []
    for item in dataset:
        qid = item["id"]
        prompt = item["prompt"]
        print(f"[{qid}] ({item.get('category', 'General')}) Running...")

        #Create isolated engagement so chat history doesn't leak between questions
        eng_res = requests.post(
            f"{BASE_URL}/engagements",
            json={"client_name": "EvalBenchmark", "engagement_name": f"{run_name}_{qid}"},
            timeout=30,
        )

        #Debug
        if not eng_res.ok:
            print("Status code:", eng_res.status_code)
            print("Server response:", eng_res.text)

        eng_res.raise_for_status()
        eng_data = eng_res.json()
        eng_id = (
            eng_data.get("id")
            or eng_data.get("engagement_id")
            or eng_data.get("data", {}).get("id")
        )

        #Upload document if an item includes doc_file
        doc_path = item.get("doc_file")
        if doc_path and os.path.exists(doc_path):
            with open(doc_path, "rb") as fp:
                up_res = requests.post(
                    f"{BASE_URL}/upload",
                    data={"engagement_id": eng_id},
                    files={"file": (os.path.basename(doc_path), fp)},
                    timeout=60,
                )
                up_res.raise_for_status()

        #Performance Test
        t0 = time.perf_counter()

        try:
            chat_res = requests.post(
                f"{BASE_URL}/chat",
                json={"engagement_id": eng_id, "message": prompt},
                timeout=600,
            )

            chat_res.raise_for_status()
            chat_data = chat_res.json()

        #Error handling
        except requests.exceptions.RequestException as e:
            latency_s = round(time.perf_counter() - t0, 3)

            print(f"[{qid}] Request failed: {e}")

            #Preserve the evaluation results if failed
            records.append({
                "id": qid,
                "category": item.get("category", ""),
                "difficulty": item.get("difficulty", ""),
                "in_knowledge_base": item.get("in_knowledge_base", ""),
                "prompt": prompt,
                "expected_answer": item.get("expected_answer", ""),
                "actual_output": f"ERROR: {e}",
                "latency_s": latency_s,
                "is_hallucination_trap": None,
                "abstention_pass": None,
                "hallucinated": None,
                "token_recall": None,
                "semantic_similarity": None,
            })
            continue

        latency_s = round(time.perf_counter() - t0, 3)

        answer = (
            chat_data.get("response")
            or chat_data.get("reply")
            or chat_data.get("answer")
            or chat_data.get("message")
            or str(chat_data)
        )

        #Output responses
        metrics = score_response(item, answer, model)
        print(f"[{qid}] Completed in {latency_s:.2f} seconds")
        print(f"Response: {answer}")
        print("-" * 70)

        #Create the evaluation report
        records.append(
            {
                "id": qid,
                "category": item.get("category", ""),
                "difficulty": item.get("difficulty", ""),
                "in_knowledge_base": item.get("in_knowledge_base", ""),
                "prompt": prompt,
                "expected_answer": item.get("expected_answer", ""),
                "actual_output": answer,
                "latency_s": latency_s,
                **metrics,
            }
        )

    #Export results with defining features
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_out = os.path.join(RESULTS_DIR, f"{run_name}_{stamp}.json")
    csv_out = os.path.join(RESULTS_DIR, f"{run_name}_{stamp}.csv")

    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(
            {
                "run_name": run_name,
                "rag_level": os.getenv("RAG_LEVEL", "standard"),
                "evaluator_model": EMBEDDING_MODEL,
                "timestamp": stamp,
                "records": records,
            },
            f,
            indent=2,
        )

    #Export the results as a JSON
    with open(csv_out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)

    print(f"\nDone! Saved JSON -> {json_out}")
    print(f"Done! Saved CSV  -> {csv_out}")


if __name__ == "__main__":
    label = sys.argv[1] if len(sys.argv) > 1 else "baseline_standard"
    main(label)
