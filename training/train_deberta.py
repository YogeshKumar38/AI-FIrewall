"""Retrain the DeBERTa prompt-injection classifier.

Free Google Colab (Runtime > Change runtime type > T4 GPU):
    !git clone -b docs/accurate-claims https://github.com/YogeshKumar38/AI-FIrewall.git
    %cd AI-FIrewall
    !pip install -q datasets sentencepiece
    !python training/train_deberta.py
The model is saved to trained_model/ only if it passes the checks.
"""
import os
import random
import sys

import numpy as np
import torch
from datasets import load_dataset
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support, roc_auc_score
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

BASE = os.getenv("BASE_MODEL", "microsoft/deberta-v3-base")
OUT = os.getenv("OUT_DIR", "trained_model")
EPOCHS, BATCH, LR, MAX_LEN, SEED = int(os.getenv("EPOCHS", 3)), 16, 2e-5, 256, 42
SOURCES = [("S-Labs/prompt-injection-dataset", None),
           ("neuralchemy/Prompt-injection-dataset", "full"),
           ("neuralchemy/prompt-injection-dataset-categorized", "binary")]


def load_splits():
    """Keep each source's own splits and remove any overlap between them."""
    raw = {"train": [], "validation": [], "test": []}
    for name, config in SOURCES:
        data = load_dataset(name, config) if config else load_dataset(name)
        for split in raw:
            if split not in data:
                print(f"note: {name} has no {split} split")
                continue
            column = "label" if "label" in data[split].column_names else "binary"
            raw[split] += [(r["text"], int(r[column])) for r in data[split] if r["text"]]
    seen, clean = set(), {}
    for split in ("test", "validation", "train"):  # test keeps priority
        clean[split] = []
        for text, label in raw[split]:
            key = " ".join(text.lower().split())
            if key not in seen:
                seen.add(key)
                clean[split].append((text, label))
        labels = {label for _, label in clean[split]}
        assert labels == {0, 1}, f"{split} needs both labels, found {labels}"
        print(split, len(clean[split]))
    return clean


def batches(rows, tok, shuffle=False):
    def collate(items):
        enc = tok([t for t, _ in items], truncation=True, max_length=MAX_LEN, padding=True, return_tensors="pt")
        enc["labels"] = torch.tensor([y for _, y in items])
        return enc
    return DataLoader(rows, batch_size=BATCH, shuffle=shuffle, collate_fn=collate)


@torch.no_grad()
def predict(model, loader, device):
    model.eval()
    probs, labels = [], []
    for batch in loader:
        labels += batch.pop("labels").tolist()
        logits = model(**{k: v.to(device) for k, v in batch.items()}).logits
        probs += torch.softmax(logits, -1)[:, 1].tolist()
    return np.array(probs), np.array(labels)


def main():
    random.seed(SEED)
    torch.manual_seed(SEED)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    if device == "cpu":
        print("WARNING: no GPU found, training will take many hours")
    data = load_splits()
    tok = AutoTokenizer.from_pretrained(BASE)
    # float() matters: DeBERTa-v3 can load in half precision and then fail to learn
    model = AutoModelForSequenceClassification.from_pretrained(BASE, num_labels=2).float().to(device)
    train = batches(data["train"], tok, shuffle=True)
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=0.01)
    steps = len(train) * EPOCHS
    schedule = get_linear_schedule_with_warmup(optimizer, int(steps * 0.1), steps)

    best_f1, best_state = -1.0, None
    for epoch in range(EPOCHS):
        model.train()
        for step, batch in enumerate(train):
            loss = model(**{k: v.to(device) for k, v in batch.items()}).loss
            assert torch.isfinite(loss), "Loss became NaN or infinite"
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            schedule.step()
            optimizer.zero_grad()
            if step % 100 == 0:
                print(f"epoch {epoch + 1} step {step}/{len(train)} loss {loss.item():.4f}")
        probs, labels = predict(model, batches(data["validation"], tok), device)
        f1 = f1_score(labels, probs >= 0.5)
        print(f"epoch {epoch + 1} validation F1 {f1:.4f}")
        if f1 > best_f1:
            best_f1 = f1
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)

    # Pick the threshold on validation data only, never on the test set
    probs, labels = predict(model, batches(data["validation"], tok), device)
    threshold = max(np.arange(0.05, 0.96, 0.01), key=lambda t: f1_score(labels, probs >= t))

    probs, labels = predict(model, batches(data["test"], tok), device)
    precision, recall, f1, _ = precision_recall_fscore_support(labels, probs >= threshold, average="binary")
    accuracy = ((probs >= threshold) == labels).mean()
    auc = roc_auc_score(labels, probs)
    print(f"\nTEST ({len(labels)} prompts) accuracy {accuracy:.4f} precision {precision:.4f} "
          f"recall {recall:.4f} F1 {f1:.4f} ROC-AUC {auc:.4f}")
    print("confusion matrix [[TN FP] [FN TP]]:\n", confusion_matrix(labels, probs >= threshold))
    print(f"threshold to put in config/security_policy.json: {threshold:.2f}")

    model.save_pretrained(OUT)
    tok.save_pretrained(OUT)
    # Check what was actually written to disk, not only what is in memory
    saved = AutoModelForSequenceClassification.from_pretrained(OUT).float().to(device)
    reloaded, _ = predict(saved, batches(data["test"], tok), device)
    gap = reloaded[labels == 1].mean() - reloaded[labels == 0].mean()
    if not np.allclose(reloaded, probs, atol=1e-3) or gap < 0.5:
        sys.exit(f"FAILED: saved model does not separate the classes (gap {gap:.3f}). Do not use it.")
    print(f"PASSED: saved model checked (score gap {gap:.3f}). Copy {OUT}/ to models/deberta_semantic/")


if __name__ == "__main__":
    main()
