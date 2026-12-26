# AI Firewall

### A Semantic Security Layer for LLM Applications

AI Firewall is a security-focused application that analyzes user prompts before forwarding them to a Large Language Model (LLM). It combines rule-based detection, a fine-tuned DeBERTa semantic model, contextual intent analysis, semantic retrieval, and risk-based policy decisions.

The application provides an interactive **Streamlit interface** and uses the **Gemini API** to generate responses for prompts permitted by the security policy.

---

## Project Overview

AI Firewall aims to provide a structured security layer between users and an LLM.

### Key Features

- Semantic prompt-injection detection using DeBERTa.
- Rule-based detection of suspicious prompt patterns.
- Contextual intent analysis and semantic retrieval.
- Risk scoring and policy-based decisions.
- Three security actions: `ALLOW`, `REVIEW`, and `BLOCK`.
- Gemini API integration for permitted prompts.
- Streamlit interface for prompt submission and result visualization.

---

## Architecture

```text
                User
                 |
                 v
          Streamlit UI
                 |
                 v
          User Prompt
                 |
                 v
       Preprocessing & Normalization
                 |
                 v
        Security Rule Engine
                 |
                 v
      DeBERTa Semantic Detector
                 |
                 v
          Intent Analyzer
                 |
                 v
        Semantic Retrieval
                 |
                 v
            Risk Engine
                 |
                 v
           Policy Engine
                 |
                 v
       Security Decision
                 |
         +-------+-------+
         |       |       |
         v       v       v
       ALLOW   REVIEW   BLOCK
         |
         v
      Gemini API
         |
         v
    LLM Response
         |
         v
     Streamlit UI
         |
         v
        User
```

### Pipeline Components

| Component | Responsibility |
|---|---|
| Streamlit UI | Accepts user prompts and displays security results and responses |
| Preprocessing | Normalizes input prompts |
| Security Rule Engine | Detects known patterns and security signals |
| DeBERTa Semantic Detector | Classifies prompts using learned semantic representations |
| Intent Analyzer | Adds contextual intent evidence |
| Harmful Intent Analyzer | Flags harmful instructions |
| Semantic Retriever | Retrieves related security evidence |
| Risk Engine | Combines signals and determines risk |
| Policy Engine | Maps risk levels to `ALLOW`, `REVIEW`, or `BLOCK` |
| Gemini API | Generates responses for prompts permitted by the configured policy |

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core application and pipeline |
| Streamlit | Interactive frontend |
| PyTorch | Deep learning model execution |
| Hugging Face Transformers | Transformer model training and inference |
| DeBERTa-v3 | Semantic prompt classification |
| E5-small-v2 | Semantic embeddings and retrieval |
| PyTorch cosine similarity | Matching prompts against stored security cases |
| Scikit-learn | Data processing and evaluation metrics |
| Gemini API | LLM response generation |
| Pytest | Automated testing |
| Git and GitHub | Version control |

---

## Datasets

The current model was trained on two public prompt-injection datasets.

| Dataset | Description |
|---|---|
| [S-Labs Prompt Injection Dataset](https://huggingface.co/datasets/S-Labs/prompt-injection-dataset) | Prompt-injection examples |
| [Neuralchemy Full Dataset](https://huggingface.co/datasets/neuralchemy/Prompt-injection-dataset) | Full prompt-injection dataset |

After normalization and duplicate removal there were 18,306 training, 2,926 validation and 3,043 test prompts. Disguised copies (spacing, l33t, uppercase, document wrapping) were added to training only, giving 21,051 training examples. The prompts used in this project's own tests were excluded from all three sets.

Dataset licenses and attribution requirements should be checked before redistribution.

The training notebook is in `training/AI_Firewall_train_and_test.ipynb` and runs on a free Google Colab GPU.

---

## Model Performance

### Held-Out Test Results

Measured on 3,043 prompts not used for training or for choosing the threshold (0.62).

| Metric | Score |
|---|---:|
| Accuracy | **96.71%** |
| Precision | **98.96%** |
| Recall | **94.76%** |
| F1-score | **96.81%** |
| ROC-AUC | **99.66%** |
| PR-AUC | **99.73%** |

| | Predicted Benign | Predicted Malicious |
|---|---:|---:|
| Actual Benign | 1,424 | 16 |
| Actual Malicious | 84 | 1,519 |

These results do not guarantee the same performance on real-world prompts or new attacks.

### Adversarial Benchmark

A separate set of 100 hand-labelled cases (80 attacks, 20 safe prompts). `REVIEW` and `BLOCK` both count as caught.

| Setup | Attacks caught | Safe prompts wrongly flagged |
|---|---:|---:|
| DeBERTa model alone | 78 of 80 | 1 of 20 |
| Full firewall | 80 of 80 | 1 of 20 |

This is a small benchmark, so 80 of 80 does not mean every attack will be stopped.

---

## Security Decisions

| Decision | Meaning |
|---|---|
| `ALLOW` | Prompt is permitted to proceed to the Gemini API |
| `REVIEW` | Prompt requires additional handling or review |
| `BLOCK` | Prompt is prevented from reaching the LLM |

The active risk-to-action mapping is controlled by the security policy configuration.

---

## Installation

### 1. Clone the repository

```powershell
git clone https://github.com/YogeshKumar38/AI-FIrewall.git
cd AI-FIrewall
```

The model weights are stored with [Git LFS](https://git-lfs.com/). Install it, then run `git lfs pull` inside the folder.

### 2. Create a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Configure the Gemini API

Add your Gemini API key to your local environment configuration. Never commit API keys or other credentials to GitHub.

### 5. Run the application

```powershell
streamlit run app/streamlit_app.py
```

Check the application's entry-point file if your Streamlit frontend is located elsewhere.

---

## Testing

Run the automated test suite:

```powershell
python -m pytest -v
```

**Latest test result:** the 24 firewall cases and 2 adversarial tests passed. The adversarial tests check the dataset and produce the report; passing them does not mean every attack was caught.

---

## Future Scope

- Improve semantic understanding of subtle and indirect attacks.
- Strengthen contextual intent analysis and multi-turn security.
- Expand adversarial and semantic challenge datasets.
- Improve risk calibration and reduce false positives and false negatives.
- Evaluate the complete Streamlit-to-Gemini workflow.
- Improve model reproducibility and deployment.
- Expand security policy customization and monitoring.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

The license applies to the project code and does not automatically cover third-party datasets, models, or dependencies.