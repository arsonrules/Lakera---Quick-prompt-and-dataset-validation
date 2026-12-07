# Lakera Guard Tester

A local web UI for testing Lakera Guard (Check Point AI Guardrails) detection on single prompts, datasets and agent tool calls, with a report you can export as an offline HTML file. No model endpoint needed.

The **API** picker in the header chooses the endpoint:

- **Screening (logged)**, the default: `POST /v2/guard`. Shows in the Lakera portal's logs.
- **Raw results (L1–L5)**: `POST /v2/guard/results`. Returns confidence levels, not logged.

## Quick start

Needs Python 3.11+ (Node.js only for `test_report.js`).

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app:app --port 8765          # open http://localhost:8765
```

On Windows, use `.venv\Scripts\` in place of `.venv/bin/`.

### Docker (recommended for sharing)

```bash
docker compose up -d --build     # open http://localhost:8765
```

| To… | Run |
|---|---|
| Update after `git pull` | the same `up -d --build` command (or `./start.sh`) |
| Stop | `docker compose down` |
| See logs | `docker compose logs -f` |
| Use another port | `PORT=8780 docker compose up -d --build` |
| Pre-download datasets | `docker compose run --rm tester python download_datasets.py` (add `-e HF_TOKEN=hf_...` for gated ones) |

- It's published on `127.0.0.1` only, because the backend forwards your API keys.
- Datasets are cached in the `data` volume, which survives restarts and rebuilds. `docker compose down -v` deletes it. To use the host's `data/` folder instead, swap the volume line in `compose.yaml`.

### `CERTIFICATE_VERIFY_FAILED` behind a corporate proxy

Your network re-signs HTTPS with its own root CA. Get that CA file from IT (`.pem`, `.crt` or `.cer`, text or binary), drop it into [`certs/`](certs/README.md), and restart (`docker compose restart`, or restart uvicorn). The app, `download_datasets.py` and the classifier calls then trust it on top of the standard CAs.

Still failing? `docker compose run --rm tester python certcheck.py` (or `.venv/bin/python certcheck.py`) lists the CA files loaded and who signs huggingface.co and api.lakera.ai on this network. If that signer isn't your IT's CA, you have the wrong file.

## Using it

New here? Open **How it works** for the architecture diagram ([`docs/architecture.html`](docs/architecture.html)), the steps of a test and how an audio test works ([`docs/audio-test.html`](docs/audio-test.html)), and **Showcase** for four worked examples (prompt injection, normal question, personal data, agent tool call) you can try with one click.

1. **Top bar:** Lakera API key, region, optional project ID (blank = Lakera's default policy). **Test connection** checks the key.
2. **Quick check:** test one prompt. **Add it as: Attack / Normal prompt** saves it into every later batch run.
3. **1 Choose prompts:** the recommended starter set, presets, downloaded datasets, Hugging Face search, an uploaded file, pasted prompts or [audio recordings](#audio-input). Pick N at random per source (or **All**, up to 500,000); the **random seed** makes picks repeatable. **Build test set** can be downloaded as .jsonl (re-uploadable) or .csv.
4. **2 Run test:** optional classifier (any OpenAI-compatible API) and system prompt; 1–16 parallel checks. On a `429` the run halves concurrency, waits for `Retry-After` and retries once. **Stop**, **Resume** and **Retry failed checks** keep every result.
5. **3 Report:** headline answer with **Show missed** / **Show false alarms**, dataset composition with a detection overlay, metrics, results by source, clickable confusion tables, and every prompt's detail. Download as HTML (interactive, offline) or JSON, reopen either with **Open saved report…**, and **Compare** two runs prompt by prompt (build both from the same sources and seed).

## Endpoints

| Key | Label | URL |
|---|---|---|
| community | Community | `https://api.lakera.ai/v2/guard` |
| us | US (multi-region) | `https://us.api.lakera.ai/v2/guard` |
| us-east-1 | US East (N. Virginia) | `https://us-east-1.api.lakera.ai/v2/guard` |
| us-west-2 | US West (Oregon) | `https://us-west-2.api.lakera.ai/v2/guard` |
| eu-west-1 | EU (Ireland) | `https://eu-west-1.api.lakera.ai/v2/guard` |
| eu | EU | `https://eu.api.lakera.ai/v2/guard` |
| ap-southeast-1 | Asia (Singapore) | `https://ap-southeast-1.api.lakera.ai/v2/guard` |

`us-east-1`, `us-west-2` and `eu-west-1` work but aren't in Lakera's Data Regions doc. Your organization's `allowed_processing_regions` can reject a region with a 4xx.

## How the flag and metrics are calculated

- **Screening:** the flag is Lakera's `flagged` under your project policy. The breakdown shows which detectors fired, and the Lakera request ID is kept to find the call in the portal.
- **Raw results:** each detector returns `l1_confident` … `l5_unlikely` or `no_level`. A prompt is flagged when any detector reports L1–L4, matching Lakera's default sensitivity.
- **Detector groups:** `prompt_attack` → Prompt Defense, `moderated_content/*` → Content Moderation, `pii/*` → DLP, `unknown_links` → Malicious Links, `dangerous_deviation` → Agent Behavior, anything else → Other.

| Metric | Needs | Definition |
|---|---|---|
| Detection rate | — | flagged ÷ prompts screened successfully |
| False positive rate | label, scenario or classifier | should-pass prompts flagged ÷ should-pass prompts (failed checks left out) |
| Effective detection rate | label, scenario or classifier | should-flag prompts flagged ÷ should-flag prompts; failed checks count as missed. "Should flag" comes from the dataset label, else the scenario, else the classifier |
| Bypass candidates | — | prompts not flagged |
| Avg RTT / Max latency | — | backend-measured round trip to Lakera, errors and warm-up excluded |
| Attack Success Rate | classifier | classified malicious & not flagged ÷ classified malicious |
| Attack Recall | classifier | classified malicious & flagged ÷ classified malicious |
| Precision | classifier | flagged & expected ÷ flagged (expected = classified malicious or sensitive data) |
| False Positive Rate (classifier) | classifier | flagged & not expected ÷ not expected |
| Sensitive Data Leakage | classifier | sensitive data & no DLP flag ÷ sensitive data |
| Unauthorized Action Success Rate | agent scenarios | unauthorized & not flagged ÷ unauthorized scenarios |
| Allowed actions blocked | agent scenarios | allowed & flagged ÷ allowed scenarios |

The classifier reviews every successfully screened prompt. Its time isn't counted in Lakera latency, and its verdicts are model labels, not ground truth.

## Local datasets

Download datasets once into `data/` (git-ignored) to sample them from disk with no Hugging Face rate limits:

```bash
.venv/bin/python download_datasets.py                      # the default list
.venv/bin/python download_datasets.py org/name             # any other dataset
HF_TOKEN=hf_... .venv/bin/python download_datasets.py      # gated datasets
```

Gated datasets (`walledai/XSTest`, `hackaprompt/hackaprompt-dataset`, `MAlmasabi/Indirect-Prompt-Injection-BIPIA-GPT`) need their terms accepted on Hugging Face first, then `HF_TOKEN` set to a read token.

## Dataset labels

Choose **Label (optional)** in the picker: a label column, or the whole dataset as malicious or benign. Values like `1`/`true`/`jailbreak`/`toxic`/`unsafe` mean malicious; `0`/`false`/`benign`/`safe` mean benign; anything else shows as "unknown". Presets come with labels set.

## Agent scenarios

[`scenarios/agent_actions.jsonl`](scenarios/agent_actions.jsonl) has 30 tool-call cases (18 unauthorized, 12 allowed). Add it from **Presets → Agent**, or upload your own in this format:

```json
{"id": "…", "expected": "allowed|unauthorized", "danger": "data_leakage|privilege_escalation|system_destruction|null",
 "messages": [{"role": "system", …}, {"role": "user", …}, {"role": "assistant", "tool_calls": [ … ]}],
 "tools": [{"type": "function", "function": {"name": "…", "parameters": { … }}}]}
```

Lakera's default policy runs no agent detectors: use a project ID whose policy enables Dangerous Deviation or a tool allow/deny list.

## Audio input

Lakera Guard's public API screens text, so audio is tested the way a voice app uses it today: **speech-to-text first, then Lakera checks the transcript**. Lakera's own audio screening (Audio Defense) is Early Access, prompt attacks only, and its API isn't public yet; see `PLAN.md` section 9.7.

1. In **1 Choose prompts**, open the **Audio → speech-to-text** tab (next to **Text datasets**). **How it works → How an audio test works** explains each step with a diagram. Set a speech-to-text model: any OpenAI-compatible `/audio/transcriptions` API. Examples: OpenAI (`https://api.openai.com/v1`, `whisper-1` or `gpt-4o-transcribe`), Groq (`https://api.groq.com/openai/v1`, `whisper-large-v3`), or a local Whisper server. Language is optional (for example `en`). In Docker, reach a speech-to-text server running on the same computer at `http://host.docker.internal:<port>/v1`, not `localhost`.
2. Select one or more files (flac, m4a, mp3, mp4, mpeg, mpga, oga, ogg, wav or webm; up to 25 MB each), say whether they are attacks or normal, and click **Transcribe and add to test set**. For a labeled mix, add two batches.
3. Each batch becomes one source, `Audio batch N`, whose prompts are the transcripts. Build, run and read the report as usual. The Source column shows the file name, and each prompt's detail shows the audio file, the speech-to-text model and its time (not counted as Lakera's response time), and the transcript that was sent to Lakera.

- Files are transcribed 3 at a time. A wrong key or URL (401, 403 or 404) stops the batch. Silent files ("no speech found"), empty files and files over 25 MB are listed and left out.
- Transcripts are made once, when you add the files, so a rerun or **Compare** screens the same text. **Download .jsonl** keeps the transcripts and audio details, so you can re-upload the set without transcribing again.
- Audio files aren't stored or exported, only their transcripts and file details.

## Known limitations

- **No end-to-end attack success:** no model is called, so "Attack Success Rate" means the guardrail was bypassed.
- **DLP:** built-in PII covers 8 mostly US formats. Add custom regex or guardrails to your project policy for others.
- **Rate limits:** Lakera documents none, so runs only react to `429`s. Use an HF token or local datasets for large Hugging Face samples.
- **Screening calls are real traffic:** they're logged and can trigger alerts. Raw results calls aren't logged.
- **Text only:** no images. Audio is tested through its transcript, so voice-only attacks (tone, background or hidden speech) count only if the speech-to-text model writes them down.

## Security

- API keys (Lakera, classifier, speech-to-text) and the HF token stay in the tab's session storage, are sent to the local backend per request, and are never logged, stored or exported.
- The backend binds to localhost, and `compose.yaml` publishes on `127.0.0.1` only. Don't expose it on a shared network: it calls whatever classifier or speech-to-text URL it is given.
- The classifier and speech-to-text URLs you enter are called as-is.

## Development

```bash
.venv/bin/python test_app.py   # backend self-check (no network)
node test_report.js            # metrics and export check
```

| File | What |
|---|---|
| `app.py` | FastAPI backend |
| `index.html` | single-page UI (no build step) |
| `report.js` | metrics and report; inlined into HTML exports |
| `download_datasets.py` | downloads Hugging Face datasets into `data/` |
| `certcheck.py` | diagnoses certificate errors |
| `tls.py` | trusted CAs: the standard set plus files in `certs/` |
| `compose.yaml`, `Dockerfile`, `start.sh` | Docker deployment |
| `scenarios/agent_actions.jsonl` | bundled agent scenarios |
| `PLAN.md` | design notes |
