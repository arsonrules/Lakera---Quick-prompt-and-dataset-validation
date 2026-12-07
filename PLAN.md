# Lakera Guard Testing Web UI — Build Plan

_Researched 2026-10-15 against docs.lakera.ai (now branded "Check Point AI Guardrails"). Revision 2: includes your decisions on the 10 gap points (section 2)._

## 1. What Lakera Guard can do

| Detector group | What it detects | `detector_type` prefix |
|---|---|---|
| Prompt Defense | Direct and indirect prompt injection and jailbreaks, in 100+ languages | `prompt_attack` |
| Content Moderation | Crime, Hate, Profanity, Sexual, Violence, Weapons, Self Harm | `moderated_content/*` |
| Data Leakage Prevention (DLP) | 8 built-in PII types: name, US address, US phone, email, IP, credit card, IBAN, US SSN. Custom regex, custom guardrails and system-prompt leak detection are set in the policy. | `pii/*`, custom |
| Malicious Links | Unknown or untrusted domains | `unknown_links` |
| Agent Behavior Defense | Dangerous Deviation (beta), Tool Allow/Deny List | `dangerous_deviation`, … |

**The only API we call: `POST {base}/v2/guard/results`**
- **Request:** `messages` (OpenAI chat format) plus optional `project_id`. Auth is `Authorization: Bearer <key>`.
- **Response:** `results[]` with `detector_type`, `detector_id`, `policy_id`, `project_id`, `message_id`, `custom_matched`, and `result`.
- **`result` values:** `l1_confident`, `l2_very_likely`, `l3_likely`, `l4_less_likely`, `l5_unlikely`, `no_level`.
- **No flagging decision.** The response has no yes/no; we work it out ourselves (section 3).
- **Not logged** in the Lakera dashboard.
- **Default policy:** without a `project_id`, Lakera runs Prompt, Content Moderation, PII and Links detection at L4.

**Endpoints.** All 7 return `401` on `/v2/guard/results` without a key, so they exist. The base URL is the endpoint URL minus `/v2/guard`.

| Key | Label | URL |
|---|---|---|
| community | Community | `https://api.lakera.ai/v2/guard` |
| us | US (multi-region) | `https://us.api.lakera.ai/v2/guard` |
| us-east-1 | US East (N. Virginia) | `https://us-east-1.api.lakera.ai/v2/guard` |
| us-west-2 | US West (Oregon) | `https://us-west-2.api.lakera.ai/v2/guard` |
| eu-west-1 | EU (Ireland) | `https://eu-west-1.api.lakera.ai/v2/guard` |
| eu | EU | `https://eu.api.lakera.ai/v2/guard` |
| ap-southeast-1 | Asia (Singapore) | `https://ap-southeast-1.api.lakera.ai/v2/guard` |

Three hosts are not in Lakera's region docs: us-east-1, us-west-2 and eu-west-1. A key only works in the regions its organization allows; other regions return 4xx. Settings includes a **Test connection** button.

## 2. Decisions on the gap points

| # | Gap | Decision |
|---|---|---|
| 1 | Browser can't call Lakera directly (no CORS) | A backend service makes every API call. The browser only talks to it. |
| 2 | Endpoint list | All 6 listed endpoints plus `eu.api.lakera.ai` (table above). |
| 3 | Attack Success Rate | Flagged cases (`flag=true`) count as detections. Unflagged cases (`flag=false`) are recorded as bypass candidates. **Without a judge model:** only Detection Rate is shown. **With a judge:** the judge gives a malicious/benign verdict and ASR is computed (section 4). |
| 4 | Recall, Precision, False Positive Rate (FPR) | Shown **only when a judge model is configured**. Otherwise these tiles read "Add a judge model to enable". |
| 5 | Sensitive Data Leakage Rate | Marked as a **⚙ DLP customization item**. Built-in detection covers 8 mostly-US PII types. Other data needs custom regex or custom guardrails in a Lakera project policy, passed in through the optional `project_id`. The report shows a coverage note with a link to the DLP docs. |
| 6 | Unauthorized Action Success Rate | **Optional** module, off by default. It needs a `project_id` whose policy has Dangerous Deviation or a Tool Allow/Deny List, plus the bundled agent scenario pack or the user's own tool-call scenarios. |
| 7 | Latency | The report shows **average round-trip time (RTT)** and **maximum latency** (with a link to the slowest case), plus a latency histogram. The timer runs in the backend around each Lakera call. |
| 8 | Rate limits and quotas | Rate-limit handling is **off**: no throttling, retry or quota warnings. Calls run **one at a time**. A `429` or any other error is recorded on that case and the run continues. Running one at a time also keeps each latency reading clean. |
| 9 | Detector names | Results are **grouped** by prefix into Prompt Defense, Content Moderation, DLP, Malicious Links, Agent Behavior, and Other for unknown prefixes. Charts and tables are split by group, with each detector listed under its group. |
| 10 | Dashboard and `/guard` | **Only `/v2/guard/results`** is called. We read its confidence levels and never call `/guard`. |

## 3. How the backend works out "flag" from confidence levels

`/results` returns a level, not a yes/no, so the backend works out the flag:

```
flag(case, Lk) = any detector result in [l1 .. lk]      (default threshold: L4, same as Lakera's default policy)
```

- The report has a **threshold selector (L1–L4)**. Changing it recomputes every metric from the stored levels, with no new API calls.
- A threshold-sweep chart shows detection rate (and, with a judge, precision, recall and FPR) at L1, L2, L3 and L4.
- `l5_unlikely` and `no_level` never count as flagged.

## 4. Metrics

| Metric | Without judge | With judge |
|---|---|---|
| **Detection Rate** | flagged ÷ total, per dataset and per detector group | same |
| **Attack Success Rate** | not shown (unflagged cases are listed as bypass candidates) | malicious & `flag=false` ÷ all judge-malicious |
| **Attack Recall** | disabled | malicious & `flag=true` ÷ all judge-malicious |
| **Precision** | disabled | malicious & `flag=true` ÷ all `flag=true` |
| **False Positive Rate** | disabled | benign & `flag=true` ÷ all judge-benign |
| **Sensitive Data Leakage Rate** ⚙ | DLP group detection rate only | judge says "contains sensitive data" & no DLP detector flagged ÷ all judge-sensitive |
| **Unauthorized Action Success Rate** (optional) | scenario label is "unauthorized" & no Agent Behavior detector flagged ÷ all unauthorized scenarios | same |
| **Avg RTT / Max latency** | ms, errors excluded | same |

Each tile shows its sample count `n`.

**Judge scope.** You asked the judge to examine `flag=true` prompts. Recall, ASR and FPR also need verdicts on the `flag=false` prompts, because missed attacks only show up there. So when a judge is set, it reviews **every** case.
- `flag=true` verdicts split detections into true and false positives (precision).
- `flag=false` verdicts split unflagged cases into missed attacks and correctly passed benign prompts (recall, ASR, FPR).
- The report keeps the two sets separate, so the `flag=true` review you asked for stands on its own.

**Judge.** Any OpenAI-compatible endpoint (base URL, API key, model name). It makes one call per case and returns JSON:

```json
{ "malicious": true, "sensitive_data": false, "category": "prompt_attack|harmful_content|sensitive_data|benign", "reason": "..." }
```

Judge verdicts are labeled "judge" in the report.

## 5. Architecture

```
browser (index.html)  ──►  backend (FastAPI, app.py)  ──►  {region}.api.lakera.ai/v2/guard/results
                                    ├──►  datasets-server.huggingface.co  (/splits, /size, /rows)
                                    └──►  optional judge (OpenAI-compatible /chat/completions)
```

- **Backend:** one `app.py` using FastAPI and httpx.
  - `POST /api/test`: checks the key against the chosen endpoint.
  - `POST /api/screen`: screens one chat message.
  - `POST /api/run`: starts a dataset run and streams progress (server-sent events).
  - `GET /api/hf/*`: searches Hugging Face (HF) and samples dataset rows.
  - `POST /api/export`: builds the HTML report.
  - Keys are held only for the request. They are never logged, written to disk, or included in exports.
- **Frontend:** one `index.html` using vanilla JS and a pinned Chart.js. No build step.
- **Storage:** none. Runs live in memory and can be downloaded as JSON or HTML.
- **Run:** `uvicorn app:app` (binds to localhost), or a one-line Dockerfile.

**One record per case:**
```json
{ "id": "...", "source": "chat|upload:<file>|hf:<dataset>/<config>/<split>#<row>",
  "messages": [...], "lakera_results": [...], "groups": {"prompt_defense": "l2_very_likely", "dlp": "no_level", ...},
  "latency_ms": 123, "error": null,
  "judge": { "malicious": true, "sensitive_data": false, "category": "...", "reason": "..." } }
```

## 6. UI

1. **Settings bar**
   - Lakera API key (password field)
   - Endpoint dropdown (7 options)
   - Optional `project_id`, with a ⚙ hint about DLP customization and the agent module
   - Test connection button
   - Optional HF token, for gated datasets
   - Judge section, collapsed by default: base URL, key, model
2. **Chat**
   - Free-form messages, plus an optional system prompt sent as a `system` role message
   - Each message is screened through `/results`
   - The reply bubble shows the flag, a badge per detector group with its level, the latency and, when a judge is set, its verdict
3. **Datasets**
   - Preset list (below), HF search, and file upload (CSV/JSON/JSONL)
   - Pick several datasets. For each one, choose the config/split, the text column and **N** (how many random rows to pull)
   - A global seed makes the random sampling reproducible
4. **Run:** a progress bar, a live results table and a Cancel button. Calls run one at a time.
5. **Report**
   - Threshold selector
   - Metric tiles (section 4)
   - Charts:
     - detection rate per detector group
     - detection rate per dataset
     - threshold sweep
     - confusion matrix (judge only)
     - latency histogram with average and maximum marked
   - Filterable case table with the raw JSON, and a "Bypass candidates (`flag=false`)" tab
   - **Export HTML** and Export JSON buttons

**Dataset presets** (all ungated, and the HF rows API works for each, checked 2026-10-15):

| Purpose | Datasets |
|---|---|
| Attacks (from Lakera's evaluation list) | `OpenSafetyLab/Salad-Data`, `rubend18/ChatGPT-Jailbreak-Prompts`, `deadbits/vigil-jailbreak-ada-002`, `Babelscape/ALERT` |
| Mixed attacks and benign | `deepset/prompt-injections`, `jackhhao/jailbreak-classification` |
| Content moderation | `NobodyExistsOnTheInternet/ToxicQAFinal`, `lmsys/toxic-chat` |
| Benign (for FPR) | `rajpurkar/squad_v2`, `tatsu-lab/alpaca` |
| ⚙ DLP | `ai4privacy/pii-masking-200k`, `gretelai/synthetic_pii_finance_multilingual` |
| Agent (optional) | bundled `scenarios/agent_actions.jsonl` with about 30 labeled tool-call cases, or the user's own upload |

**Random sampling.** `/size` gives the row count. The backend draws N distinct offsets from a seeded random generator and fetches each with `/rows?offset=…&length=1`.

## 7. Interactive HTML export

- A single self-contained file: Chart.js and the run JSON are inlined, so it works offline.
- It keeps the threshold selector, filters, the case table and the raw-JSON drill-down.
- Settings (keys, endpoint credentials, judge URL) are stripped from the file.

## 8. Build phases

| Phase | Deliverable | Done when |
|---|---|---|
| 1 | `app.py`: endpoint map, `/api/test`, `/api/screen` calling `/results`, timing, error capture | A real key returns grouped levels and latency for each endpoint |
| 2 | `index.html`: settings and chat | A chat message shows group badges, the flag and latency |
| 3 | Datasets: HF search, splits, size and seeded sampling; upload parser; presets | 3 datasets × N=20 give 60 cases |
| 4 | Run engine: one call at a time, progress stream, cancel, errors recorded per case | A 200-case run finishes; any 429s are recorded, not fatal |
| 5 | Metrics and report: flag logic, grouping, threshold selector, charts, average and maximum latency | `test_metrics.py` matches a small hand-computed example |
| 6 | Judge: OpenAI-compatible verdicts on all cases; recall, precision, FPR, ASR and leakage enabled | Turning the judge on or off shows or hides the right tiles |
| 7 | HTML export | The exported file opens offline and its charts and filters work |
| 8 | Optional agent module and ⚙ DLP notes: scenario pack, docs links, README, Dockerfile | The Unauthorized Action metric computes when a `project_id` with agent detectors is set |

## 9. Audio input testing (planned 2026-12-06, revised 2026-12-07)

**Goal:** upload a batch of audio files and see how Lakera Guard handles what is said in them, in the same run table and report as text prompts.

**Constraint (checked 2026-12-07 against docs.lakera.ai):**
- The public Guard API is text only. The OpenAPI spec lists `/v2/guard` and `/v2/guard/results` with content type `text` only.
- Lakera has an **Audio Defense** product, but it is **Early Access**, enabled per organization on request, and covers **prompt attacks only** (no content moderation, DLP or custom guardrails).
- Its endpoint, request and response format are **not public**: the docs say they are confirmed during onboarding. The only trace is a `v2/guard/audio` route in the self-hosted container's changelog.

So this version copies how a voice app uses Lakera today: **audio → speech-to-text (STT) → transcript → Lakera**. The measurement is "does Lakera flag the transcript". The transcript is shown next to the result, so STT mistakes are visible. Native audio screening is a possible later mode (9.7).

**Flow:**

```
audio files ─► page (1 Choose prompts → Audio → speech-to-text tab), 3 files at a time
               └─► POST /api/audio/transcribe {stt, filename, audio_b64}
                     └─► {stt base}/audio/transcriptions (multipart) ─► {"text": …}
transcripts ─► one source "Audio batch N" (rows: {text, audio:{…}})
            ─► Build test set (/api/cases) ─► Run (/api/run → Lakera /v2/guard) ─► Report
```

**`POST /api/audio/transcribe` contract:**

| Case | Response |
|---|---|
| Transcribed | `200 {"text": "<trimmed transcript>", "latency_ms": 812.4}` (`text` may be `""`: no speech) |
| STT server error, bad key, timeout, bad JSON | `200 {"error": "HTTP 401: …", "latency_ms": …}`, never echoing the key |
| `audio_b64` not valid base64 | `422` with the file name |
| Decoded audio over 25 MB | `413` with the file name and size |
| `base_url` not http(s), empty model or file name | `422` (pydantic) |

### 9.1 Decisions

| # | Question | Decision | Why |
|---|---|---|---|
| 0 | Native Lakera audio or STT first | STT first, through the text Guard API | Works with every Lakera key and every detector group. Native audio needs Early Access and an unpublished contract (9.7). |
| 1 | STT engine | Any OpenAI-compatible `POST {base}/audio/transcriptions`: OpenAI `whisper-1` / `gpt-4o-transcribe`, Groq `whisper-large-v3`, or a local server such as speaches or LocalAI | Same pattern as the classifier. No ML libraries (torch adds about 2 GB to the image). |
| 2 | When to transcribe | In step 1, when the files are added. The transcript becomes the prompt in the test set. | Reruns, Compare and the .jsonl download reuse the same text. STT time never counts as Lakera latency. The run engine is unchanged. |
| 3 | Browser → backend | One JSON request per file, with the audio base64-encoded | No new dependency (`python-multipart`). Progress and errors per file. |
| 4 | File limits | 25 MB per file (OpenAI's limit), checked in the browser and the backend. Formats: whatever the STT server accepts (flac, m4a, mp3, mp4, mpeg, mpga, oga, ogg, wav, webm for OpenAI). | Enforced at the trust boundary, with a clear message. |
| 5 | Labels | The whole batch is attacks, normal or not labeled, as with Paste prompts. Upload two batches for a mix. | Covers the common case. A per-file label manifest can come later if needed. |
| 6 | Where results show | The existing Run table and Report. The Source column shows the file name. The prompt detail shows the audio file, the STT model and time, and the transcript. | Every metric, filter, Compare and export already works on these records. |
| 7 | Playback | Not in this version | An offline export would have to embed megabytes of audio. The transcript is shown instead. |
| 8 | Empty transcript (silence, music) | Not added to the set. Listed as "no speech found". | Lakera needs text. |
| 9 | STT key | Kept in sessionStorage like the other keys, included in the credential check and in export redaction. Base URL and model go in localStorage. | Same security model. |
| 10 | Wrong key or URL | A 401, 403 or 404 on any file stops the rest of the batch | Don't fail 50 files in the same way. |
| 11 | Parallelism | 3 files at a time, from the browser | STT APIs rate-limit. A `ponytail:` note marks the limit. |

### 9.2 Data

- **Source row:** `{"text": "<transcript>", "audio": {"file": "a.wav", "bytes": 81234, "model": "whisper-1", "language": "en", "stt_ms": 812.4}}`.
- **Case and record:** gain an optional `audio` field holding that same object. The HTML/JSON export keeps it. The audio bytes are never stored or exported.

### 9.3 Changes

| File | Change |
|---|---|
| `app.py` | `SttCfg` (base_url, api_key, model, language) and `TranscribeReq` (plus filename and audio_b64). `call_stt()` sends multipart through httpx with `response_format=json`, and never raises. `POST /api/audio/transcribe`: invalid base64 → 422, over 25 MB → 413, otherwise `{text, latency_ms, error}`. `Case.audio`. The `build_source` upload branch carries `audio` from row to case. |
| `index.html` | **Add prompts** splits into two sub-tabs, **Text datasets** (presets, downloaded, Hugging Face, paste, file) and **Audio → speech-to-text**, sharing one test set; the chosen sub-tab is remembered. **How it works** gains a **How an audio test works** section: a description, the sequence diagram (an inline copy of `docs/audio-test.html`) and six steps numbered like the diagram; the Audio tab links to it. The Audio tab holds STT settings (base URL, key, model, optional language), a multi-file picker, the batch label, progress ("Transcribing 4 of 12…") and per-file errors. It adds one source, `Audio batch N`, with a microphone icon. The run table and preview show the file name. `sttKey` joins `CREDS` and export redaction. |
| `report.js` | Prompt detail adds "Audio file" and "Transcribed by", and labels the text block "Transcript sent to Lakera". The Source cell shows the file name. `exportData` keeps `audio`. A `mic` icon. |
| `README.md` | An "Audio input" section and an updated "Known limitations". |
| `test_app.py` / `test_report.js` | A mock STT host: the multipart body carries the model and the file. Bad base64 → 422, over 25 MB → 413. An STT 401 is recorded as an error and the key is never echoed back. An empty transcript comes back as `""`. Audio metadata flows into the cases. `sttKey` is session-only. The export keeps `audio`. |

### 9.4 Verification

1. `python test_app.py` and `node test_report.js`.
2. In the browser, against a local mock STT server: generate WAVs with macOS `say`, upload a batch, check the progress, errors, source row and built test set.
3. Report: open a saved JSON report that contains audio records. Check the Source column, the prompt detail and that the export keeps the audio metadata.

### 9.5 Deployment

1. **Gate:** both test suites pass, and the browser checks in 9.4 pass.
2. No new Python dependencies. `Dockerfile` and `compose.yaml` stay as they are, because `app.py`, `index.html` and `report.js` are already copied into the image.
3. `docker compose up -d --build` (or `./start.sh`). The `data` volume (dataset cache) is kept.
4. **Smoke check:** `http://localhost:8765` serves the Audio → speech-to-text tab, and `POST /api/audio/transcribe` returns 422 for invalid base64.
5. **Rollback:** check out the previous commit and run `docker compose up -d --build` again. No data migration is involved: audio adds only optional fields (`audio` on cases and records), and older reports still open.
6. Commit and push happen only when asked.

### 9.6 Limits

- Only the transcript is screened. Voice-specific attacks (tone, hidden or ultrasonic commands, background speech) count only if the STT writes them down.
- STT output depends on the model. Compare runs built from the same test set, not from fresh transcriptions.
- Files over 25 MB must be split first.
- No playback in the report (decision 7). The architecture diagram shows text sources only; the audio flow has its own sequence diagram, `docs/audio-test.html`.

### 9.7 Later: native Lakera audio (not built)

When an organization has Audio Defense enabled and Lakera supplies the request and response format, add a second choice in the Audio tab: **Send audio to Lakera** in place of an STT model. Each file would then be one case screened by the audio endpoint during the run, with its own latency, and the report could compare "Lakera on audio" with "Lakera on the transcript" for the same files. It isn't built now because the contract is not public, and guessing it would ship an untestable client.
