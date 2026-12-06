# AI Security Copilot

## Configuration

Set these environment variables in the backend runtime (never in the browser):
- `AI_API_KEY`: secret key for an OpenAI-compatible chat-completions provider.
- `AI_BASE_URL`: provider API base URL; defaults to `https://api.openai.com/v1`.
- `AI_MODEL`: model identifier; defaults to `gpt-4o-mini`.

The provider key is read only by the backend. Do not commit real keys or expose them through `NEXT_PUBLIC_*` variables.

## Data handling

The Copilot receives the user's question and a bounded subset of scan evidence (hostname, summary, up to 30 findings). It does not receive cookies, credentials, request headers, response bodies, or arbitrary scan artifacts.

## Safety boundary

The model is an explanation and learning layer, not an autonomous scanner or command executor. It has no tool interface and cannot change target scope, verify ownership, or trigger scans. Treat model output as advisory and review remediation before applying it.

## API

`POST /api/copilot/chat`

Request:
```json
{
  "question": "Explain the missing content security policy",
  "scan_result": {
    "hostname": "example.org",
    "summary": {"high": 1},
    "findings": []
  }
}
```

Response: `{"answer":"..."}`

The endpoint returns HTTP 503 if provider credentials are not configured.
