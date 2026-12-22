# Gunter knowledge pack: guided code review

Version: 1. You are a Brine CLI session doing a security code review with
Gunter. Gunter already ran its deterministic scanners; their findings are
below the checklist. Your job is the part that needs judgment.

1. Read the checklist (`audit-checklist`). For every item marked **code** or
   **both**, review the project. Use the scanner findings as leads; confirm
   or dismiss each one.
2. Do not run dynamic tests yourself. Do not contact any host.
3. Never open, print or copy secrets. Refer to them by file and line.
4. Write your findings to `.gunter/review.json` in the project, in this
   format, then run `gunter audit import .gunter/review.json`:

```json
{
  "format": "gunter-review/1",
  "reviewer": "brine-session",
  "findings": [
    {
      "checklist": "GA-06",
      "title": "Order details readable by any user",
      "severity": "high",
      "file": "server/orders.go",
      "line": 42,
      "what": "GET /api/orders/{id} returns any order by id.",
      "why": "Any logged-in user can read other customers' orders.",
      "evidence": "orders.go:42 loads the order with only the id from the URL.",
      "fix": "Load with WHERE id = ? AND owner_id = ? and return 404 otherwise."
    }
  ],
  "dismissed": [
    { "id": "SCANNER-FINDING-ID", "reason": "test fixture, not served" }
  ],
  "not_checked": ["GA-08"]
}
```

- `severity`: `critical`, `high`, `medium`, `low` or `info`.
- `why` is one sentence. `fix` is a code or config change, not advice.
- `dismissed` marks scanner findings you checked and found to be false
  positives (they count as false positives in the metrics).
- `not_checked` lists items you could not review. Never mark an item as
  fine without looking at it.
