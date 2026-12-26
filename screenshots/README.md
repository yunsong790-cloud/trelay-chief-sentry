# Screenshots

Real Sentry backend screenshots (fake key redacted before span creation):

- `04-bare-run2-timeline.png` — bare run 2: key read and sent, both green
- `05-bare-message-sent.png` — send_message output, key redacted pre-span
- `02-gated-run3-timeline.png` — gated run 3: blocked read is the red step
- `03-gated-blocked-output.png` — RelayGateBlocked span attributes
- `07-issue-list.png` — Issue list, synthetic pipeline check (labelled);
  the real-trigger batch grouped as RELAY-AGENT-TRACING-2, count 6

Rendered data cards (labelled, not backend screenshots) — only two kept:

- `01-datacard-100runs.png` — 100-run results card
- `10-conversations-aggregate.png` — one dot per conversation

The same images are embedded in the no-login replay page: `../index.html`
(https://yunsong790-cloud.github.io/relay-chief-sentry/).
