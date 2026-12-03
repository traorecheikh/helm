# Taste

- Prefers relying on established libraries/packages instead of hand-written implementations, explicitly for better quality and security (e.g. asking that the Python agent not be all hand-rolled code). Confidence: 0.75

- Expects the agent to verify work end-to-end itself before publishing — build, install on the real device, take screenshots, read the logs — rather than asking the user to check things manually. Confidence: 0.85

- Rejects "known limitations / what I couldn't do" as an acceptable final state: when the assistant lists remaining gaps, wants them closed ("I need no limit") rather than documented. Confidence: 0.55

- Pushes back on adding external third-party services (Slack, Telegram, webhooks) when the in-house component already covers the scenario; wants the need for extra infrastructure justified rather than assumed. Confidence: 0.6

- Corrects silent/understated handling of critical incidents: critical outages must trigger loud, high-importance alerts (ringing notification, dedicated critical channel) instead of a quiet "reconnecting" message. Confidence: 0.7
