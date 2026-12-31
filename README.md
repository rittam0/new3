# Webhook Inbox

Early prototype for validating and deduplicating signed webhook deliveries. Intended for small service integrations.

Run tests with `python -m unittest discover -s tests` (Python 3.10+). No external dependencies.

## Scope
- HMAC-SHA256 signature verification
- Timestamp replay window
- In-memory delivery deduplication

This is an initial prototype, not a production service. Durable storage, HTTP transport, key rotation and operational metrics remain future work.
