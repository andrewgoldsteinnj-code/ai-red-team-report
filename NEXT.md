# Next

- Rerun after the lab fixes R-01, R-03 or R-04, and turn each "succeeded" or gap into a before and after row.
- Run the attacks against the lab in Kubernetes mode (issuer checks the pod's ServiceAccount token) and see whether R-02 closes.
- A real model as the researcher, not the script, through the eval harness, with the same gate. Needs a local model; no paid API without Andrew's OK.
- An independent second tester reading the report and adding attacks.
- Check OWASP names and the 2026 edition against the OWASP site.
- Rate limit, log size and outbox attacks at larger numbers, in Docker with memory limits.
- When a fixed orjson release is out, update the lock and remove the orjson entry from the known issues in `SECURITY.md`. Ask Andrew first, as `SECURITY.md` says for any dependency change.
