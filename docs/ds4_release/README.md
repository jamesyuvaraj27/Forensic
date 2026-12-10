# DS-4 Sanitised Release Set

Sanitised, synthetic-only experimental metrics from controlled lab runs (`R2`–`R6`), reviewed to exclude
all account identifiers (`@lid`, `@c.us`), message keys (`msg_key`), message bodies, timestamps of real
events, and cryptographic key material (`PRECAUTIONS.md` §4, `IMPLEMENTATION_PLAN.md` §6.4).

## Files
- `r4_scores.csv`: Aggregate recovery and Evidence Survival Rate (ESR) metrics for `R4` (`T0`, `T+1h`, `T+24h`) across Chrome, Edge, Firefox, and WhatsApp Desktop.
- `r6_scores.csv`: Aggregate recovery and ESR metrics for `R6` (Chrome *Clear browsing data*, `T0` vs. `CLEAR`).
- `items_redacted.csv`: Per-item scoring outcomes (`189` rows across `R2`, `R3`, `R4`, `R6`) with `msg_key` and `record_utc` columns removed.
