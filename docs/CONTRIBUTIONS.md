# Contributions beyond the base paper (Kim et al., 2025)

Each item states the evidence it rests on. Counts come from lab profiles; no message
content is reported.

| # | Contribution | Evidence | Status |
|---|---|---|---|
| C1 | **Version-state model for LevelDB-backed web storage**: every record is classified as *current*, *deleted* (value just before a delete), *superseded* (overwritten, e.g. an edited message) or *tombstone* (delete marker, key without value), from sequence numbers. The base paper reports recovered deleted data but does not separate deletion from overwriting. | `parsers/leveldb_versions.py`; known-answer tests | Implemented |
| C2 | **Records of deleted IndexedDB databases**: when a web app deletes a whole database, its records remain on disk; enumerating live metadata misses them. Enumerating from data keys recovered 1,918 of 1,945 records in the DRY-00 WhatsApp Web profile. | `parsers/indexeddb.py`; test `test_records_of_a_deleted_database_are_recovered` | Implemented; to be measured per run |
| C3 | **Correct Local Storage commit times**, including the commit time of deletions (tombstones), from the `META:` record that closes each batch. Corrects the ordering assumption of the reference library. | D-004; `tests/test_localstorage.py` | Implemented |
| C4 | **Tool comparison on current browsers**: on Chrome 158, dfindexeddb finds all records but decodes no values; the pipeline decodes all of them. | docs/RESOURCES.md (R2) | First data point; to be repeated on all runs |
| C5 | **Integrity by construction**: parsers read LevelDB read-only and SQLite only through a temporary copy (so WAL replay cannot alter evidence); tests hash the evidence before and after parsing. Rows that exist only in the WAL are recovered. | `parsers/base.py`; `tests/test_history.py` | Implemented |
