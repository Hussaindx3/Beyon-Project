# Work Log

Write two or three lines every working day. This log feeds the bi-weekly
reflections and the thesis.

| Date | What I did | Problem / how I solved it | AI assistance used (if any) |
|------|------------|---------------------------|-----------------------------|
| 26 Sep 2026 | Installed tools (Python, Git, VS Code, Docker); created private GitHub repo; set up project structure; ran FastAPI + PostgreSQL in Docker (all health checks OK); drafted synthetic data dictionary | Docker engine was not running → started Docker Desktop. Clone failed because I used the example URL → used my real repo URL. Downloaded files were missing → downloaded them before copying | Project skeleton and data dictionary drafted with Claude; I reviewed, ran and tested every file |
| 27 Sep 2026 | Built synthetic data generator (6 tables, 10 injected error types, answer key); added generator tests; added DB connection timeout | DB-down test took 130s on Windows because the connection waited for the OS timeout → added a 5s connect_timeout and mocked the failure in the test | Generator code and fix drafted with Claude; I ran, tested and reviewed them |
| 27 Sep 2026 | Built baseline data-quality profiler (14 checks); it matches the answer key exactly; wrote D1 outline | Explained why 331 issues vs 361 injected (missing fields counted in completeness; duplicates also flagged as sector mismatch) | Profiler and outline drafted with Claude; I ran and verified the results |