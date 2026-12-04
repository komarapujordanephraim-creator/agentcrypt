# Security policy

AgentCrypt reads files and never executes them, never follows symlinks and makes no network calls.

If you find a vulnerability in AgentCrypt itself (for example a crafted config that crashes the scanner or
injects content into the HTML report), please open a private security advisory on GitHub
("Security" tab, "Report a vulnerability") instead of a public issue.

All keys and tokens in `examples/` and `tests/` are fake and exist only so the rules have something to find.
