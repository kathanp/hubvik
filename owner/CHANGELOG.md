# Changelog

## 0.1.0

First version. `createOwner` serves one page with Undo, Approve, Reject, Resume, and on/off buttons, plus new devices, limited devices, and suggestions when a fence and a learner are attached. Alerts go out by phone (ntfy), email (SMTP over TLS), or webhook. The top of the screen says what to do first, and `next()` returns it. Each device page has advice. Messages about one device are one story, and `joinMs` joins calm alerts. `people` adds family members as helper or viewer. Each device has a page with its history, and a summary goes out once a week. `quiet` holds calm alerts at night. A button sends a test alert. `createCertificate` and `listen({ tls })` encrypt the connection. `checkpoint` and `restore` keep the history. The page needs a password, runs no script, and is reachable only from the same computer by default.
