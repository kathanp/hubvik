# Changelog

## 0.1.0

First version. `createLearner` counts which blocks the owner undid or confirmed, and scores each detector. A detector that was wrong at least twice, and in at least 20% of its answers, is reported through `onAskFirst`. It also remembers which places each device reaches on at least 3 different days, and suggests them after 7 days. It learns how much each device sends and at which hours, compares devices of one kind, and reports what is unusual through `onUnusual`. It reports slow growth, and 3 different small signs on one day. With `onAskFirstFor`, the mistakes of one device do not take a detector away from the others. `readiness` says whether practice went well enough for real blocking. `deny` and `confirm` also work after a block ended. Nothing here blocks anything.
