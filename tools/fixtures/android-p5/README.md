# Android qualification fixture

Deliberately defective request counter. The single action must increase
the displayed count by one. This is a synthetic test, not a shipped app.
Build with Gradle's pinned native SDK task and separately run the actual
instrumentation APK against a disposable Android emulator.

UI Skill native Android standard scope (ifinsta/ui-skill at
bcb853aed17d3466803d5d483021abef9debe6b5). Human brief: an operator
checking a request needs a clear one-action interface on a small phone;
available attention may be limited, and duplicate counting is misleading.
Show accurate count, preserve it on recreation, use solid accessible
colours, readable system text and at least 48dp touch area. No imagery,
tracking, personal information, permission requests or invented approval.
Synthetic status is not a claim of real request processing. Human release
review, assistive technology, compact/expanded and large-text verification
are separate gates.
