---
section: Tests
---
Kernel and unit tests now share one principal-context holder helper and
one owning-test-module handler stub. Copied `holder()` aliases and
`loadNsSpoofClass()` loaders are gone. Product behavior is unchanged.
