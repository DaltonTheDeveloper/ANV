# 168 narrow capture-test oracle addendum

The original final report/manifest remain unchanged and historical: report SHA25658c2c1d75f51e4dcc3d5923f898e5eab0fb9133f2f54b41a62bd262822692c1e, manifest92bd42dfe672a36dbd4b50620ab6158b562322ec0ea86d37e042719f014c5e26.

Reviewed only the new TestPodmanCapabilityCaptureBounds delta. Both8193/8192 input readers now expose only io.Reader, hiding bytes.Reader.WriterTo, and the test explicitly rejects a capture implementing io.ReaderFrom. io.Copy tries the source WriterTo first: the old inputs could therefore exercise bounded Write while concealing an accidentally promoted destination ReaderFrom. This was the backend review's Low test-oracle coverage issue, not a current runtime bypass; capabilityCapture already has a named, nonembedded buffer and exposes no ReaderFrom.

The new wrappers force the intended reader-to-writer path while retaining overflow refusal and exact-boundary positive. The explicit ReaderFrom assertion also detects future method promotion independently. Diff inspection confirms every other byte in the file is unchanged. Across the original reviewed source set this is the only changed file; all production, validator, CLI, docs and other test hashes match the final review.

Static-only follow-up; no Go/broad/provider/native retest was performed here. Author/backend focused reruns are separate evidence. Actual new AMD64/ARM64 capability qualification and all80 aggregate gates remain pending. Original findings and fixed controls retain their prior scope.
