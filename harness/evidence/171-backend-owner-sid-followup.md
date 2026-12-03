# Phase171 Windows fixture/recipe ownership follow-up

Read-only review of the two added Windows icacls/setowner lines in harness/native_core.py and the matching documentation recipe. The current OS User SID is obtained through WindowsIdentity; it is passed as an explicit numeric SID, applied only to the newly created/copied synthetic input, and nonzero status refuses before app-stage. DACL protection and trusted SYSTEM/Administrators entries remain unchanged. This aligns the fixture with securefs.Private's preexisting exact User SID owner requirement; granting a private DACL alone does not establish that owner. No product predicate or credential/runtime authority changes.

No additional concrete finding. The harness change is exactly two lines; removing the matching two recipe lines reproduces the previously reviewed guide hash. README is unchanged, and the other 22 source hashes still match the final source report. The original 23-source report, prose addendum and control records are retained as historical reviews; this follow-up supplies the operative changed harness/guide hashes.

No tests, PowerShell/native Windows execution, provider calls, history replay or application launch were performed. This is a source-backed fixture correction, not a claim of actual Windows success or runtime/secret-delivery qualification. Fresh six-target bundle acceptance remains pending.
