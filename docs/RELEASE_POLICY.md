# Release and distribution policy

The public release includes the library and CLI, synthetic tests, evaluation tools, user documentation and curated numeric benchmark records. `release-files.json` defines the permitted paths. CI checks the Git tree, wheel and source distribution against this policy, verifies required source files and runs tests from the unpacked source distribution.

Local environments, credentials, registration information, internal handovers, planning notes, investigation reports, original benchmark packages/images, raw model replies and process logs stay outside the public release. Keep applicable upstream notices when obtaining third-party datasets or models; this project does not grant rights to them.

The wheel contains the installable package and distribution metadata. The source distribution includes the evaluation scripts and synthetic fixtures needed by the tests. Published downloads include SHA-256 checksums. Existing version tags and assets retain their identity; corrections use a new version.

Development builds use a distinct version. CITATION.cff identifies the published release until a new release is tagged. Compatibility changes are listed in CHANGELOG.md. Releases in the 0.1.1 alpha series are previews; use the latest alpha for current fixes. The security reporting and support policy is in SECURITY.md. Historical measurements retain their original software/model versions and are not relabelled as measurements of newer engineering releases.
