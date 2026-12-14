# Writing release notes

Use the established release structure in [v1.1.3](v1.1.3.md) and [v1.1.4](v1.1.4.md) before drafting a new version.

## Structure

1. Start with `# agent-tool vX.Y.Z`.
2. Keep `## Quick Start` first. Include download, installation and client restart instructions, the example request an agent can follow, and the Strict mode and Soft mode instruction examples.
3. Put additions under `## What's New`. Group larger releases with descriptive `###` headings.
4. Put corrected behavior under `## What's Fixed` when applicable.
5. Put changed output, migration requirements and practical limitations under `## Compatibility Notes` when applicable.

Describe user-visible behavior, short usage examples and limits. Refer to one relevant help section for full parameter details. Leave private identifiers, internal work history, test counts and corpus measurements out of public notes.

## Preparation and publication

Read the previous notes and the unreleased changes, write `docs/releases/vX.Y.Z.md`, update the source version, inspect the public content and commit it before dispatching the release.

The release script and workflow check the version, tracked note file and title. Their checks do not establish that the body follows this structure. Review the sections before publishing.

The tracked Markdown file is the source for the GitHub Release body. When correcting published notes, update and push that file, then use it as the notes file for the existing release. Verify that the remote body matches. A notes-only correction does not require replacing the release binaries or tag.
