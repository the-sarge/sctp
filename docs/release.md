# Releasing sctp

This fork publishes source-only Go library releases under the portfolio publication policy's Library tier: an annotated tag and a GitHub Release, with no release workflow, binaries, or checksums.

The module path stays `github.com/pion/sctp`, so consumers select a release with `replace github.com/pion/sctp => github.com/the-sarge/sctp vX.Y.Z`. The fork's tags share pion's `v1` number space, and the repository also holds every inherited pion tag. Never move, reuse, or delete a tag, and push only the one new tag: never run `git push --tags`, which would publish pion tags fetched from the `upstream` remote.

1. **Prepare.** In a dedicated worktree on a feature branch, choose the version deliberately and add its `CHANGELOG.md` entry. The entry states user-visible changes, compatibility, and which platforms are tested and which are only built. Merge the PR after required CI passes.
2. **Validate the exact commit.** Record the candidate SHA, the merged commit on `origin/main`. In a clean worktree checked out at that SHA, run `task preflight` and confirm that its `preflight head` line matches. Dispatch deep checks at the same commit with `gh workflow run deep-checks.yml --ref main`, confirm that the run's `headSha` matches, and wait for every job to pass. Confirm that neither the tag nor a GitHub Release exists yet for the version.
3. **Tag.** Run `git tag -a vX.Y.Z <sha> -m vX.Y.Z` and then `git push origin vX.Y.Z`.
4. **Publish.** Run `gh release create vX.Y.Z --repo the-sarge/sctp --verify-tag --title vX.Y.Z --notes-file <notes>`. Build the notes from the version's CHANGELOG entry, followed by a Validation section with the tagged SHA, the local gate's platform and Go version, and the deep-checks run URL.
5. **Verify.** Confirm that `git cat-file -t vX.Y.Z` reports `tag` and that the tag targets the validated SHA. In a scratch module that requires `github.com/pion/sctp` and replaces it with `github.com/the-sarge/sctp vX.Y.Z`, run `go mod download`, which fetches the release through `proxy.golang.org`, and then `go build`. Record the evidence in the release's Validation section.

If validation fails, fix the problem in a new PR and start again at step 1. Once a tag is pushed, it is immutable. If a published release is wrong, publish a new patch version instead.
