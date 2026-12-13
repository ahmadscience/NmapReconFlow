# Protecting reports and reporting security problems

Keep results in a private directory outside the repository. Reports, raw
output and screenshots can contain internal names, addresses and secrets.
New files created by the main script use a restrictive permission mask.
Existing files retain their previous permissions.

- Review config files before use. A webhook URL can send information to
  another service. Only use endpoints you control or trust.
- Check `git status --short` and `git diff --cached` before committing.
  Ignore rules do not cover arbitrary filenames or previously tracked files.
- If a secret was published, revoke or rotate it. Deleting the current copy
  leaves earlier versions in Git history.

## Reporting a problem

[Report a vulnerability privately](https://github.com/ahmadscience/NmapReconFlow/security/advisories/new).
Sign in to GitHub, describe the affected version and explain the impact.
If the link does not open, go to the repository's **Security** tab and
choose **Report a vulnerability**. Keep security details out of public
comments, pull requests and issues.

[Report an ordinary bug or confusing instruction](https://github.com/ahmadscience/NmapReconFlow/issues/new/choose).
This form is public. Please include the project version, OS, Bash version, expected
behavior and actual behavior. Use a small fictional example. Review every
attachment and remove identifying information.
