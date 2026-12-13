#!/bin/sh
# Retired compatibility entry point. Never forward legacy arguments.
printf '%s\n' 'The legacy nmapAutomator.sh script has been retired. Nothing was started.' \
    'Read the migration notes in CHANGELOG.md or use ./nmapReconFlow.sh --help.' >&2
exit 2
