#!/usr/bin/env bash
# Exercise the public loader in an isolated directory with no user settings.
_settings_test() (
    local work
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    cd "$work" || exit 1
    export HOME="$work"
    CLI_CONFIG=""
    TOOL_MODE=""
    REPORT_FORMAT=markdown
    case "$1" in
        example)
            sed -n 's/^# \([A-Z][A-Z_0-9]*=.*\)/\1/p' "$SCRIPT_DIR/nmapReconFlow.conf.example" > .nmapReconFlow.conf
            load_config && [[ "$REPORT_FORMAT" == markdown ]] ;;
        explicit)
            printf 'REPORT_FORMAT=json\r\nEXCLUDE_FILE="private files/list" # comment' > settings
            CLI_CONFIG=settings
            load_config && [[ "$REPORT_FORMAT" == json && "$EXCLUDE_FILE" == 'private files/list' ]] ;;
        safety)
            DRY_RUN=true
            EXCLUDE_FILE=private.txt
            printf '%s\n' DRY_RUN=false EXCLUDE_FILE= > .nmapReconFlow.conf
            load_config && [[ "$DRY_RUN" == true && "$EXCLUDE_FILE" == private.txt ]] ;;
        boolean)
            echo DRY_RUN=invalid > .nmapReconFlow.conf
            ! load_config ;;
        missing)
            echo REPORT_FORMAT=json > .nmapReconFlow.conf
            CLI_CONFIG=missing
            ! load_config && [[ "$REPORT_FORMAT" == markdown ]] ;;
        invalid)
            printf '%s\n' REPORT_FORMAT=json 'REPORT_HTML=true; echo unsafe' > .nmapReconFlow.conf
            ! load_config && [[ "$REPORT_FORMAT" == markdown ]] ;;
        unknown)
            echo PATH=bad > .nmapReconFlow.conf
            ! load_config ;;
        local)
            echo REPORT_FORMAT=json > nmapReconFlow.conf
            ! load_config && [[ "$REPORT_FORMAT" == markdown ]] ;;
        offline)
            echo REPORT_FORMAT=json > nmapReconFlow.conf
            TOOL_MODE=explore
            load_config && [[ "$REPORT_FORMAT" == markdown ]] ;;
    esac
)
for _case in example explicit safety boolean missing invalid unknown local offline; do
    assert_exit 0 _settings_test "$_case"
done
assert_exit 0 "$BASH" "$SCRIPT_DIR/nmapReconFlow.sh" --help
assert_exit 1 "$BASH" "$SCRIPT_DIR/nmapReconFlow.sh" --config
assert_exit 2 "$BASH" "$SCRIPT_DIR/nmapReconFlow.sh" --dry-run --wizard </dev/null
assert_exit 2 "$BASH" "$SCRIPT_DIR/nmapReconFlow.sh" --wizard --exclude private.txt </dev/null
