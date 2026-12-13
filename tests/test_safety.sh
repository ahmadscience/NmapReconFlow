#!/usr/bin/env bash
# Keep every filesystem change isolated, including installer and wizard tests.
_safety_case() (
    local work app out rc binary extra=""
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    cd "$work" || exit 1
    export HOME="$work" CALLS="$work/calls"
    app="$SCRIPT_DIR/nmapReconFlow.sh"
    mkdir bin nmap
    for binary in ping ping6 dig host getent nmap curl nikto ffuf gobuster gowitness hydra nuclei; do
        printf '%s\n' '#!/bin/sh' 'printf "%s\\n" "$0" >> "$CALLS"' 'exit 99' > "bin/$binary"
        chmod +x "bin/$binary"
    done
    export PATH="$work/bin:$PATH"
    case "$1" in
        sample)
            echo INVALID > .nmapReconFlow.conf
            out="$(sh "$app" --sample)" || exit 1
            [[ "$out" == *"443/tcp"* && "$out" == *"No scan was started"* ]] || exit 1
            "$BASH" "$app" --sample --wizard
            [[ $? == 2 ]] || exit 1 ;;
        exclusions)
            echo EXCLUDE_FILE=first > .nmapReconFlow.conf
            EXCLUDE_FILE=second "$BASH" "$app" --dry-run -H example.invalid -t Port
            [[ $? == 2 ]] || exit 1 ;;
        export_preview)
            echo DRY_RUN=true > .nmapReconFlow.conf
            "$BASH" "$app" --export .
            [[ $? == 2 && ! -e exports ]] || exit 1 ;;
        preview)
            printf '%s\n' DRY_RUN=false GENERATE_REPORT=true GENERATE_EXPORTS=true > .nmapReconFlow.conf
            out="$("$BASH" "$app" --dry-run --no-report --no-exports -H example.invalid -t Port -o output)" || exit 1
            [[ "$out" == *"Offline preview"* && "$out" == *"Reports: false  Exports: false"* && ! -e output ]] || exit 1 ;;
        environment)
            echo DRY_RUN=false > .nmapReconFlow.conf
            out="$(DRY_RUN=true "$BASH" "$app" -H example.invalid -t Port)" || exit 1
            [[ "$out" == *"Offline preview"* ]] || exit 1 ;;
        config)
            printf '%s\n' DRY_RUN=true > 'my settings'
            out="$("$BASH" "$app" -c 'my settings' -H example.invalid -t Port)" || exit 1
            [[ "$out" == *"Offline preview"* ]] || exit 1 ;;
        malformed)
            DRY_RUN=maybe "$BASH" "$app" </dev/null
            [[ $? == 2 ]] || exit 1 ;;
        duplicate)
            printf '%s\n' DRY_RUN=true DRY_RUN=false > .nmapReconFlow.conf
            "$BASH" "$app" </dev/null
            [[ $? == 2 ]] || exit 1 ;;
        conflicting)
            "$BASH" "$app" -x one -x two </dev/null
            [[ $? == 2 ]] || exit 1 ;;
        typo)
            "$BASH" "$app" --dryrun </dev/null
            [[ $? == 2 ]] || exit 1 ;;
        legacy)
            sh "$SCRIPT_DIR/nmapAutomator.sh" </dev/null
            [[ $? == 2 ]] || exit 1 ;;
        retired)
            for binary in --brute --nuclei --screenshots; do
                "$BASH" "$app" "$binary" </dev/null
                [[ $? == 2 ]] || exit 1
            done
            echo RUN_BRUTE=true > .nmapReconFlow.conf
            "$BASH" "$app" </dev/null
            [[ $? == 2 ]] || exit 1 ;;
        cancel)
            if command -v xsltproc >/dev/null; then extra=$'n\n'; fi
            printf '127.0.0.1\n1\n\n\n%soutput\nn\n' "$extra" | "$BASH" "$app" --wizard > wizard.log
            rc=$?
            [[ "$rc" == 1 && ! -e output ]] && grep -q 'Stopped' wizard.log || exit 1 ;;
        eof)
            "$BASH" "$app" --wizard </dev/null
            [[ $? == 1 ]] || exit 1 ;;
        inert)
            HOST=example.invalid
            AUTOPILOT=true
            reconRecommend() { printf '%s\n' 'echo example.invalid > launched' '$(touch launched)'; }
            recon </dev/null || exit 1
            [[ ! -e launched ]] && grep -Fq '$(touch launched)' nmap/Recon_example.invalid.nmap || exit 1 ;;
        symlink)
            HOST=example.invalid
            echo keep > private
            ln -s ../private nmap/Recon_example.invalid.nmap
            if recon; then exit 1; fi
            [[ "$(cat private)" == keep ]] || exit 1 ;;
        tools)
            HOST=example.invalid
            AUTOPILOT=true
            DRY_RUN=false
            commonPorts=80
            osType=Unknown
            DNSSERVER=""
            echo '80/tcp open http' > nmap/Script_example.invalid.nmap
            recon </dev/null || exit 1
            grep -q 'No follow-up tools ran' nmap/Recon_example.invalid.nmap || exit 1 ;;
        install)
            local dest="$work/clean install"
            "$BASH" "$SCRIPT_DIR/install.sh" --prefix "$dest" --no-link || exit 1
            [[ -x "$dest/nmapReconFlow.sh" && -f "$dest/nmapReconFlow.conf.example" ]] || exit 1
            ln -s "$dest/nmapReconFlow.sh" bin/test-app
            out="$("$BASH" bin/test-app --version)" || exit 1
            [[ "$out" == "NmapReconFlow v$NMAPRF_VERSION" ]] || exit 1
            grep -Fqx "## $NMAPRF_VERSION" "$SCRIPT_DIR/CHANGELOG.md" || exit 1
            "$BASH" bin/test-app --help || exit 1 ;;
        *) exit 1 ;;
    esac
    [[ ! -e "$CALLS" ]]
)
for _case in sample exclusions export_preview preview environment config malformed duplicate conflicting typo legacy retired cancel eof inert symlink tools install; do
    assert_exit 0 _safety_case "$_case"
done
