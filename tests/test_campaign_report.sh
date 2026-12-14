#!/usr/bin/env bash
# Render only saved, fictional metadata. No live activity.
_campaign_report_example() (
    local work TYPE=Port
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    cd "$work" || exit 1
    source "$SCRIPT_DIR/lib/campaign.sh"
    mkdir mixed empty broken old
    cat > mixed/summary.md <<'REPORT'
---
ports:
  - port: 22
    state: "open"
  - port: 53
    state: "open or filtered"
  - port: 80
    state: "closed"
vulnerabilities:
  - id: CVE-2000-1234
---
  - port: 111
  - id: body-text
REPORT
    printf '%s\n' --- ports: 'vulnerabilities: []' --- > empty/summary.md
    printf '%s\n' --- ports: 'vulnerabilities: []' > broken/summary.md
    printf '%s\n' --- ports: '  - port: 22' 'vulnerabilities: []' --- > old/summary.md
    local -A statuses=([mixed]=done [empty]=done [missing]=error [broken]=error [old]=done)
    local -A starts=() ends=()
    _campaign_generate_summary . 'mixed empty missing broken old' statuses starts ends
    cat campaign_summary.md
)
_campaign_text="$(_campaign_report_example)"
assert_match 'mixed [|] done [|] -- [|] 1 [|] 1' "$_campaign_text" 'campaign counts only open states and ignores body text'
assert_match 'empty [|] done [|] -- [|] 0 [|] 0' "$_campaign_text" 'complete empty metadata has zero counts'
assert_match 'missing [|] error [|] -- [|] Unknown [|] Unknown' "$_campaign_text" 'absent report means unknown'
assert_match 'broken [|] error [|] -- [|] Unknown [|] Unknown' "$_campaign_text" 'torn report means unknown'
assert_match 'old [|] done [|] -- [|] Unknown [|] 0' "$_campaign_text" 'legacy report without states cannot establish open count'
assert_match 'open_ports: null' "$_campaign_text" 'unknown count is null in metadata'
