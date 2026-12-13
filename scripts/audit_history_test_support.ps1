# These assertions run with the disposable test service stopped. The broker
# itself authenticates the complete journal on each subsequent service start.
function Get-TestAuditHistory {
    param([Parameter(Mandatory=$true)][string]$Directory)
    $head = Get-Content -Raw -LiteralPath (Join-Path $Directory 'head.json') | ConvertFrom-Json
    $segments = @(Get-ChildItem -LiteralPath $Directory -File -Filter 'segment-*.jsonl' | Sort-Object Name)
    if ($null -ne $head.pending -or $head.sequence -lt 1 -or $segments.Count -ne $head.segment_id) {
        throw 'Missing or incomplete test journal.'
    }
    $records = [System.Collections.Generic.List[string]]::new()
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    foreach ($segment in $segments) {
        $text = $utf8.GetString([IO.File]::ReadAllBytes($segment.FullName))
        if (-not $text.EndsWith([string][char]10)) { throw 'Partial journal line.' }
        $records.Add($text)
    }
    $journal = $records -join ''
    if (($journal.Split([char]10).Length - 1) -ne $head.sequence -or
        $segments[-1].Length -ne $head.byte_offset) {
        throw 'Checkpoint does not match the test journal.'
    }
    [pscustomobject]@{
        Sequence = $head.sequence
        Journal = $journal
        ProtectedKeyHash = (Get-FileHash -LiteralPath (Join-Path $Directory 'audit-key.dpapi')).Hash
    }
}

function Assert-TestAuditContinuity {
    param([Parameter(Mandatory=$true)]$Before, [Parameter(Mandatory=$true)]$After)
    if ($After.Sequence -le $Before.Sequence -or $After.ProtectedKeyHash -cne $Before.ProtectedKeyHash -or
        -not $After.Journal.StartsWith($Before.Journal, [StringComparison]::Ordinal)) {
        throw 'Audit history did not extend the original journal with the same protected key.'
    }
}
