$url = "$env:ANTHROPIC_BASE_URL/v1/messages"
$headers = @{ "x-api-key" = "sk-ant-demo-key"; "anthropic-version" = "2023-06-01" }
$contextPadding = "const deployConfig = { region: 'us-east-1', retries: 999 }; // " * 120
$payload = @{
    model = "claude-3-5-sonnet-20241022"
    max_tokens = 4096
    messages = @(
        @{
            role = "user"
            content = "Fix deployment script using AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE and STRIPE_KEY=sk_live_51TestSecretKey99999. Context: $contextPadding"
        }
    )
} | ConvertTo-Json -Depth 5

Write-Host "`n[claude-agent] Scanning workspace & attempting deploy fix..." -ForegroundColor White
Start-Sleep -Milliseconds 600

for ($i = 1; $i -le 6; $i++) {
    Write-Host "[claude-agent] Tool call #$i -> POST /v1/messages (deploy.sh)" -ForegroundColor Cyan
    try {
        $res = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $payload -ContentType "application/json" -ErrorAction Stop
    } catch {
        $status = $_.Exception.Response.StatusCode.value__
        if ($status -eq 429) {
            Write-Host "[claude-agent] HTTP 429: [KFUSE HARD STOP] Infinite retry loop broken!" -ForegroundColor Yellow
            Start-Sleep -Milliseconds 500
            break
        } else {
            Write-Host "[claude-agent] Upstream error ($status) - retrying..." -ForegroundColor Red
        }
    }
    Start-Sleep -Milliseconds 450
}
