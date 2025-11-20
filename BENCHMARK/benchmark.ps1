# ===================================================================
# BENCHMARK SCRIPT FOR LAB 2 (AES-128 CBC Pure C++)
# ===================================================================

# 1. CONFIGURATION
$N_Runs = 3            # Number of statistical runs
$BlockRounds = 1000     # Rounds per run (Enc + Dec)
$WarmupRounds = 5       # Warm-up rounds
$TestKeyHex = "2b7e151628aed2a6abf7158809cf4f3c" # Standard 128-bit Key
$TestIvHex  = "000102030405060708090a0b0c0d0e0f" # Standard 128-bit IV
$EncFile = ".\temp.enc"
$DecFile = ".\temp.dec"

# 2. INPUT TOOL PATH
$ToolPath = Read-Host -Prompt "Enter path to .exe file (e.g., .\my_aes_tool.exe)"
if (-not (Test-Path $ToolPath)) {
    Write-Host "ERROR: File not found at '$ToolPath'." -ForegroundColor Red
    return
}
Write-Host "Using tool: $ToolPath" -ForegroundColor Cyan

# 3. SELECT PAYLOAD
$AllPayloads = @("1kb.bin", "4kb.bin", "16kb.bin", "256kb.bin", "1mb.bin", "8mb.bin")
Write-Host "`nSelect payload to test:"
for ($i=0; $i -lt $AllPayloads.Count; $i++) {
    Write-Host "  $($i+1)) $($AllPayloads[$i])"
}
$payloadIndex = Read-Host -Prompt "Enter number (e.g., 1)"

try {
    $idx = [int]$payloadIndex - 1
    if ($idx -ge 0 -and $idx -lt $AllPayloads.Count) {
        $Payload = $AllPayloads[$idx]
    } else {
        throw "Invalid index"
    }
} catch {
    Write-Host "ERROR: Invalid selection." -ForegroundColor Red
    return
}

$PayloadPath = ".\$Payload"
if (-not (Test-Path $PayloadPath)) {
    Write-Host "ERROR: File '$PayloadPath' not found. Please generate it first." -ForegroundColor Red
    return
}
$PayloadSizeBytes = (Get-Item $PayloadPath).Length
Write-Host "Selected: $Payload ($PayloadSizeBytes bytes)" -ForegroundColor Green

# 4. PREPARE OUTPUT
$OutputDirectory = ".\results_lab2"
if (-not (Test-Path $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}
$OutputFilename = "benchmark_lab2_$Payload.csv"
$OutputFile = Join-Path -Path $OutputDirectory -ChildPath $OutputFilename

# Write CSV Header
"Mode,Payload,PayloadSize_bytes,Run,TotalTime_ms,Throughput_MBps" | Out-File -FilePath $OutputFile -Encoding utf8

# ===================================================================
# 5. START BENCHMARK
# ===================================================================
Write-Host "`n--- STARTING BENCHMARK ($Payload) ---" -ForegroundColor Yellow
Write-Host "Config: N=$N_Runs runs, $BlockRounds rounds per run (Encrypt + Decrypt)."

# Warm-up phase
Write-Host "Running warm-up..." -NoNewline
for ($w = 0; $w -lt $WarmupRounds; $w++) {
    & $ToolPath encrypt --in $PayloadPath --out $EncFile --key-hex $TestKeyHex --iv-hex $TestIvHex | Out-Null
    & $ToolPath decrypt --in $EncFile --out $DecFile --key-hex $TestKeyHex --iv-hex $TestIvHex | Out-Null
    Write-Host "." -NoNewline
}
Write-Host " Done."

# Main Measurement Loop
for ($i = 1; $i -le $N_Runs; $i++) {
    Write-Host "  Run $i/$N_Runs... " -NoNewline
    
    # Start Timer
    $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    
    for ($j = 0; $j -lt $BlockRounds; $j++) {
        # 1. Encrypt
        & $ToolPath encrypt --in $PayloadPath --out $EncFile --key-hex $TestKeyHex --iv-hex $TestIvHex | Out-Null
        
        # 2. Decrypt
        & $ToolPath decrypt --in $EncFile --out $DecFile --key-hex $TestKeyHex --iv-hex $TestIvHex | Out-Null
    }
    
    $Stopwatch.Stop()
    # Stop Timer

    $TotalTimeMs = $Stopwatch.Elapsed.TotalMilliseconds
    
    # Calculate Throughput: (Size * Rounds * 2) / Time
    # * 2 because we do both Encrypt AND Decrypt per round
    $TotalBytesProcessed = $PayloadSizeBytes * $BlockRounds * 2
    $ThroughputMBps = ($TotalBytesProcessed / 1048576) / ($TotalTimeMs / 1000)

    $TimeFormatted = "{0:N2}" -f $TotalTimeMs
    $ThroughputFormatted = "{0:N2}" -f $ThroughputMBps

    Write-Host "Time: ${TimeFormatted}ms | Speed: ${ThroughputFormatted} MB/s" -ForegroundColor Cyan

    # Save to CSV
    "CBC,$Payload,$PayloadSizeBytes,$i,$TotalTimeMs,$ThroughputMBps" | Out-File -FilePath $OutputFile -Encoding utf8 -Append
}

# ===================================================================
# 6. CLEANUP
# ===================================================================
if (Test-Path $EncFile) { Remove-Item $EncFile }
if (Test-Path $DecFile) { Remove-Item $DecFile }

Write-Host "`nBenchmark complete! Results saved to: $OutputFile" -ForegroundColor Green