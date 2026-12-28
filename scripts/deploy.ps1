<#
.SYNOPSIS
    Full SOC lab deployment script for Windows PowerShell.
.DESCRIPTION
    Deploys Wazuh, Suricata, Zeek, TheHive, Cortex, Shuffle, MISP, Ollama and AI SOC Decision Engine.
#>

param(
    [string]$SensorInterface = $env:SOC_SENSOR_INTERFACE
)

$ErrorActionPreference = "Stop"

function Invoke-LabCompose([string]$File) {
    if ($script:StandaloneCompose) {
        & docker-compose -f $File up -d
    } else {
        & docker compose -f $File up -d
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Compose failed for $File (exit $LASTEXITCODE)"
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Docker CLI required.' }
& docker compose version *> $null
$script:StandaloneCompose = $LASTEXITCODE -ne 0
if ($script:StandaloneCompose) {
    if (-not (Get-Command docker-compose -ErrorAction SilentlyContinue)) { throw 'Docker Compose required.' }
    & docker-compose version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Docker Compose version check failed.' }
}
& docker info | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker engine unavailable.' }

function Write-Log([string]$Message) {
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Warn([string]$Message) {
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Err([string]$Message) {
    Write-Host "[-] $Message" -ForegroundColor Red
    exit 1
}

# 1. Check requirements
Write-Log "Checking system requirements..."
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Err "Docker is not installed or not in PATH. Please install Docker Desktop."
}

# 2. Create SOC docker network
Write-Log "Ensuring Docker network 'soc-network' exists..."
$existingNet = docker network ls --filter name=^soc-network$ --format "{{.Name}}"
if ($LASTEXITCODE -ne 0) { throw "Docker network operation failed." }
if (-not $existingNet) {
    docker network create soc-network
    if ($LASTEXITCODE -ne 0) { throw "Docker network operation failed." }
    Write-Log "Created network: soc-network"
} else {
    Write-Warn "Network 'soc-network' already exists."
}

# 3. Create sensor directories
$repoRoot = Split-Path -Parent $PSScriptRoot
$zeekLogs = Join-Path $repoRoot "network-sensors\zeek\logs"
$suricataLogs = Join-Path $repoRoot "network-sensors\suricata\logs"

if (-not (Test-Path $zeekLogs)) { New-Item -ItemType Directory -Path $zeekLogs -Force | Out-Null }
if (-not (Test-Path $suricataLogs)) { New-Item -ItemType Directory -Path $suricataLogs -Force | Out-Null }

# 4. Service Deployments
$dockerDir = Join-Path $repoRoot "docker"

function Deploy-ComposeService([string]$name, [string]$file) {
    Write-Log "Deploying $name..."
    $filePath = Join-Path $dockerDir $file
    if (-not (Test-Path $filePath)) {
        throw "Missing required Compose file $filePath"
        return
    }
    Invoke-LabCompose $filePath
    Write-Log "$name deployment command completed."
}

Deploy-ComposeService "Wazuh (SIEM / EDR)" "docker-compose.wazuh.yml"

if ($SensorInterface) {
    $env:SOC_SENSOR_INTERFACE = $SensorInterface
    Deploy-ComposeService "Network Sensors (Suricata + Zeek on $SensorInterface)" "docker-compose.network-sensors.yml"
} else {
    Write-Warn "SOC_SENSOR_INTERFACE not set. Skipping network sensor deployment."
    Write-Warn "To enable: `$env:SOC_SENSOR_INTERFACE = 'Ethernet'; .\scripts\deploy.ps1"
}

Deploy-ComposeService "TheHive 5 + Cortex" "docker-compose.thehive.yml"
Deploy-ComposeService "Shuffle (SOAR)" "docker-compose.shuffle.yml"
Deploy-ComposeService "MISP (Threat Intel)" "docker-compose.misp.yml"
Deploy-ComposeService "Ollama (Local LLM)" "docker-compose.ollama.yml"

Write-Log "All core SOC services deployment triggered!"
Write-Log "Run '.\scripts\setup-ollama.ps1' to pull the default LLaMA 3 model."
Write-Log "Run '.\scripts\test-pipeline.ps1' to verify service health."
