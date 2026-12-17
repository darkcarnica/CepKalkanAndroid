$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$root = Join-Path $env:USERPROFILE "CeriRAG"
$python = Join-Path $env:USERPROFILE "bilge-rag-env\Scripts\python.exe"
$apiTarget = Join-Path $root "ceri_rag_api.py"
$requirementsTarget = Join-Path $root "requirements.txt"
$branchRaw = "https://raw.githubusercontent.com/darkcarnica/CepKalkanAndroid/feat/huggingface-rag-reranker/CeriRAG"

if (-not (Test-Path $root)) { throw "CeriRAG klasoru bulunamadi: $root" }
if (-not (Test-Path $python)) { throw "Bilge Python ortami bulunamadi: $python" }

$tempDir = Join-Path $env:TEMP ("ceri-rag-update-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
$tempApi = Join-Path $tempDir "ceri_rag_api.py"
$tempRequirements = Join-Path $tempDir "requirements.txt"

try {
    Write-Host "Ceri RAG dosyalari GitHub'dan aliniyor..."
    Invoke-WebRequest -Uri "$branchRaw/ceri_rag_api.py" -OutFile $tempApi
    Invoke-WebRequest -Uri "$branchRaw/requirements.txt" -OutFile $tempRequirements

    Write-Host "Mevcut PyTorch kurulumu kontrol ediliyor..."
    $torchCuda = & $python -c "import torch; print(torch.version.cuda or '')" 2>$null
    $torchCheckExitCode = $LASTEXITCODE
    if ($torchCheckExitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace(($torchCuda -join ""))) {
        Write-Host "CUDA/bozuk PyTorch kaldiriliyor; CPU-only surum kurulacak..."
        & $python -m pip uninstall -y torch
        if ($LASTEXITCODE -ne 0) {
            throw "Mevcut PyTorch kaldirilamadi. API dosyasi degistirilmedi."
        }
    }

    Write-Host "Windows icin CPU-only PyTorch kuruluyor..."
    & $python -m pip install --disable-pip-version-check --upgrade --index-url "https://download.pytorch.org/whl/cpu" "torch>=2.5.0"
    if ($LASTEXITCODE -ne 0) {
        throw "CPU-only PyTorch kurulumu basarisiz oldu. API dosyasi degistirilmedi."
    }
    & $python -c "import torch, sys; print('PyTorch', torch.__version__, 'CUDA=', torch.version.cuda); sys.exit(0 if torch.version.cuda is None else 1)"
    if ($LASTEXITCODE -ne 0) {
        throw "PyTorch CUDA etkin gorunuyor; CPU-only dogrulamasi basarisiz oldu."
    }

    Write-Host "Python paketleri kontrol ediliyor..."
    & $python -m pip install --disable-pip-version-check --index-url "https://pypi.org/simple" -r $tempRequirements
    if ($LASTEXITCODE -ne 0) {
        throw "Python paket kurulumu basarisiz oldu. API dosyasi degistirilmedi."
    }

    & $python -m py_compile $tempApi
    if ($LASTEXITCODE -ne 0) {
        throw "Yeni API sozdizimi kontrolunden gecemedi. Mevcut dosya korundu."
    }

    if (Test-Path $apiTarget) {
        $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
        Copy-Item $apiTarget "$apiTarget.backup-$stamp" -Force
    }
    Copy-Item $tempApi $apiTarget -Force
    Copy-Item $tempRequirements $requirementsTarget -Force

    Write-Host ""
    Write-Host "Ceri RAG API 1.3.2 yerlestirildi."
    Write-Host "Bilgi veritabani ve Bilge model klasoru degistirilmedi."
    Write-Host "Reranker: ModernBERT-TR INT8 ONNX; ilk aramada HF'den indirilir."
    Write-Host "Sunucuyu baslatmak icin:"
    Write-Host '$env:CERIRAG_ENABLE_RERANKER = "1"'
    Write-Host '$env:CERIRAG_RERANKER_BACKEND = "onnx-int8"'
    Write-Host ("Set-Location " + '"' + $root + '"')
    Write-Host ("& " + '"' + $python + '"' + " -m uvicorn ceri_rag_api:app --host 127.0.0.1 --port 8765")
}
finally {
    Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
