[CmdletBinding()]
param()

# Normal restart of the Bilge Staging Space so its in-memory knowledge index
# is rebuilt from the latest committed knowledge/ files.
# This does NOT factory-reboot, delete files, change secrets, or touch Production.

$ErrorActionPreference = "Stop"
$spaceId = "DarkCarnica/cepkalkanceri-staging"
$deploySelected = $false

try {
    Write-Host "Staging deploy tokeni seciliyor..."
    & hf auth switch --token-name ceri-staging-deploy
    if ($LASTEXITCODE -ne 0) {
        throw "Staging deploy tokeni secilemedi. Restart yapilmadi."
    }
    $deploySelected = $true

    Write-Host "Yalnizca Bilge Staging normal restart ediliyor..."
    & hf spaces restart $spaceId
    if ($LASTEXITCODE -ne 0) {
        throw "Staging Space restart istegi basarisiz oldu."
    }

    Write-Host "Restart istegi Hugging Face'e iletildi."
    Write-Host "Factory reboot kullanilmadi; remote dosyalar ve secretlar silinmez."
}
finally {
    if ($deploySelected) {
        Write-Host "Read tokenina geri donuluyor..."
        & hf auth switch --token-name ceri-staging-space-read
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Read tokenina donus basarisiz. Elle hf auth switch --token-name ceri-staging-space-read calistirin."
        }
    }
}
