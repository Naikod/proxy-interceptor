$mitmdump = "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\LocalCache\local-packages\Python313\Scripts\mitmdump.exe"

if (-not (Test-Path $mitmdump)) {
    $mitmdump = "mitmdump"
}

& $mitmdump -s .\proxy.py @args