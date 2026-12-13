$ErrorActionPreference = 'Stop'
$pipeName = $env:SECKEY_SSH_ASKPASS_PIPE
if ([string]::IsNullOrWhiteSpace($pipeName)) {
    exit 1
}

$pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', $pipeName, [System.IO.Pipes.PipeDirection]::In)
try {
    $pipe.Connect(10000)
    $reader = [System.IO.StreamReader]::new($pipe, [System.Text.Encoding]::UTF8, $false, 1024, $true)
    $passphrase = $reader.ReadLine()
    if ($null -eq $passphrase) {
        exit 1
    }

    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    [Console]::Out.WriteLine($passphrase)
}
finally {
    $pipe.Dispose()
}
