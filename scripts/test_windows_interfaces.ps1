# Runs the tests that make and change interfaces on Windows, which `cargo test`
# ignores. They use internal virtual switches of Hyper-V of their own (sakuya-test-a
# and sakuya-test-b), and leave the other interfaces of the host alone.
#
# Usage: scripts/test_windows_interfaces.ps1 [TEST ARGUMENT]...
#
# The arguments go to the test program, for example the name of one test.
# On another system, without the rights of an administrator, or without the
# PowerShell module of Hyper-V, it says so and exits with 77.

$ErrorActionPreference = 'Stop'

function Skip([string] $reason) {
    [Console]::Error.WriteLine("skipped: $reason")
    exit 77
}

# Windows PowerShell, which runs nowhere else, does not have $IsWindows.
if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    Skip 'this is not Windows'
}
$user = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Skip 'the tests need the rights of an administrator'
}
if (-not (Get-Command New-VMSwitch -ErrorAction SilentlyContinue)) {
    Skip 'there is no New-VMSwitch: the PowerShell module of Hyper-V is not installed'
}

$test = 'test', '--locked', '-p', 'sakuya_udp_tokio', '--test', 'windows_interfaces'
$arguments = @('--ignored', '--test-threads=1', '--nocapture') + $args
$status = 1
Push-Location (Split-Path $PSScriptRoot)
try {
    cargo @test --no-run
    $status = $LASTEXITCODE
    if ($status -eq 0) {
        cargo @test -- @arguments
        $status = $LASTEXITCODE
    }
}
finally {
    Pop-Location
    # Each test undoes what it does, unless it is killed.
    $left = Get-VMSwitch | Where-Object Name -in 'sakuya-test-a', 'sakuya-test-b'
    foreach ($one in $left) {
        [Console]::Error.WriteLine("removing $($one.Name), which a test left")
        Remove-VMSwitch -VMSwitch $one -Force
    }
}
exit $status
