# Runs on FloydDC (sent over SSH by build-vm.sh). Creates the FloydVPN Hyper-V VM from
# the converted Debian disk + cloud-init seed already copied to $Dir. Refuses to touch
# an existing VM of the same name.
$ErrorActionPreference = 'Stop'
$Name = 'FloydVPN'
$Dir  = 'C:\Hyper-V\FloydVPN'
$Vhd  = Join-Path $Dir 'floydvpn.vhdx'
$Seed = Join-Path $Dir 'seed.iso'

if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "VM $Name already exists" }
foreach ($f in $Vhd, $Seed) { if (-not (Test-Path $f)) { throw "missing $f" } }

$switch = Get-VMSwitch -SwitchType External | Select-Object -First 1
if (-not $switch) { throw 'no External virtual switch' }

Resize-VHD -Path $Vhd -SizeBytes 12GB
New-VM -Name $Name -Generation 2 -MemoryStartupBytes 1GB -VHDPath $Vhd `
       -SwitchName $switch.Name -Path 'C:\Hyper-V' | Out-Null
Set-VM -Name $Name -ProcessorCount 2 -StaticMemory `
       -AutomaticStartAction Start -AutomaticStartDelay 30 -AutomaticStopAction ShutDown `
       -Notes 'FloydNet VPN (WireGuard + login gate). Managed from ~/Dev/FloydNetVPN.'
Set-VMFirmware -VMName $Name -SecureBootTemplate MicrosoftUEFICertificateAuthority
Add-VMDvdDrive -VMName $Name -Path $Seed
$disk = Get-VMHardDiskDrive -VMName $Name
Set-VMFirmware -VMName $Name -FirstBootDevice $disk
Enable-VMIntegrationService -VMName $Name -Name 'Time Synchronization','Guest Service Interface' -ErrorAction SilentlyContinue
Start-VM -Name $Name
Get-VM -Name $Name | ForEach-Object { "{0} {1} {2}GB gen{3}" -f $_.Name, $_.State, ($_.MemoryStartup/1GB), $_.Generation }
