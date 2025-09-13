<#
.SYNOPSIS
    Checks the AbuseIPDB score for one or more IP addresses.

.DESCRIPTION
    This script can be run in two ways:
    1. By providing a path to a text file containing a list of IP addresses (one per line).
    2. By providing a single IP address directly as an argument.

    For each IP address, it queries the AbuseIPDB API to retrieve the abuse confidence score
    and other relevant details. The results are then displayed in the console.

.PARAMETER Path
    Specifies the path to the text file containing the IP addresses. Each IP address should be on a new line.

.PARAMETER IPAddress
    Specifies a single IP address to check.

.PARAMETER ApiKey
    Specifies your AbuseIPDB API key. It's recommended to replace the placeholder directly in the script
    or pass it as a parameter.

.EXAMPLE
    .\Check-AbuseIPDB.ps1 -Path "C:\temp\ip_list.txt"

    This command will check the IPs listed in the 'ip_list.txt' file.

.EXAMPLE
    .\Check-AbuseIPDB.ps1 -IPAddress "8.8.8.8"

    This command will check the single IP address '8.8.8.8'.

.EXAMPLE
    .\Check-AbuseIPDB.ps1 8.8.8.8

    This command does the same as the one above, as IPAddress is the default positional parameter.
#>
[CmdletBinding(DefaultParameterSetName = 'ByFile')]
param (
    [Parameter(Mandatory = $true, ParameterSetName = 'ByFile', HelpMessage = "Enter the path to the text file with IP addresses.")]
    [string]$Path,

    [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'ByIP', HelpMessage = "Enter a single IP address to check.")]
    [string]$IPAddress,

    [Parameter(Mandatory = $false, HelpMessage = "Your AbuseIPDB API Key.")]
    [string]$ApiKey = 'YOUR ABUSE IP DB API KEY'
)

# --- Main Script ---

# Check if the placeholder API key is still being used.
if ($ApiKey -eq 'YOUR_API_KEY_HERE') {
    Write-Warning "Please replace 'YOUR_API_KEY_HERE' with your actual AbuseIPDB API key."
    return
}

# Initialize an empty array to hold the IP addresses to be checked.
$ipList = @()

# Determine which parameter set was used and populate the IP list accordingly.
if ($PSCmdlet.ParameterSetName -eq 'ByFile') {
    # Check if the specified file exists.
    if (-not (Test-Path -Path $Path)) {
        Write-Error "File not found at path: $Path"
        return
    }

    # Read all IP addresses from the specified file.
    try {
        $ipList = Get-Content -Path $Path -Encoding UTF8
    }
    catch {
        Write-Error "An error occurred while reading the file: $_"
        return
    }
}
elseif ($PSCmdlet.ParameterSetName -eq 'ByIP') {
    # Add the single IP address to the list.
    $ipList += $IPAddress
}

Write-Host "Starting AbuseIPDB check for $(($ipList).Count) IP address(es)..." -ForegroundColor Green

# Prepare headers for the API request.
$headers = @{
    'Key'    = $ApiKey
    'Accept' = 'application/json'
}

# Create an array to hold the results.
$results = @()

# Loop through each IP address in the list.
foreach ($ip in $ipList) {
    # Use a regular expression to extract a valid IPv4 address from the line.
    $ipMatch = $ip | Select-String -Pattern '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    
    if (-not $ipMatch) {
        # Skip lines that do not contain a valid IP address format.
        continue
    }
    
    $cleanIp = $ipMatch.Matches.Value

    Write-Host "Checking IP: $cleanIp"

    # Construct the API request URI.
    $uri = "https://api.abuseipdb.com/api/v2/check?ipAddress=$($cleanIp)&maxAgeInDays=90"

    try {
        # Make the API call.
        $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers

        # Select the relevant properties and create a custom object for the results.
        $resultObject = [PSCustomObject]@{
            'IP Address'            = $response.data.ipAddress
            'Abuse Score'           = $response.data.abuseConfidenceScore
            'Country'               = $response.data.countryCode
            'ISP'                   = $response.data.isp
            'Total Reports'         = $response.data.totalReports
            'Is Whitelisted'        = if ($response.data.isWhitelisted) { "Yes" } else { "No" }
        }
        $results += $resultObject
    }
    catch {
        # Handle errors, such as invalid IP or API issues.
        Write-Warning "Failed to check IP '$cleanIp'. Error: $($_.Exception.Message)"
        $errorObject = [PSCustomObject]@{
            'IP Address'            = $cleanIp
            'Abuse Score'           = 'ERROR'
            'Country'               = 'ERROR'
            'ISP'                   = 'ERROR'
            'Total Reports'         = 'ERROR'
            'Is Whitelisted'        = 'ERROR'
        }
        $results += $errorObject
    }
}

# Display the collected results in a formatted table.
if ($results.Count -gt 0) {
    Write-Host "`n--- AbuseIPDB Check Complete ---" -ForegroundColor Green
    $results | Format-Table -AutoSize
}
else {
    Write-Host "`nNo valid IP addresses were processed." -ForegroundColor Yellow
}

