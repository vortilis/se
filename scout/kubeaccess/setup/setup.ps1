# VorPilot kubectl setup for Windows PowerShell 5.1 and PowerShell 7.
#
#   irm __VORPILOT_HUB__/kube/-/setup.ps1 | iex                                    # add to your kubeconfig
#   $env:VORPILOT_SETUP='download'; irm __VORPILOT_HUB__/kube/-/setup.ps1 | iex    # only save this hub's file
#   $env:VORPILOT_SETUP='remove'; irm __VORPILOT_HUB__/kube/-/setup.ps1 | iex      # take it all away again
#   $env:VORPILOT_REUSE_TOKEN='1'; irm __VORPILOT_HUB__/kube/-/setup.ps1 | iex     # keep the earlier run's token
#
# (`irm | iex` passes no arguments, so the mode comes from the environment;
# 'merge' or unset is the default.)
#
# Gets a kubeconfig for the clusters you may reach through this VorPilot hub
# and adds them to your kubeconfig — the same steps as setup.sh:
#   1. It makes a new token on this machine, opens VorPilot in your browser to
#      approve it, and waits: the page shows who is signed in, so every run can
#      choose the user kubectl acts as. The secret does not pass through the
#      browser: the page gets its hash, and the hub, which sees the secret with
#      each request as any API server does, stores only that hash. With
#      VORPILOT_REUSE_TOKEN=1 and a working token from an earlier run, it only
#      fetches the current cluster list (with a lease to renew, it opens the
#      renewal page first).
#   2. It writes the token file %USERPROFILE%\.kube\kubeconfig-<hub>.token and
#      revokes the earlier run's token at the hub: it is no longer on this
#      machine, and would only count against the user's token limit.
#   3. It updates your kubeconfig entry by entry with `kubectl config`: the
#      entries of this hub are replaced, nothing else is changed. An entry with
#      one of this hub's names is replaced too when the hub prefixes its names
#      ("vp-" by default): the name is this hub's. Without a prefix it may be
#      one of your own, so the script stops before changing anything. kubectl
#      rewrites the file, so comments and formatting are not kept; a backup is
#      made first. The hub's own kubeconfig is not kept beside yours: tools
#      that read every file in .kube (OpenLens among them) would show each
#      cluster twice — a copy an earlier run left there is removed.
#
# 'download' saves the hub's kubeconfig as .kube\kubeconfig-<hub>.yaml, which
# reads the token from the token file, and leaves your kubeconfig alone (so
# does a run without kubectl).
# 'remove' deletes this hub's entries from your kubeconfig and both files, and
# needs no connection to the hub; the access itself stays until its lease
# ends — revoke it in VorPilot.
#
# jsonpath literals use single quotes ('\t'): Windows PowerShell 5.1 passes
# double quotes inside native-command arguments unescaped, and kubectl would
# see {\t}.
& {
  Set-StrictMode -Version 3
  $ErrorActionPreference = 'Stop'

  $Hub = '__VORPILOT_HUB__'
  $PollSeconds = 2
  $PollLimit = 300 # 10 minutes
  $BackupsKept = 3

  if (-not $Hub.StartsWith('https://')) { throw 'This script must be downloaded from a VorPilot hub.' }

  # The hub host as file names use it (kubeaccess.HubHost).
  $HostName = (($Hub.Substring(8) -replace '[^A-Za-z0-9._-]+', '-') -replace '-{2,}', '-').Trim('-', '.')
  $KubeDir = Join-Path $env:USERPROFILE '.kube'
  $Own = Join-Path $KubeDir "kubeconfig-$HostName.yaml"
  $TokenFile = Join-Path $KubeDir "kubeconfig-$HostName.token"
  # The names of these files in earlier versions: a merge and 'remove' clear
  # them, and the merge revokes the token in them ('download' leaves them, as it
  # leaves the kubeconfig entries that may still read the old token file).
  $LegacyOwn = Join-Path $KubeDir "vorpilot-$HostName.yaml"
  $LegacyTokenFile = Join-Path $KubeDir "vorpilot-$HostName.token"
  # Read once and cleared: $env: lasts the whole PowerShell session, and the
  # next plain run must merge again, not remove.
  $Mode = if ($env:VORPILOT_SETUP) { $env:VORPILOT_SETUP.ToLowerInvariant() } else { 'merge' }
  Remove-Item Env:VORPILOT_SETUP -ErrorAction SilentlyContinue
  if (@('merge', 'download', 'remove') -notcontains $Mode) { throw "VORPILOT_SETUP is merge, download or remove, not $Mode." }
  $Reuse = [string]$env:VORPILOT_REUSE_TOKEN
  Remove-Item Env:VORPILOT_REUSE_TOKEN -ErrorAction SilentlyContinue
  if (@('', '0', '1') -notcontains $Reuse) { throw "VORPILOT_REUSE_TOKEN is 1 or empty, not $Reuse." }
  $Reuse = $Reuse -eq '1'
  New-Item -ItemType Directory -Force -Path $KubeDir | Out-Null

  function Get-Text($Content) {
    # The hub answers application/yaml, which Invoke-WebRequest hands over as bytes.
    if ($Content -is [byte[]]) { return [System.Text.Encoding]::UTF8.GetString($Content) }
    return [string]$Content
  }

  function Get-Property($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
  }

  # Status 0: the hub could not be reached.
  function Get-Kubeconfig([string]$Token) {
    try {
      $r = Invoke-WebRequest -UseBasicParsing -Uri "$Hub/kube/-/kubeconfig" -Headers @{ Authorization = "Bearer $Token" }
      return @{ Status = [int]$r.StatusCode; Body = (Get-Text $r.Content); Warning = $false; User = [string]$r.Headers['X-Vorpilot-User']; Prefix = [string]$r.Headers['X-Vorpilot-Name-Prefix'] }
    } catch {
      $resp = Get-Property $_.Exception 'Response'
      if ($null -eq $resp) { return @{ Status = 0; Body = $_.Exception.Message; Warning = $false; User = ''; Prefix = '' } }
      $body = ''
      $details = Get-Property $_ 'ErrorDetails'
      if ($details) { $body = [string]$details.Message }
      elseif ($resp -is [System.Net.WebResponse]) {
        $body = (New-Object System.IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
      }
      $warning = $false
      try { $warning = [bool]($resp.Headers['Warning']) } catch { $warning = $resp.Headers.Contains('Warning') }
      return @{ Status = [int]$resp.StatusCode; Body = $body; Warning = $warning; User = ''; Prefix = '' }
    }
  }

  # DELETE /kube/-/token: the hub deletes the token the request carries,
  # whatever its expiry. Status 0: the hub could not be reached.
  function Revoke-Token([string]$Token) {
    try {
      $r = Invoke-WebRequest -UseBasicParsing -Method Delete -Uri "$Hub/kube/-/token" -Headers @{ Authorization = "Bearer $Token" }
      return [int]$r.StatusCode
    } catch {
      $resp = Get-Property $_.Exception 'Response'
      if ($null -eq $resp) { return 0 }
      return [int]$resp.StatusCode
    }
  }

  function Get-HubMessage([string]$Body) {
    try { return ($Body | ConvertFrom-Json).message } catch { return $Body }
  }

  # The page behind a fresh sign-in: oauth2-proxy signs in (or confirms the
  # session with the identity provider) and comes back to the page. Approval
  # and renewal both need an ID token minutes old, and a page opened directly
  # would lose its address on the way through the sign-in.
  function Get-SigninUrl([string]$PathAndQuery) {
    return "$Hub/oauth2/start?rd=$([Uri]::EscapeDataString($PathAndQuery))"
  }

  function Open-Url([string]$Url) {
    try { Start-Process $Url } catch { Write-Host 'Open this page in your browser:' }
    Write-Host "  $Url"
  }

  # 401 (not approved or renewed yet), 503 and an unreachable hub are waited
  # out; any other answer is final.
  function Wait-Kubeconfig([string]$Token) {
    for ($n = 0; $n -lt $PollLimit; $n++) {
      Start-Sleep -Seconds $PollSeconds
      $r = Get-Kubeconfig $Token
      if ($r.Status -eq 200) { Write-Host ''; return $r }
      if (@(401, 503, 0) -notcontains $r.Status) { Write-Host ''; throw "The hub answered $($r.Status): $(Get-HubMessage $r.Body)" }
      Write-Host -NoNewline '.'
    }
    Write-Host ''
    throw 'Timed out waiting; run the command again.'
  }

  # Only the current user may read the file; by SID, which works for domain
  # and Azure AD accounts too.
  function Protect-File([string]$Path) {
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls $Path /inheritance:r /grant:r "*${sid}:(R,W)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to $Path (icacls exit $LASTEXITCODE)." }
  }

  function Write-Private([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
    Protect-File $Path
  }

  # The kubeconfig changed: the first file of KUBECONFIG, else .kube\config.
  $HasKubectl = [bool](Get-Command kubectl -ErrorAction SilentlyContinue)
  $first = if ($env:KUBECONFIG) { @($env:KUBECONFIG -split ';' | Where-Object { $_ })[0] } else { $null }
  $Target = if ($first) { $first } else { Join-Path $KubeDir 'config' }

  function K { $out = & kubectl --kubeconfig $Target @args; if ($LASTEXITCODE -ne 0) { throw "kubectl $args failed" }; $out }
  function Lines($Text) { @($Text -split "`r?`n" | Where-Object { $_ }) }
  function View([string]$File, [string]$Path, [switch]$Raw) {
    $a = @('--kubeconfig', $File, 'config', 'view', '-o', "jsonpath=$Path")
    if ($Raw) { $a += '--raw' }
    $out = & kubectl @a
    if ($LASTEXITCODE -ne 0) { throw "kubectl config view of $File failed" }
    Lines ($out -join "`n")
  }

  function Open-Target {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Target) | Out-Null
    if (-not (Test-Path $Target)) { New-Item -ItemType File -Force -Path $Target | Out-Null }
  }

  # This hub's entries in the kubeconfig now: clusters whose server is under
  # $Hub/kube/, their contexts, and the users only those contexts use or that
  # read this hub's token file. None without a kubeconfig.
  function Get-HubEntries {
    if (-not (Test-Path $Target)) { return @{ Clusters = @(); Contexts = @(); Users = @() } }
    $prefix = "$Hub/kube/"
    $clusters = @(View $Target "{range .clusters[*]}{.name}{'\t'}{.cluster.server}{'\n'}{end}" |
      ForEach-Object { $f = $_ -split "`t"; if ($f.Count -gt 1 -and $f[1].StartsWith($prefix)) { $f[0] } })
    $contexts = @(); $dropUsers = @{}; $keepUsers = @{}
    foreach ($line in (View $Target "{range .contexts[*]}{.name}{'\t'}{.context.cluster}{'\t'}{.context.user}{'\n'}{end}")) {
      $f = $line -split "`t"
      $user = if ($f.Count -gt 2) { $f[2] } else { '' }
      if ($clusters -contains $f[1]) { $contexts += $f[0]; if ($user) { $dropUsers[$user] = $true } }
      elseif ($user) { $keepUsers[$user] = $true }
    }
    $users = @($dropUsers.Keys | Where-Object { -not $keepUsers.ContainsKey($_) })
    foreach ($line in (View $Target "{range .users[*]}{.name}{'\t'}{.user.tokenFile}{'\n'}{end}")) {
      $f = $line -split "`t"
      if ($f.Count -gt 1 -and ($f[1] -eq $TokenFile -or $f[1] -eq $LegacyTokenFile) -and $users -notcontains $f[0]) { $users += $f[0] }
    }
    return @{ Clusters = $clusters; Contexts = $contexts; Users = $users }
  }

  # A copy of the kubeconfig before a change, keeping the newest few: each
  # holds every credential of the kubeconfig.
  function Backup-Target {
    if ((Get-Item $Target).Length -eq 0) { return }
    $backup = "$Target.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Copy-Item $Target $backup
    Protect-File $backup
    Write-Host "Backup of ${Target}: $backup"
    Get-ChildItem -Path "$Target.bak-*" | Sort-Object Name -Descending | Select-Object -Skip $BackupsKept | Remove-Item -Force
  }

  function Remove-Entries($Entries) {
    foreach ($name in $Entries.Contexts) { K config delete-context $name | Out-Null }
    foreach ($name in $Entries.Clusters) { K config delete-cluster $name | Out-Null }
    foreach ($name in $Entries.Users) { K config delete-user $name | Out-Null }
  }

  # --- remove: this hub's entries and files, without asking the hub --------
  if ($Mode -eq 'remove') {
    if ($HasKubectl) {
      $entries = Get-HubEntries
      if ($entries.Clusters.Count -gt 0 -or $entries.Users.Count -gt 0) {
        # config view, not current-context: that one fails when none is set,
        # and under 'Stop' Windows PowerShell turns its stderr into an error.
        $current = (View $Target '{.current-context}') -join ''
        Backup-Target
        Remove-Entries $entries
        if ($current -and $entries.Contexts -contains $current) {
          K config unset current-context | Out-Null
          Write-Host "Your current context $current was this hub's; pick another: kubectl config use-context <name>"
        }
        Write-Host "Removed $($entries.Contexts.Count) context(s) of $Hub from $Target."
      } else {
        Write-Host "$Target holds nothing of $Hub."
      }
    } else {
      Write-Host 'kubectl is not installed: your kubeconfig was not checked.'
    }
    foreach ($f in @($Own, $TokenFile, $LegacyOwn, $LegacyTokenFile)) {
      if (Test-Path $f) { Remove-Item -Force $f; Write-Host "Deleted $f" }
    }
    Write-Host "Your access through $Hub stays until its lease ends: revoke it in VorPilot if this machine should lose it."
    return
  }

  # --- 1. A token from an earlier run, with VORPILOT_REUSE_TOKEN=1 ----------
  # $Old: the earlier run's token, revoked once a new one is in the token file.
  $Old = $null
  if ((Test-Path $TokenFile) -and (Get-Item $TokenFile).Length -gt 0) {
    $Old = (Get-Content -TotalCount 1 $TokenFile).Trim()
  }
  $Token = $null
  $Result = $null
  if ($Reuse -and $Old) {
    $Token = $Old
    $Result = Get-Kubeconfig $Token
    if ($Result.Status -eq 401 -and $Result.Warning) {
      Write-Host 'Your kubectl access needs a renewal; renew it in VorPilot.'
      Open-Url (Get-SigninUrl '/kubectl-renew.html')
      Write-Host -NoNewline 'Waiting for the renewal'
      $Result = Wait-Kubeconfig $Token
    } elseif ($Result.Status -eq 401) {
      Write-Host 'The token from an earlier run no longer works; getting a new one.'
      $Token = $null
    } elseif ($Result.Status -eq 0) {
      throw "Cannot reach ${Hub}: $($Result.Body)"
    } elseif ($Result.Status -ne 200) {
      throw "The hub answered $($Result.Status): $(Get-HubMessage $Result.Body)"
    }
  }

  # --- 2. A new token, approved in the browser -----------------------------
  if (-not $Token) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $idBytes = New-Object byte[] 10; $rng.GetBytes($idBytes)
    $secretBytes = New-Object byte[] 32; $rng.GetBytes($secretBytes)
    $Id = -join ($idBytes | ForEach-Object { $_.ToString('x2') })
    $Secret = [Convert]::ToBase64String($secretBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $Hash = -join ($sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($Secret)) | ForEach-Object { $_.ToString('x2') })
    $Token = "vpt_${Id}_${Secret}"
    $Code = $Hash.Substring(0, 4).ToUpper() + '-' + $Hash.Substring(4, 4).ToUpper()
    $Machine = ($env:COMPUTERNAME -replace '[^A-Za-z0-9.-]', '-')
    if ($Machine.Length -gt 40) { $Machine = $Machine.Substring(0, 40) }
    if (-not $Machine) { $Machine = 'unknown' }
    if ($Old -and -not $Reuse) {
      Write-Host 'Getting a new token: approve it as the user kubectl should act as. The earlier run''s token is'
      Write-Host 'revoked once the new one is approved; to keep using it instead, set $env:VORPILOT_REUSE_TOKEN=''1'' first.'
    }
    Write-Host ''
    Write-Host 'Approve kubectl access for this machine in VorPilot.'
    Write-Host "Check that the page shows this code: $Code"
    Write-Host ''
    Open-Url (Get-SigninUrl "/kubectl-approve.html?id=$Id&hash=$Hash&host=$Machine")
    Write-Host ''
    Write-Host -NoNewline 'Waiting for the approval'
    $Result = Wait-Kubeconfig $Token
  }

  # --- 3. Write ------------------------------------------------------------
  Write-Private $TokenFile $Token
  # The earlier token is off this machine now: revoke it, so it does not count
  # against the token limit until it expires. 401: it was no longer valid.
  if ($Old -and $Old -ne $Token) {
    $revoked = Revoke-Token $Old
    if ($revoked -eq 204) { Write-Host "Revoked the earlier run's token." }
    elseif ($revoked -ne 401) { Write-Host "Could not revoke the earlier run's token; revoke it in VorPilot: Settings, kubectl access." }
  }
  $actsAs = if ($Result.User) { " (kubectl acts as $($Result.User))" } else { '' }
  # The hub's kubeconfig as a file of its own, for use on its own. Its user
  # reads the token file like the merged entries below, so the secret is on
  # this machine once. The hub writes the token as the line "token: <token>"
  # (kubeaccess.BuildKubeconfig, pinned by its test); the path goes in as a
  # single-quoted YAML string. Any other trace of the token stops the run.
  function Save-Own {
    $quoted = "'" + $TokenFile.Replace("'", "''") + "'"
    $swapped = 0
    $lines = foreach ($line in ($Result.Body -split "`n")) {
      if ($line.Trim() -eq "token: $Token") {
        $swapped++
        $line.Substring(0, $line.Length - $line.TrimStart().Length) + "tokenFile: $quoted"
      } else { $line }
    }
    $text = $lines -join "`n"
    if ($swapped -ne 1 -or $text.Contains($Token)) {
      throw "The hub's kubeconfig holds its token in an unexpected form; nothing was saved (the token file is $TokenFile)."
    }
    Write-Private $Own $text
    Write-Host "Saved $Own$actsAs"
  }

  if (-not $HasKubectl) {
    Save-Own
    Write-Host 'kubectl is not installed, so your kubeconfig was not changed.'
    Write-Host "Use the file directly: kubectl --kubeconfig `"$Own`" get namespaces"
    return
  }
  $entries = Get-HubEntries

  if ($Mode -eq 'download') {
    Save-Own
    Write-Host "Your kubeconfig was not changed. Use the file directly: kubectl --kubeconfig `"$Own`" get namespaces"
    if ($entries.Contexts.Count -gt 0) {
      Write-Host ''
      Write-Host "$Target also holds this hub's contexts from an earlier run: $($entries.Contexts -join ' ')"
      Write-Host 'Tools that read every file in .kube (OpenLens among them) show these clusters twice.'
      Write-Host "Run the command without VORPILOT_SETUP to keep them in $Target only."
    }
    return
  }

  # --- 4. Merge, entry by entry --------------------------------------------
  Open-Target
  $oldClusters = $entries.Clusters
  $oldContexts = $entries.Contexts
  $oldUsers = $entries.Users
  # The hub's kubeconfig is read from a scratch file, not kept beside yours.
  $Src = Join-Path $KubeDir ".vp-src-$PID.yaml"
  Write-Private $Src $Result.Body
  try {

  # The entries to add.
  $newClusters = @(View $Src "{range .clusters[*]}{.name}{'\n'}{end}")
  $newContexts = @(View $Src "{range .contexts[*]}{.name}{'\n'}{end}")
  $userName = (View $Src '{.users[0].name}') -join ''
  if (-not $userName) { throw 'The hub served a kubeconfig without a user.' }

  # Entries with one of these names that the server check above did not count
  # as this hub's: from a file merged by hand, an earlier run against another
  # address of the hub, an older hub.
  $allClusters = @(View $Target "{range .clusters[*]}{.name}{'\n'}{end}")
  $allContexts = @(View $Target "{range .contexts[*]}{.name}{'\n'}{end}")
  $allUsers = @(View $Target "{range .users[*]}{.name}{'\n'}{end}")
  $sameClusters = @($newClusters | Where-Object { $allClusters -contains $_ -and $oldClusters -notcontains $_ })
  $sameContexts = @($newContexts | Where-Object { $allContexts -contains $_ -and $oldContexts -notcontains $_ })
  $sameUsers = @($userName | Where-Object { $allUsers -contains $_ -and $oldUsers -notcontains $_ })
  $taken = @($sameClusters + $sameContexts + $sameUsers | Sort-Object -Unique)
  if ($taken.Count -gt 0 -and $Result.Prefix) {
    # Every name the hub serves starts with its prefix: these entries are this
    # hub's, and are replaced like the others.
    Write-Host "Replacing entries with this hub's names (prefix $($Result.Prefix)): $($taken -join ' ')"
    $oldClusters += $sameClusters
    $oldContexts += $sameContexts
    $oldUsers += $sameUsers
    # The users of the replaced contexts go too when no other context uses
    # them: after the hub moved to a new address its user entry, named after
    # the old host, would be left behind.
    $dropUsers = @{}; $keepUsers = @{}
    foreach ($line in (View $Target "{range .contexts[*]}{.name}{'\t'}{.context.cluster}{'\t'}{.context.user}{'\n'}{end}")) {
      $f = $line -split "`t"
      $user = if ($f.Count -gt 2) { $f[2] } else { '' }
      if (-not $user) { continue }
      if ($oldContexts -contains $f[0]) { $dropUsers[$user] = $true } else { $keepUsers[$user] = $true }
    }
    $oldUsers += @($dropUsers.Keys | Where-Object { -not $keepUsers.ContainsKey($_) -and $oldUsers -notcontains $_ })
  } elseif ($taken.Count -gt 0) {
    # Without a prefix the names may be the user's own: stop before any change.
    Write-Host "These names of $Hub are taken by your own entries in ${Target}: $($taken -join ' ')"
    Write-Host 'Your kubeconfig was not changed. Rename yours, or ask an administrator to set a name prefix.'
    Save-Own
    Write-Host "Meanwhile use the file directly: kubectl --kubeconfig `"$Own`" get namespaces"
    return
  }

  Backup-Target
  Remove-Entries @{ Clusters = $oldClusters; Contexts = $oldContexts; Users = $oldUsers }

  # The user reads the token from the token file, so the secret is never an
  # argument of a command. Its name has no dots (kubeaccess.UserEntryName):
  # `config set` splits the path at dots.
  K config set-credentials $userName | Out-Null
  K config set "users.$userName.tokenFile" $TokenFile | Out-Null
  $caFile = Join-Path $KubeDir ".vp-ca-$PID.crt"
  try {
    foreach ($line in (View $Src "{range .clusters[*]}{.name}{'\t'}{.cluster.server}{'\t'}{.cluster.certificate-authority-data}{'\n'}{end}" -Raw)) {
      $f = $line -split "`t"
      if ($f.Count -gt 2 -and $f[2]) {
        [System.IO.File]::WriteAllBytes($caFile, [Convert]::FromBase64String($f[2]))
        K config set-cluster $f[0] "--server=$($f[1])" "--certificate-authority=$caFile" '--embed-certs=true' | Out-Null
      } else {
        K config set-cluster $f[0] "--server=$($f[1])" | Out-Null
      }
    }
  } finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $caFile
  }
  foreach ($line in (View $Src "{range .contexts[*]}{.name}{'\t'}{.context.cluster}{'\n'}{end}")) {
    $f = $line -split "`t"
    K config set-context $f[0] "--cluster=$($f[1])" "--user=$userName" | Out-Null
  }

  } finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $Src
  }

  Write-Host "Updated ${Target}: $($newContexts.Count) cluster(s) from $Hub$actsAs."
  Write-Host 'kubectl rewrote the file, so comments and formatting are not kept.'
  # A copy an earlier run kept beside the kubeconfig: tools that read every
  # file in .kube would show each of these clusters twice.
  if (Test-Path $Own) {
    Remove-Item -Force $Own
    Write-Host "Deleted $Own, an earlier run's copy of these clusters."
  }
  # No entry reads the old-named token file any more: its token is revoked and
  # both old-named files go.
  if ((Test-Path $LegacyTokenFile) -and (Get-Item $LegacyTokenFile).Length -gt 0) {
    $legacy = (Get-Content -TotalCount 1 $LegacyTokenFile).Trim()
    if ($legacy -and $legacy -ne $Token -and $legacy -ne $Old) {
      $revoked = Revoke-Token $legacy
      if ($revoked -ne 204 -and $revoked -ne 401) {
        Write-Host "Could not revoke the token in $LegacyTokenFile; revoke it in VorPilot: Settings, kubectl access."
      }
    }
  }
  foreach ($f in @($LegacyOwn, $LegacyTokenFile)) {
    if (Test-Path $f) { Remove-Item -Force $f; Write-Host "Deleted $f, a file of an earlier version." }
  }
  if ($newContexts.Count -gt 0) {
    Write-Host ''
    Write-Host "Pick a cluster:  kubectl config use-context $($newContexts[0])"
    Write-Host 'List them:       kubectl config get-contexts'
  }
}
