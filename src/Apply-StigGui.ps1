# Apply-StigGui.ps1
# WPF GUI tool to load DISA STIG .ckl checklist files, review rules, and apply
# automated fixes for known Windows STIG rules. Saves back to .ckl format
# (compatible with DISA STIG Viewer).
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\Apply-StigGui.ps1 [-Path file.ckl]
#
# Run as Administrator if you intend to apply fixes (registry/auditpol/secedit
# all require elevation).

#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Path
)

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml

$script:Root = Split-Path -Parent $PSCommandPath
. (Join-Path $script:Root 'StigFixes.ps1')

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
$script:CklPath  = $null
$script:XmlDoc   = $null
$script:Vulns    = New-Object System.Collections.ObjectModel.ObservableCollection[object]
$script:Filtered = New-Object System.Collections.ObjectModel.ObservableCollection[object]
$script:Dirty    = $false
$script:Selected = $null
$script:IsAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------------------
# CKL helpers
# ---------------------------------------------------------------------------
function Get-StigAttr {
    param($Vuln, [string]$Name)
    foreach ($sd in $Vuln.STIG_DATA) {
        if ($sd.VULN_ATTRIBUTE -eq $Name) {
            return [string]$sd.ATTRIBUTE_DATA
        }
    }
    return ''
}

function Set-VulnElement {
    param($Vuln, [string]$Element, [string]$Value)
    if ($null -eq $Vuln.$Element) {
        $newNode = $script:XmlDoc.CreateElement($Element)
        $newNode.InnerText = $Value
        [void]$Vuln.AppendChild($newNode)
    } else {
        $Vuln.$Element = $Value
    }
}

function Read-CklFile {
    param([Parameter(Mandatory)][string]$FilePath)
    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $true
    $xml.Load($FilePath)
    if (-not $xml.CHECKLIST) { throw "Not a valid STIG .ckl file (missing <CHECKLIST> root)." }
    return $xml
}

function Get-AllVulns {
    param([System.Xml.XmlDocument]$Doc)
    $list = @()
    $stigs = $Doc.CHECKLIST.STIGS
    if (-not $stigs) { return $list }
    $iStigNodes = @($stigs.iSTIG)
    foreach ($iStig in $iStigNodes) {
        $stigTitle = ''
        foreach ($sid in @($iStig.STIG_INFO.SI_DATA)) {
            if ($sid.SID_NAME -eq 'title') { $stigTitle = [string]$sid.SID_DATA; break }
        }
        foreach ($v in @($iStig.VULN)) {
            $list += [pscustomobject]@{
                StigTitle = $stigTitle
                XmlNode   = $v
                VulnId    = Get-StigAttr $v 'Vuln_Num'
                RuleVer   = Get-StigAttr $v 'Rule_Ver'
                RuleId    = Get-StigAttr $v 'Rule_ID'
                Severity  = Get-StigAttr $v 'Severity'
                Title     = Get-StigAttr $v 'Rule_Title'
                Discuss   = Get-StigAttr $v 'Vuln_Discuss'
                Check     = Get-StigAttr $v 'Check_Content'
                FixText   = Get-StigAttr $v 'Fix_Text'
            }
        }
    }
    return $list
}

function Get-RowDisplay {
    param($Vuln)
    $ruleVer = $Vuln.RuleVer
    $hasFix = if ($ruleVer -and (Test-StigFixAvailable -RuleVer $ruleVer)) { 'Yes' } else { '' }
    return [pscustomobject]@{
        VulnId   = $Vuln.VulnId
        RuleVer  = $ruleVer
        Severity = $Vuln.Severity
        Status   = [string]$Vuln.XmlNode.STATUS
        HasFix   = $hasFix
        Title    = $Vuln.Title
        Source   = $Vuln  # keep reference
    }
}

# ---------------------------------------------------------------------------
# XAML
# ---------------------------------------------------------------------------
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="STIG Apply Tool" Height="720" Width="1280"
        WindowStartupLocation="CenterScreen">
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <ToolBarTray Grid.Row="0">
      <ToolBar>
        <Button Name="BtnOpen" Content="Open .ckl..." Padding="6,2"/>
        <Button Name="BtnSave" Content="Save" Padding="6,2"/>
        <Button Name="BtnSaveAs" Content="Save As..." Padding="6,2"/>
        <Separator/>
        <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="4,0"/>
        <TextBox Name="TxtFilter" Width="220" VerticalAlignment="Center"/>
        <ComboBox Name="CmbStatusFilter" Width="150" VerticalAlignment="Center" Margin="4,0">
          <ComboBoxItem Content="All statuses" IsSelected="True"/>
          <ComboBoxItem Content="Not_Reviewed"/>
          <ComboBoxItem Content="Open"/>
          <ComboBoxItem Content="NotAFinding"/>
          <ComboBoxItem Content="Not_Applicable"/>
        </ComboBox>
        <ComboBox Name="CmbSevFilter" Width="120" VerticalAlignment="Center" Margin="4,0">
          <ComboBoxItem Content="All severities" IsSelected="True"/>
          <ComboBoxItem Content="high"/>
          <ComboBoxItem Content="medium"/>
          <ComboBoxItem Content="low"/>
        </ComboBox>
        <CheckBox Name="ChkAutoOnly" Content="Has automated fix" VerticalAlignment="Center" Margin="6,0"/>
        <Separator/>
        <Button Name="BtnApplyAll" Content="Apply All Automated Fixes" Padding="6,2"/>
      </ToolBar>
    </ToolBarTray>

    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="2*" MinWidth="350"/>
        <ColumnDefinition Width="5"/>
        <ColumnDefinition Width="3*" MinWidth="400"/>
      </Grid.ColumnDefinitions>

      <DataGrid Name="GrdRules" Grid.Column="0"
                AutoGenerateColumns="False" IsReadOnly="True"
                SelectionMode="Single" GridLinesVisibility="Horizontal"
                AlternatingRowBackground="#F5F5F5">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Vuln ID"  Binding="{Binding VulnId}"  Width="90"/>
          <DataGridTextColumn Header="Rule Ver" Binding="{Binding RuleVer}" Width="130"/>
          <DataGridTextColumn Header="Sev"      Binding="{Binding Severity}" Width="60"/>
          <DataGridTextColumn Header="Status"   Binding="{Binding Status}"  Width="110"/>
          <DataGridTextColumn Header="Auto"     Binding="{Binding HasFix}"  Width="50"/>
          <DataGridTextColumn Header="Title"    Binding="{Binding Title}"   Width="*"/>
        </DataGrid.Columns>
      </DataGrid>

      <GridSplitter Grid.Column="1" Width="5" HorizontalAlignment="Stretch" Background="#DDDDDD"/>

      <Grid Grid.Column="2">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <Border Grid.Row="0" Padding="8" Background="#EEEEEE">
          <StackPanel>
            <TextBlock Name="TxtRuleHeader" FontWeight="Bold" FontSize="14" TextWrapping="Wrap"/>
            <TextBlock Name="TxtRuleMeta" Foreground="#444444" Margin="0,2,0,0"/>
          </StackPanel>
        </Border>

        <TabControl Grid.Row="1" Margin="6">
          <TabItem Header="Discussion">
            <TextBox Name="TxtDiscuss" IsReadOnly="True" TextWrapping="Wrap"
                     VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          </TabItem>
          <TabItem Header="Check Text">
            <TextBox Name="TxtCheck" IsReadOnly="True" TextWrapping="Wrap"
                     VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          </TabItem>
          <TabItem Header="Fix Text">
            <TextBox Name="TxtFix" IsReadOnly="True" TextWrapping="Wrap"
                     VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          </TabItem>
          <TabItem Header="Finding Details">
            <TextBox Name="TxtFindings" TextWrapping="Wrap" AcceptsReturn="True"
                     VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          </TabItem>
          <TabItem Header="Comments">
            <TextBox Name="TxtComments" TextWrapping="Wrap" AcceptsReturn="True"
                     VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          </TabItem>
        </TabControl>

        <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="6">
          <TextBlock Text="Status:" VerticalAlignment="Center" Margin="0,0,4,0"/>
          <ComboBox Name="CmbStatus" Width="160">
            <ComboBoxItem Content="Not_Reviewed"/>
            <ComboBoxItem Content="Open"/>
            <ComboBoxItem Content="NotAFinding"/>
            <ComboBoxItem Content="Not_Applicable"/>
          </ComboBox>
          <Button Name="BtnUpdate" Content="Update Status/Notes" Margin="6,0" Padding="6,2"/>
        </StackPanel>

        <StackPanel Grid.Row="3" Orientation="Horizontal" Margin="6">
          <Button Name="BtnApplyFix" Content="Apply Automated Fix" Background="#C8E6C9" Padding="8,4" FontWeight="Bold"/>
          <TextBlock Name="TxtFixInfo" Margin="8,0" VerticalAlignment="Center" Foreground="#333333" TextWrapping="Wrap"/>
        </StackPanel>
      </Grid>
    </Grid>

    <StatusBar Grid.Row="2">
      <StatusBarItem><TextBlock Name="TxtStatus" Text="Ready"/></StatusBarItem>
      <Separator/>
      <StatusBarItem><TextBlock Name="TxtAdmin"/></StatusBarItem>
      <StatusBarItem HorizontalAlignment="Right"><TextBlock Name="TxtCounts"/></StatusBarItem>
    </StatusBar>
  </Grid>
</Window>
'@

$reader = [System.Xml.XmlNodeReader]::new($xaml)
$window = [Windows.Markup.XamlReader]::Load($reader)

# ---------------------------------------------------------------------------
# Resolve named controls
# ---------------------------------------------------------------------------
$ctl = @{}
foreach ($n in @(
    'BtnOpen','BtnSave','BtnSaveAs','TxtFilter','CmbStatusFilter','CmbSevFilter','ChkAutoOnly',
    'BtnApplyAll','GrdRules','TxtRuleHeader','TxtRuleMeta','TxtDiscuss','TxtCheck','TxtFix',
    'TxtFindings','TxtComments','CmbStatus','BtnUpdate','BtnApplyFix','TxtFixInfo',
    'TxtStatus','TxtAdmin','TxtCounts'
)) { $ctl[$n] = $window.FindName($n) }

$ctl.GrdRules.ItemsSource = $script:Filtered
$ctl.TxtAdmin.Text = if ($script:IsAdmin) { 'Elevated (Admin): fixes enabled' } else { 'Not elevated: fixes will likely fail. Re-run as Administrator.' }
$ctl.TxtAdmin.Foreground = if ($script:IsAdmin) { [System.Windows.Media.Brushes]::DarkGreen } else { [System.Windows.Media.Brushes]::DarkRed }
$ctl.BtnApplyFix.IsEnabled = $script:IsAdmin
$ctl.BtnApplyAll.IsEnabled = $script:IsAdmin

# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------
function Update-Counts {
    $total = $script:Vulns.Count
    if ($total -eq 0) { $ctl.TxtCounts.Text = ''; return }
    $g = @{ Not_Reviewed=0; Open=0; NotAFinding=0; Not_Applicable=0 }
    foreach ($v in $script:Vulns) {
        $s = [string]$v.XmlNode.STATUS
        if ($g.ContainsKey($s)) { $g[$s]++ }
    }
    $ctl.TxtCounts.Text = "Total: $total   Open: $($g.Open)   NotAFinding: $($g.NotAFinding)   N/A: $($g.Not_Applicable)   NotReviewed: $($g.Not_Reviewed)"
}

function Refresh-Filter {
    $script:Filtered.Clear()
    $q       = ([string]$ctl.TxtFilter.Text).Trim().ToLowerInvariant()
    $sFilter = if ($ctl.CmbStatusFilter.SelectedItem) { [string]$ctl.CmbStatusFilter.SelectedItem.Content } else { 'All statuses' }
    $sevFilt = if ($ctl.CmbSevFilter.SelectedItem)    { [string]$ctl.CmbSevFilter.SelectedItem.Content }    else { 'All severities' }
    $autoOnly = [bool]$ctl.ChkAutoOnly.IsChecked

    foreach ($v in $script:Vulns) {
        $row = Get-RowDisplay $v
        if ($sFilter -ne 'All statuses' -and $row.Status -ne $sFilter) { continue }
        if ($sevFilt -ne 'All severities' -and $row.Severity -ne $sevFilt) { continue }
        if ($autoOnly -and $row.HasFix -ne 'Yes') { continue }
        if ($q) {
            $hay = "$($row.VulnId) $($row.RuleVer) $($row.Title)".ToLowerInvariant()
            if ($hay -notmatch [regex]::Escape($q)) { continue }
        }
        [void]$script:Filtered.Add($row)
    }
    $ctl.TxtStatus.Text = "Showing $($script:Filtered.Count) of $($script:Vulns.Count) rules."
}

function Show-Selected {
    $row = $ctl.GrdRules.SelectedItem
    if (-not $row) {
        $script:Selected = $null
        foreach ($t in 'TxtRuleHeader','TxtRuleMeta','TxtDiscuss','TxtCheck','TxtFix','TxtFindings','TxtComments','TxtFixInfo') { $ctl.$t.Text = '' }
        $ctl.CmbStatus.SelectedItem = $null
        return
    }
    $v = $row.Source
    $script:Selected = $v
    $ctl.TxtRuleHeader.Text = "$($v.VulnId)  -  $($v.Title)"
    $ctl.TxtRuleMeta.Text   = "Rule_Ver: $($v.RuleVer)   Severity: $($v.Severity)   Rule_ID: $($v.RuleId)"
    $ctl.TxtDiscuss.Text    = $v.Discuss
    $ctl.TxtCheck.Text      = $v.Check
    $ctl.TxtFix.Text        = $v.FixText
    $ctl.TxtFindings.Text   = [string]$v.XmlNode.FINDING_DETAILS
    $ctl.TxtComments.Text   = [string]$v.XmlNode.COMMENTS

    # Status combo
    $cur = [string]$v.XmlNode.STATUS
    foreach ($i in $ctl.CmbStatus.Items) {
        if ([string]$i.Content -eq $cur) { $ctl.CmbStatus.SelectedItem = $i; break }
    }

    if ($v.RuleVer -and (Test-StigFixAvailable -RuleVer $v.RuleVer)) {
        $fix = Get-StigFix -RuleVer $v.RuleVer
        $ctl.TxtFixInfo.Text = "Automated fix available: $($fix.Description)"
        $ctl.BtnApplyFix.IsEnabled = $script:IsAdmin
    } else {
        $ctl.TxtFixInfo.Text = "No automated fix available for this rule. Apply manually using the Fix Text above, then mark status."
        $ctl.BtnApplyFix.IsEnabled = $false
    }
}

function Refresh-Row {
    param($Vuln)
    foreach ($r in $script:Filtered) {
        if ($r.Source -eq $Vuln) {
            $r.Status = [string]$Vuln.XmlNode.STATUS
            break
        }
    }
    $ctl.GrdRules.Items.Refresh()
}

function Confirm-DiscardIfDirty {
    if (-not $script:Dirty) { return $true }
    $r = [System.Windows.MessageBox]::Show(
        "There are unsaved changes. Save before continuing?",
        "Unsaved changes",
        [System.Windows.MessageBoxButton]::YesNoCancel,
        [System.Windows.MessageBoxImage]::Warning)
    switch ($r) {
        'Yes'    { Save-Ckl -PathOverride $script:CklPath; return -not $script:Dirty }
        'No'     { return $true }
        'Cancel' { return $false }
    }
    return $false
}

function Open-Ckl {
    param([string]$PathOverride)
    if (-not (Confirm-DiscardIfDirty)) { return }
    $p = $PathOverride
    if (-not $p) {
        $dlg = New-Object Microsoft.Win32.OpenFileDialog
        $dlg.Filter = 'STIG Checklist (*.ckl)|*.ckl|All files (*.*)|*.*'
        $dlg.Title = 'Open STIG .ckl'
        if (-not $dlg.ShowDialog()) { return }
        $p = $dlg.FileName
    }
    try {
        $script:XmlDoc = Read-CklFile -FilePath $p
    } catch {
        [System.Windows.MessageBox]::Show("Failed to load: $($_.Exception.Message)", "Error", 'OK', 'Error') | Out-Null
        return
    }
    $script:CklPath = $p
    $script:Vulns.Clear()
    foreach ($v in (Get-AllVulns -Doc $script:XmlDoc)) { [void]$script:Vulns.Add($v) }
    $script:Dirty = $false
    $window.Title = "STIG Apply Tool - $([System.IO.Path]::GetFileName($p))"
    Refresh-Filter
    Update-Counts
    if ($script:Filtered.Count -gt 0) { $ctl.GrdRules.SelectedIndex = 0 }
    $ctl.TxtStatus.Text = "Loaded $($script:Vulns.Count) rules from $p"
}

function Save-Ckl {
    param([string]$PathOverride)
    if (-not $script:XmlDoc) { return }
    $p = $PathOverride
    if (-not $p) {
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'STIG Checklist (*.ckl)|*.ckl'
        $dlg.Title = 'Save STIG .ckl'
        if ($script:CklPath) {
            $dlg.InitialDirectory = [System.IO.Path]::GetDirectoryName($script:CklPath)
            $dlg.FileName = [System.IO.Path]::GetFileName($script:CklPath)
        }
        if (-not $dlg.ShowDialog()) { return }
        $p = $dlg.FileName
    }
    try {
        $script:XmlDoc.Save($p)
        $script:CklPath = $p
        $script:Dirty = $false
        $window.Title = "STIG Apply Tool - $([System.IO.Path]::GetFileName($p))"
        $ctl.TxtStatus.Text = "Saved to $p"
    } catch {
        [System.Windows.MessageBox]::Show("Save failed: $($_.Exception.Message)", "Error", 'OK', 'Error') | Out-Null
    }
}

function Update-StatusAndNotes {
    if (-not $script:Selected) { return }
    $v = $script:Selected
    $newStatus = if ($ctl.CmbStatus.SelectedItem) { [string]$ctl.CmbStatus.SelectedItem.Content } else { [string]$v.XmlNode.STATUS }
    Set-VulnElement -Vuln $v.XmlNode -Element 'STATUS'          -Value $newStatus
    Set-VulnElement -Vuln $v.XmlNode -Element 'FINDING_DETAILS' -Value $ctl.TxtFindings.Text
    Set-VulnElement -Vuln $v.XmlNode -Element 'COMMENTS'        -Value $ctl.TxtComments.Text
    $script:Dirty = $true
    Refresh-Row -Vuln $v
    Update-Counts
    $ctl.TxtStatus.Text = "Updated $($v.VulnId) -> $newStatus"
}

function Apply-FixToVuln {
    param($Vuln, [switch]$Quiet)
    if (-not $Vuln.RuleVer -or -not (Test-StigFixAvailable -RuleVer $Vuln.RuleVer)) {
        return [pscustomobject]@{ Skipped = $true; Reason = 'No automated fix' }
    }
    $result = Invoke-StigFix -RuleVer $Vuln.RuleVer
    $existing = [string]$Vuln.XmlNode.FINDING_DETAILS
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $note = "[$stamp] $($result.Message)"
    $newDetails = if ($existing) { "$existing`r`n$note" } else { $note }
    Set-VulnElement -Vuln $Vuln.XmlNode -Element 'FINDING_DETAILS' -Value $newDetails
    if ($result.Verified) {
        Set-VulnElement -Vuln $Vuln.XmlNode -Element 'STATUS' -Value 'NotAFinding'
    } elseif ($result.Success) {
        Set-VulnElement -Vuln $Vuln.XmlNode -Element 'STATUS' -Value 'Open'
    }
    $script:Dirty = $true
    Refresh-Row -Vuln $Vuln
    if (-not $Quiet) {
        if ($script:Selected -eq $Vuln) { Show-Selected }
        $ctl.TxtStatus.Text = $result.Message
    }
    return $result
}

function Apply-AllAutomatedFixes {
    if (-not $script:IsAdmin) {
        [System.Windows.MessageBox]::Show("Must run as Administrator to apply fixes.", "Not elevated", 'OK', 'Warning') | Out-Null
        return
    }
    $candidates = @($script:Vulns | Where-Object {
        $_.RuleVer -and (Test-StigFixAvailable -RuleVer $_.RuleVer) -and
        ([string]$_.XmlNode.STATUS -ne 'NotAFinding') -and ([string]$_.XmlNode.STATUS -ne 'Not_Applicable')
    })
    if ($candidates.Count -eq 0) {
        [System.Windows.MessageBox]::Show("No applicable automated fixes to run.", "Nothing to do", 'OK', 'Information') | Out-Null
        return
    }
    $r = [System.Windows.MessageBox]::Show(
        "Apply $($candidates.Count) automated fix(es) now? This will modify the system.",
        "Confirm bulk apply",
        [System.Windows.MessageBoxButton]::YesNo,
        [System.Windows.MessageBoxImage]::Question)
    if ($r -ne 'Yes') { return }
    $ok = 0; $bad = 0
    foreach ($v in $candidates) {
        $res = Apply-FixToVuln -Vuln $v -Quiet
        if ($res.Skipped) { continue }
        if ($res.Verified) { $ok++ } else { $bad++ }
    }
    Update-Counts
    if ($script:Selected) { Show-Selected }
    [System.Windows.MessageBox]::Show("Done. Verified: $ok   Failed/unverified: $bad", "Bulk apply complete", 'OK', 'Information') | Out-Null
}

# ---------------------------------------------------------------------------
# Wire events
# ---------------------------------------------------------------------------
$ctl.BtnOpen.Add_Click({ Open-Ckl })
$ctl.BtnSave.Add_Click({ Save-Ckl -PathOverride $script:CklPath })
$ctl.BtnSaveAs.Add_Click({ Save-Ckl })
$ctl.BtnApplyAll.Add_Click({ Apply-AllAutomatedFixes })
$ctl.BtnUpdate.Add_Click({ Update-StatusAndNotes })
$ctl.BtnApplyFix.Add_Click({
    if (-not $script:Selected) { return }
    Apply-FixToVuln -Vuln $script:Selected | Out-Null
    Update-Counts
})

$ctl.TxtFilter.Add_TextChanged({ Refresh-Filter })
$ctl.CmbStatusFilter.Add_SelectionChanged({ Refresh-Filter })
$ctl.CmbSevFilter.Add_SelectionChanged({ Refresh-Filter })
$ctl.ChkAutoOnly.Add_Checked({ Refresh-Filter })
$ctl.ChkAutoOnly.Add_Unchecked({ Refresh-Filter })
$ctl.GrdRules.Add_SelectionChanged({ Show-Selected })

$window.Add_Closing({
    if ($script:Dirty) {
        $r = [System.Windows.MessageBox]::Show(
            "Unsaved changes. Save before exiting?",
            "Unsaved changes",
            [System.Windows.MessageBoxButton]::YesNoCancel,
            [System.Windows.MessageBoxImage]::Warning)
        switch ($r) {
            'Yes'    { Save-Ckl -PathOverride $script:CklPath; if ($script:Dirty) { $_.Cancel = $true } }
            'Cancel' { $_.Cancel = $true }
        }
    }
})

# ---------------------------------------------------------------------------
# Optional auto-load
# ---------------------------------------------------------------------------
if ($Path) {
    if (Test-Path $Path) { Open-Ckl -PathOverride (Resolve-Path $Path).Path }
    else { [System.Windows.MessageBox]::Show("Path not found: $Path", "Error", 'OK', 'Error') | Out-Null }
}

[void]$window.ShowDialog()
