# Embedded in the Windows binary. Only the current SID is granted access.
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$path = $env:MESH_ACL_PATH

function Assert-OwnerOnly([string] $name, [bool] $directory) {
    $attributes = [IO.File]::GetAttributes($name)
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
    if ($directory) {
        $acl = [IO.Directory]::GetAccessControl($name)
        $flags = 3  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        $acl = [IO.File]::GetAccessControl($name)
        $flags = 0
    }
    # Inspect the raw DACL so callback, object, and unknown ACEs cannot be
    # skipped by the managed access-rule enumerator. Deny null DACLs too.
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if (!$acl.AreAccessRulesProtected -or $raw.Owner -ne $sid -or
        $null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -ne 1) {
        throw 'Invalid owner or DACL'
    }
    $ace = $raw.DiscretionaryAcl[0]
    if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
        $ace.SecurityIdentifier -ne $sid -or [int] $ace.AceFlags -ne $flags -or
        $ace.AccessMask -ne [int] [Security.AccessControl.FileSystemRights]::FullControl) {
        throw 'Invalid ACE'
    }
}

$sections = [Security.AccessControl.AccessControlSections] 'Owner, Access'
switch ($env:MESH_ACL_OPERATION) {
    'create-dir' {
        $parent = [IO.Path]::GetDirectoryName($path)
        if (![IO.Directory]::Exists($parent)) { throw 'Missing parent' }
        $tmp = [IO.Path]::Combine($parent, [Guid]::NewGuid().ToString('N'))
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm(('O:' + $sid.Value + 'D:P(A;OICI;FA;;;' + $sid.Value + ')'), $sections)
        [void] [IO.Directory]::CreateDirectory($tmp, $acl)
        try {
            Assert-OwnerOnly $tmp $true
            # Directory.Move never merges with an existing destination.
            [IO.Directory]::Move($tmp, $path)
        } catch {
            [IO.Directory]::Delete($tmp)
            throw
        }
    }
    'check-dir' { Assert-OwnerOnly $path $true }
    'protect-file' {
        Assert-OwnerOnly ([IO.Path]::GetDirectoryName($path)) $true
        $acl = [Security.AccessControl.FileSecurity]::new()
        $acl.SetSecurityDescriptorSddlForm(('O:' + $sid.Value + 'D:P(A;;FA;;;' + $sid.Value + ')'), $sections)
        [IO.File]::SetAccessControl($path, $acl)
        Assert-OwnerOnly $path $false
    }
    'check-file' { Assert-OwnerOnly $path $false }
    default { throw 'Unknown operation' }
}
[Console]::WriteLine('verified')
