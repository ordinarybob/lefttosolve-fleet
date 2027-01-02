<#
.SYNOPSIS
  Optional Windows safety daemon (5-second poll) protecting a Windows host from:
  1. Orphaned Microsoft Store MSIX python.exe processes spawned by cancelled solver shell commands
     (Windows MSIX App Execution Aliases escape parent job objects when a parent shell is terminated).
  2. Any runaway solver scratch Python script inside this workspace exceeding configurable RAM limits.

  Strictly scoped to rooted Python executables or rooted `.py` script entrypoints inside
  `-WorkspaceRoot\workers\solver-*`. Relative script launches, inline `python -c` commands,
  `-m` module launches (other than whitelisted `lts_fleet`), and stdin scripts are NOT matched.
  Uses independent Python-script RAM limits (`-MaxWorkingSetMB`, `-MaxPrivateMB`) rather than
  `resources.lean_memory_mb`. Never matches arbitrary CLI arguments and never touches unrelated
  host Python processes or active `lts-fleet` commands.
.EXAMPLE
  .\extras\windows\local_orphan_guard.ps1 -WorkspaceRoot "C:\path\to\lefttosolve-fleet"
#>
param(
  [string]$WorkspaceRoot = '',
  [ValidateRange(1, 3600)][int]$PollSeconds = 5,
  [ValidateRange(1, 1048576)][int]$MaxWorkingSetMB = 2048,
  [ValidateRange(1, 1048576)][int]$MaxPrivateMB = 4096,
  [ValidateRange(1, 3600)][int]$MinOrphanAgeSeconds = 5,
  [switch]$DryRun
)
$ErrorActionPreference = 'Continue'
$uncPrefixRe = '^(?i)(?:Microsoft\.PowerShell\.Core\\FileSystem::)?(?:\\\\|//)'
if (-not $WorkspaceRoot) {
  $WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$rawWorkspace = $WorkspaceRoot.Trim()
if ($rawWorkspace -match $uncPrefixRe) {
  Write-Error "Refusing to start local_orphan_guard on UNC/network path: '$WorkspaceRoot'"
  exit 2
}
$WorkspaceRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkspaceRoot)
if ($WorkspaceRoot -match $uncPrefixRe) {
  Write-Error "Refusing to start local_orphan_guard on UNC/network path: '$WorkspaceRoot'"
  exit 2
}
$WorkspaceRoot = $WorkspaceRoot.TrimEnd('\', '/')
if (-not $WorkspaceRoot -or $WorkspaceRoot -match '^[A-Za-z]:$') {
  Write-Error "Refusing to start local_orphan_guard on empty or drive-root path: '$WorkspaceRoot'"
  exit 2
}

# Native Win32 helpers: canonical path resolution (GetLongPathNameW / GetFinalPathNameByHandleW)
# and creation-time-verified process-tree walk + in-handle termination (CreateToolhelp32Snapshot /
# GetProcessTimes / TerminateProcess).
$script:NativePathHelperReady = $false
try {
  if (-not ('LtsGuardNativePath' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class LtsGuardNativePath {
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_SHARE_READ = 1;
    private const uint FILE_SHARE_WRITE = 2;
    private const uint FILE_SHARE_DELETE = 4;

    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    private static int _cachedSelfParentPid = -1;

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public UIntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    public struct ProcessSnapshotEntry {
        public int ProcessId;
        public int ParentProcessId;
        public long CreationFileTime;

        public ProcessSnapshotEntry(int processId, int parentProcessId, long creationFileTime) {
            ProcessId = processId;
            ParentProcessId = parentProcessId;
            CreationFileTime = creationFileTime;
        }
    }

    public struct ProcessTarget {
        public int ProcessId;
        public long CreationFileTime;

        public ProcessTarget(int processId, long creationFileTime) {
            ProcessId = processId;
            CreationFileTime = creationFileTime;
        }
    }

    public struct TerminateTreeResult {
        public int TargetCount;
        public int TerminatedCount;
        public int SkippedOrFailedCount;
        public bool RootTerminated;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out FILETIME lpCreationTime,
        out FILETIME lpExitTime,
        out FILETIME lpKernelTime,
        out FILETIME lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentProcessId();

    public static string StripExtendedPrefix(string path) {
        if (string.IsNullOrEmpty(path)) return "";
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) {
            return @"\\" + path.Substring(8);
        }
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) {
            return path.Substring(4);
        }
        if (path.Length >= 6 && path.StartsWith(@"\\.\", StringComparison.Ordinal) &&
            char.IsLetter(path[4]) && path[5] == ':') {
            return path.Substring(4);
        }
        return path;
    }

    public static string GetCanonicalPath(string rawPath) {
        if (string.IsNullOrWhiteSpace(rawPath)) return "";
        string p = StripExtendedPrefix(rawPath.Trim().Replace('/', '\\'));
        try {
            if (Path.IsPathRooted(p)) {
                p = Path.GetFullPath(p);
            }
        } catch { }
        try {
            StringBuilder longBuf = new StringBuilder(32768);
            uint n = GetLongPathNameW(p, longBuf, (uint)longBuf.Capacity);
            if (n > 0 && n < longBuf.Capacity) {
                p = StripExtendedPrefix(longBuf.ToString());
            }
        } catch { }
        try {
            if (File.Exists(p) || Directory.Exists(p)) {
                using (SafeFileHandle h = CreateFileW(
                    p,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    IntPtr.Zero)) {
                    if (!h.IsInvalid) {
                        StringBuilder finalBuf = new StringBuilder(32768);
                        uint m = GetFinalPathNameByHandleW(h, finalBuf, (uint)finalBuf.Capacity, 0);
                        if (m > 0 && m < finalBuf.Capacity) {
                            p = StripExtendedPrefix(finalBuf.ToString());
                        }
                    }
                }
            }
        } catch { }
        return StripExtendedPrefix(p);
    }

    private static bool TryGetCreationFileTimeFromHandle(IntPtr hProc, out long creationFileTime) {
        creationFileTime = 0;
        if (hProc == IntPtr.Zero || hProc == INVALID_HANDLE_VALUE) {
            return false;
        }
        FILETIME ct, et, kt, ut;
        if (!GetProcessTimes(hProc, out ct, out et, out kt, out ut)) {
            return false;
        }
        ulong raw = (((ulong)ct.dwHighDateTime) << 32) | (ulong)ct.dwLowDateTime;
        if (raw == 0 || raw > (ulong)long.MaxValue) {
            return false;
        }
        creationFileTime = (long)raw;
        return true;
    }

    public static long GetProcessCreationFileTime(int pid) {
        if (pid <= 4) {
            return 0;
        }
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (hProc == IntPtr.Zero) {
            return 0;
        }
        try {
            long ft;
            return TryGetCreationFileTimeFromHandle(hProc, out ft) ? ft : 0;
        } finally {
            CloseHandle(hProc);
        }
    }

    public static int GetOwnParentProcessId() {
        int cached = _cachedSelfParentPid;
        if (cached > 0) {
            return cached;
        }
        int currentPid = (int)GetCurrentProcessId();
        int found = 0;
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != IntPtr.Zero && snap != INVALID_HANDLE_VALUE) {
            try {
                PROCESSENTRY32W pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(snap, ref pe)) {
                    do {
                        if (pe.th32ProcessID == (uint)currentPid && pe.th32ParentProcessID <= (uint)int.MaxValue) {
                            found = (int)pe.th32ParentProcessID;
                            break;
                        }
                    } while (Process32NextW(snap, ref pe));
                }
            } finally {
                CloseHandle(snap);
            }
        }
        if (found > 0) {
            _cachedSelfParentPid = found;
        }
        return found;
    }

    private static ProcessTarget[] BuildVerifiedTerminationOrderCore(
        int rootPid,
        long expectedRootCreationFileTime,
        Dictionary<int, List<int>> childrenByPpid,
        Func<int, long> creationTimeLookup,
        HashSet<int> protectedSet)
    {
        if (rootPid <= 4 || expectedRootCreationFileTime <= 0 || protectedSet.Contains(rootPid)) {
            return new ProcessTarget[0];
        }
        List<ProcessTarget> bfsOrder = new List<ProcessTarget>();
        HashSet<int> visited = new HashSet<int>();
        Queue<ProcessTarget> queue = new Queue<ProcessTarget>();

        ProcessTarget rootTarget = new ProcessTarget(rootPid, expectedRootCreationFileTime);
        visited.Add(rootPid);
        bfsOrder.Add(rootTarget);
        queue.Enqueue(rootTarget);

        while (queue.Count > 0) {
            ProcessTarget parent = queue.Dequeue();
            List<int> children;
            if (!childrenByPpid.TryGetValue(parent.ProcessId, out children)) {
                continue;
            }
            for (int i = 0; i < children.Count; i++) {
                int childPid = children[i];
                if (childPid <= 4 || protectedSet.Contains(childPid) || visited.Contains(childPid)) {
                    continue;
                }
                long childFt = creationTimeLookup(childPid);
                if (childFt <= 0) {
                    continue;
                }
                // Enforce child.CreationTime >= parent.CreationTime on every edge to defeat PID reuse
                if (childFt < parent.CreationFileTime) {
                    continue;
                }
                ProcessTarget childTarget = new ProcessTarget(childPid, childFt);
                visited.Add(childPid);
                bfsOrder.Add(childTarget);
                queue.Enqueue(childTarget);
            }
        }

        // Reverse BFS order so deepest descendants are terminated first and rootPid is last
        bfsOrder.Reverse();
        return bfsOrder.ToArray();
    }

    public static ProcessTarget[] BuildVerifiedTerminationOrder(
        int rootPid,
        long expectedRootCreationFileTime,
        ProcessSnapshotEntry[] snapshot)
    {
        return BuildVerifiedTerminationOrder(rootPid, expectedRootCreationFileTime, snapshot, null);
    }

    public static ProcessTarget[] BuildVerifiedTerminationOrder(
        int rootPid,
        long expectedRootCreationFileTime,
        ProcessSnapshotEntry[] snapshot,
        int[] protectedPids)
    {
        HashSet<int> protectedSet = new HashSet<int>();
        if (protectedPids != null) {
            for (int i = 0; i < protectedPids.Length; i++) {
                if (protectedPids[i] > 0) {
                    protectedSet.Add(protectedPids[i]);
                }
            }
        }
        if (rootPid <= 4 || expectedRootCreationFileTime <= 0 || protectedSet.Contains(rootPid) || snapshot == null) {
            return new ProcessTarget[0];
        }
        Dictionary<int, List<int>> childrenByPpid = new Dictionary<int, List<int>>();
        Dictionary<int, long> creationTimes = new Dictionary<int, long>();
        for (int i = 0; i < snapshot.Length; i++) {
            ProcessSnapshotEntry entry = snapshot[i];
            if (entry.ProcessId == rootPid) {
                if (entry.CreationFileTime <= 0 || entry.CreationFileTime != expectedRootCreationFileTime) {
                    return new ProcessTarget[0];
                }
            }
            if (entry.ProcessId > 4) {
                creationTimes[entry.ProcessId] = entry.CreationFileTime;
                if (entry.ParentProcessId > 0 && entry.ProcessId != entry.ParentProcessId) {
                    List<int> list;
                    if (!childrenByPpid.TryGetValue(entry.ParentProcessId, out list)) {
                        list = new List<int>();
                        childrenByPpid[entry.ParentProcessId] = list;
                    }
                    list.Add(entry.ProcessId);
                }
            }
        }
        return BuildVerifiedTerminationOrderCore(
            rootPid,
            expectedRootCreationFileTime,
            childrenByPpid,
            delegate(int pid) {
                long ft;
                return creationTimes.TryGetValue(pid, out ft) ? ft : 0L;
            },
            protectedSet);
    }

    public static ProcessTarget[] GetVerifiedDescendantTree(int rootPid, long expectedRootCreationFileTime) {
        return GetVerifiedDescendantTree(rootPid, expectedRootCreationFileTime, null);
    }

    public static ProcessTarget[] GetVerifiedDescendantTree(
        int rootPid,
        long expectedRootCreationFileTime,
        int[] extraProtectedPids)
    {
        int currentPid = (int)GetCurrentProcessId();
        HashSet<int> protectedSet = new HashSet<int>();
        protectedSet.Add(currentPid);
        if (extraProtectedPids != null) {
            for (int i = 0; i < extraProtectedPids.Length; i++) {
                if (extraProtectedPids[i] > 0) {
                    protectedSet.Add(extraProtectedPids[i]);
                }
            }
        }
        int cachedParent = _cachedSelfParentPid;
        if (cachedParent > 0) {
            protectedSet.Add(cachedParent);
        }
        if (rootPid <= 4 || expectedRootCreationFileTime <= 0 || protectedSet.Contains(rootPid)) {
            return new ProcessTarget[0];
        }
        if (GetProcessCreationFileTime(rootPid) != expectedRootCreationFileTime) {
            return new ProcessTarget[0];
        }

        Dictionary<int, List<int>> childrenByPpid = new Dictionary<int, List<int>>();
        int selfParentPid = 0;
        bool snapOk = false;
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != IntPtr.Zero && snap != INVALID_HANDLE_VALUE) {
            try {
                PROCESSENTRY32W pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(snap, ref pe)) {
                    snapOk = true;
                    do {
                        if (pe.th32ProcessID <= (uint)int.MaxValue && pe.th32ParentProcessID <= (uint)int.MaxValue) {
                            int pid = (int)pe.th32ProcessID;
                            int ppid = (int)pe.th32ParentProcessID;
                            if (pid == currentPid && ppid > 0) {
                                selfParentPid = ppid;
                            }
                            if (pid > 4 && ppid > 0 && pid != ppid) {
                                List<int> list;
                                if (!childrenByPpid.TryGetValue(ppid, out list)) {
                                    list = new List<int>();
                                    childrenByPpid[ppid] = list;
                                }
                                list.Add(pid);
                            }
                        }
                    } while (Process32NextW(snap, ref pe));
                }
            } finally {
                CloseHandle(snap);
            }
        }
        if (!snapOk) {
            return new ProcessTarget[0];
        }
        if (selfParentPid > 0) {
            _cachedSelfParentPid = selfParentPid;
            protectedSet.Add(selfParentPid);
        }
        if (protectedSet.Contains(rootPid)) {
            return new ProcessTarget[0];
        }
        if (GetProcessCreationFileTime(rootPid) != expectedRootCreationFileTime) {
            return new ProcessTarget[0];
        }

        return BuildVerifiedTerminationOrderCore(
            rootPid,
            expectedRootCreationFileTime,
            childrenByPpid,
            GetProcessCreationFileTime,
            protectedSet);
    }

    public static bool TerminateProcessVerified(int pid, long expectedCreationFileTime) {
        return TerminateProcessVerified(pid, expectedCreationFileTime, null);
    }

    public static bool TerminateProcessVerified(int pid, long expectedCreationFileTime, int[] extraProtectedPids) {
        if (pid <= 4 || expectedCreationFileTime <= 0) {
            return false;
        }
        int currentPid = (int)GetCurrentProcessId();
        if (pid == currentPid) {
            return false;
        }
        if (extraProtectedPids != null) {
            for (int i = 0; i < extraProtectedPids.Length; i++) {
                if (extraProtectedPids[i] == pid) {
                    return false;
                }
            }
        }
        int selfParentPid = GetOwnParentProcessId();
        if (selfParentPid > 0 && pid == selfParentPid) {
            return false;
        }

        IntPtr hProc = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (hProc == IntPtr.Zero) {
            return false;
        }
        try {
            long actualFt;
            if (!TryGetCreationFileTimeFromHandle(hProc, out actualFt)) {
                return false;
            }
            if (actualFt != expectedCreationFileTime) {
                return false;
            }
            return TerminateProcess(hProc, 1);
        } finally {
            CloseHandle(hProc);
        }
    }

    public static TerminateTreeResult TerminateProcessTree(int rootPid, long expectedRootCreationFileTime) {
        return TerminateProcessTree(rootPid, expectedRootCreationFileTime, null);
    }

    public static TerminateTreeResult TerminateProcessTree(
        int rootPid,
        long expectedRootCreationFileTime,
        int[] extraProtectedPids)
    {
        TerminateTreeResult res = new TerminateTreeResult();
        ProcessTarget[] targets = GetVerifiedDescendantTree(rootPid, expectedRootCreationFileTime, extraProtectedPids);
        res.TargetCount = targets.Length;
        for (int i = 0; i < targets.Length; i++) {
            ProcessTarget t = targets[i];
            bool ok = TerminateProcessVerified(t.ProcessId, t.CreationFileTime, extraProtectedPids);
            if (ok) {
                res.TerminatedCount++;
                if (t.ProcessId == rootPid) {
                    res.RootTerminated = true;
                }
            } else {
                res.SkippedOrFailedCount++;
            }
        }
        return res;
    }
}
'@ -ErrorAction Stop | Out-Null
  }
  $script:NativePathHelperReady = $true
} catch {
  $script:NativePathHelperReady = $false
}

$script:GuardParentPid = 0
if ($script:NativePathHelperReady) {
  try {
    $script:GuardParentPid = [LtsGuardNativePath]::GetOwnParentProcessId()
  } catch {
    $script:GuardParentPid = 0
  }
}

function Resolve-NormalizedPath {
  param([string]$RawPath)
  if ([string]::IsNullOrWhiteSpace($RawPath)) { return '' }
  $p = ($RawPath.Trim() -replace '/', '\')
  if ($p -match '^(?i)\\\\\?\\UNC\\') {
    $p = '\\' + $p.Substring(8)
  } elseif ($p -match '^\\\\\?\\') {
    $p = $p.Substring(4)
  } elseif ($p -match '^\\\\\.\\[A-Za-z]:') {
    $p = $p.Substring(4)
  }
  if ($p -match $uncPrefixRe) {
    return $p
  }
  try {
    if ([System.IO.Path]::IsPathRooted($p)) {
      if ($script:NativePathHelperReady) {
        return [LtsGuardNativePath]::GetCanonicalPath($p)
      }
      return [System.IO.Path]::GetFullPath($p)
    }
  } catch { }
  return $p
}

$WorkspaceRoot = Resolve-NormalizedPath -RawPath $WorkspaceRoot
if ($WorkspaceRoot -match $uncPrefixRe) {
  Write-Error "Refusing to start local_orphan_guard on UNC/network path after canonicalization: '$WorkspaceRoot'"
  exit 2
}
$WorkspaceRoot = $WorkspaceRoot.TrimEnd('\', '/')
if (-not $WorkspaceRoot -or $WorkspaceRoot -match '^[A-Za-z]:$') {
  Write-Error "Refusing to start local_orphan_guard on empty or drive-root path: '$WorkspaceRoot'"
  exit 2
}

$wsCanonLower = $WorkspaceRoot.ToLowerInvariant()
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
  $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($wsCanonLower))
} finally {
  $sha.Dispose()
}
$wsHash = -join ($hashBytes[0..15] | ForEach-Object { $_.ToString('x2') })
$mutexName = "Local\LeftToSolveOrphanGuard_$wsHash"
$createdNew = $false
$guardMutex = New-Object System.Threading.Mutex($false, $mutexName, [ref]$createdNew)
$hasLock = $false
$maxLogBytes = 2097152 # 2 MiB

$wsEscaped = [regex]::Escape($WorkspaceRoot)
$logPath = Join-Path $WorkspaceRoot 'claims\orphan_guard.log'

# Strict entrypoint-only patterns (evaluated ONLY against parsed executable / module / script entrypoint)
$exeWhitelistRe = '(?i)^lts[-_]fleet(?:\.exe)?$'
$modWhitelistRe = '(?i)^lts_fleet(?:\.|$)'
$lintWhitelistRe = "(?i)^$wsEscaped\\workers\\solver-[^\\\s]+\\open-math-agents\\tools\\lint\.py$"
$solverScopeRe = "(?i)^$wsEscaped\\workers\\solver-[^\\\s]+\\"

function Hide-SensitiveCmdText {
  param([string]$Text)
  if ([string]::IsNullOrEmpty($Text)) { return '' }
  $s = ($Text -replace "`r?`n", ' ')
  $s = $s -replace '(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)\S+', '$1[REDACTED]'
  $s = $s -replace '(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}', '$1 [REDACTED]'
  $s = $s -replace '(?i)(x-access-token:)[^\s"''@]+', '$1[REDACTED]'
  $s = $s -replace '(?i)(--(?:token|api[-_]key|password|passwd|secret|access[-_]token|join[-_]code)(?:=|\s+))(?:"[^"]*"|''[^'']*''|\S+)', '$1[REDACTED]'
  $s = $s -replace '(?i)([?&](?:token|api_key|apikey|access_token|secret|password|sig|lease)=)[^&\s"'']+', '$1[REDACTED]'
  $s = $s -replace '(?i)\b((?:gh|github|openai|anthropic|gemini|aws|lts)_[A-Z0-9_]*(?:token|secret|key|password)|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY)=("[^"]*"|''[^'']*''|\S+)', '$1=[REDACTED]'
  $s = $s -replace '\b(?:ghp|gho|ghu|ghs|ghr|glpat|hf)_[A-Za-z0-9_-]{12,}', '[REDACTED]'
  $s = $s -replace '\bgithub_pat_[A-Za-z0-9_]{16,}', '[REDACTED]'
  $s = $s -replace '\bsk-[A-Za-z0-9_-]{16,}', '[REDACTED]'
  $s = $s -replace '\bAIza[0-9A-Za-z_-]{20,}', '[REDACTED]'
  $s = $s -replace '\b(?:AKIA|ASIA)[0-9A-Z]{16}\b', '[REDACTED]'
  $s = $s -replace '\bya29\.[0-9A-Za-z_-]{16,}', '[REDACTED]'
  $s = $s -replace '\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', '[REDACTED]'
  return $s
}

function Write-GuardLog {
  param([string]$Msg)
  $line = "[{0}] {1}" -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $Msg
  Write-Host $line
  try {
    if (Test-Path -LiteralPath $logPath) {
      $item = Get-Item -LiteralPath $logPath -ErrorAction SilentlyContinue
      if ($item -and $item.Length -ge $maxLogBytes) {
        Move-Item -LiteralPath $logPath -Destination "$logPath.1" -Force -ErrorAction SilentlyContinue
      }
    }
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
  } catch { }
}

function Split-CommandLine {
  param([string]$CommandLine)
  $argsList = New-Object System.Collections.Generic.List[string]
  if ([string]::IsNullOrWhiteSpace($CommandLine)) {
    return @()
  }
  $len = $CommandLine.Length
  $i = 0
  while ($i -lt $len) {
    while ($i -lt $len -and [char]::IsWhiteSpace($CommandLine[$i])) { $i++ }
    if ($i -ge $len) { break }
    $sb = New-Object System.Text.StringBuilder
    $inQuotes = $false
    while ($i -lt $len) {
      $ch = $CommandLine[$i]
      if ($ch -eq '\') {
        $bsCount = 0
        while ($i -lt $len -and $CommandLine[$i] -eq '\') {
          $bsCount++
          $i++
        }
        if ($i -lt $len -and $CommandLine[$i] -eq '"') {
          $pairs = [int][math]::Floor($bsCount / 2)
          if ($pairs -gt 0) { [void]$sb.Append('\', $pairs) }
          if (($bsCount % 2) -eq 1) {
            [void]$sb.Append('"')
          } else {
            $inQuotes = -not $inQuotes
          }
          $i++
        } else {
          [void]$sb.Append('\', $bsCount)
        }
      } elseif ($ch -eq '"') {
        if ($inQuotes -and ($i + 1) -lt $len -and $CommandLine[$i + 1] -eq '"') {
          [void]$sb.Append('"')
          $i += 2
        } else {
          $inQuotes = -not $inQuotes
          $i++
        }
      } elseif (-not $inQuotes -and [char]::IsWhiteSpace($ch)) {
        break
      } else {
        [void]$sb.Append($ch)
        $i++
      }
    }
    $argsList.Add($sb.ToString())
  }
  return $argsList.ToArray()
}

function Get-PythonEntrypoint {
  param([string]$CommandLine)
  $tokens = @(Split-CommandLine -CommandLine $CommandLine)
  if ($tokens.Count -eq 0) {
    return [pscustomobject]@{
      Executable         = ''
      ExecutableBasename = ''
      Kind               = 'none'
      Module             = ''
      ScriptPath         = ''
    }
  }

  $exeNorm = Resolve-NormalizedPath -RawPath ([string]$tokens[0])
  $exeBase = ''
  try { $exeBase = [System.IO.Path]::GetFileName($exeNorm) } catch { $exeBase = $exeNorm }

  $kind = 'none'
  $moduleName = ''
  $scriptPath = ''

  $i = 1
  while ($i -lt $tokens.Count) {
    $tok = [string]$tokens[$i]
    if ($tok -eq '--') {
      $i++
      if ($i -lt $tokens.Count) {
        $nextTok = [string]$tokens[$i]
        if ($nextTok -eq '-') {
          $kind = 'stdin'
        } else {
          $kind = 'script'
          $scriptPath = Resolve-NormalizedPath -RawPath $nextTok
        }
      }
      break
    }
    if ($tok -eq '-') {
      $kind = 'stdin'
      break
    }
    if (-not $tok.StartsWith('-')) {
      $kind = 'script'
      $scriptPath = Resolve-NormalizedPath -RawPath $tok
      break
    }
    if ($tok.StartsWith('--')) {
      if ($tok -eq '--check-hash-based-pycs') {
        $i += 2
      } else {
        $i += 1
      }
      continue
    }

    # Short Python flags (handles bundled flags like -Iu, -sB, -OO, -X utf8, -W ignore, -m mod, -c code)
    $chars = $tok.Substring(1)
    $consumedNext = $false
    $done = $false
    for ($c = 0; $c -lt $chars.Length; $c++) {
      $ch = $chars[$c]
      if ($ch -ceq 'm') {
        $rest = $chars.Substring($c + 1)
        if ($rest.Length -gt 0) {
          $moduleName = $rest
        } elseif (($i + 1) -lt $tokens.Count) {
          $moduleName = [string]$tokens[$i + 1]
          $consumedNext = $true
        }
        $kind = 'module'
        $done = $true
        break
      } elseif ($ch -ceq 'c') {
        $kind = 'code'
        $done = $true
        break
      } elseif ($ch -ceq 'W' -or $ch -ceq 'X' -or $ch -ceq 'Q') {
        $rest = $chars.Substring($c + 1)
        if ($rest.Length -eq 0) {
          $consumedNext = $true
        }
        break
      }
    }
    if ($done) { break }
    if ($consumedNext) { $i += 2 } else { $i += 1 }
  }

  return [pscustomobject]@{
    Executable         = $exeNorm
    ExecutableBasename = $exeBase
    Kind               = $kind
    Module             = $moduleName
    ScriptPath         = $scriptPath
  }
}

function Test-WhitelistedEntrypoint {
  param([psobject]$Entrypoint)
  if ($null -eq $Entrypoint) { return $false }
  if ($Entrypoint.ExecutableBasename -and ($Entrypoint.ExecutableBasename -match $exeWhitelistRe)) {
    return $true
  }
  if ($Entrypoint.Kind -eq 'module' -and $Entrypoint.Module -and ($Entrypoint.Module -match $modWhitelistRe)) {
    if ($Entrypoint.Executable -and ($Entrypoint.Executable -match $solverScopeRe)) {
      return $false
    }
    return $true
  }
  if ($Entrypoint.Kind -eq 'script' -and $Entrypoint.ScriptPath -and ($Entrypoint.ScriptPath -match $lintWhitelistRe)) {
    return $true
  }
  return $false
}

function Test-InSolverScope {
  param(
    [psobject]$Entrypoint,
    [string]$ExecutablePath = ''
  )
  if ($null -ne $Entrypoint) {
    if ($Entrypoint.Executable -and ($Entrypoint.Executable -match $solverScopeRe)) {
      return $true
    }
    if ($Entrypoint.Kind -eq 'script' -and $Entrypoint.ScriptPath -and ($Entrypoint.ScriptPath -match $solverScopeRe)) {
      return $true
    }
  }
  if ($ExecutablePath) {
    $exePathNorm = Resolve-NormalizedPath -RawPath $ExecutablePath
    if ($exePathNorm -and ($exePathNorm -match $solverScopeRe)) {
      return $true
    }
  }
  return $false
}

function Confirm-ProcessIdentity {
  param(
    [int]$ProcessId,
    [DateTime]$ExpectedCreationDate,
    [string]$ExpectedCommandLine,
    [long]$ExpectedCreationFileTime = 0
  )
  $liveDotNet = $null
  try {
    if ($ExpectedCreationFileTime -gt 0) {
      if (-not $script:NativePathHelperReady) {
        return $false
      }
      $ftBefore = [LtsGuardNativePath]::GetProcessCreationFileTime($ProcessId)
      if ($ftBefore -ne $ExpectedCreationFileTime) {
        return $false
      }
    }
    $liveCim = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $liveCim -or -not $liveCim.CreationDate) {
      return $false
    }
    if ($liveCim.CreationDate -ne $ExpectedCreationDate) {
      return $false
    }
    if ([string]$liveCim.CommandLine -cne $ExpectedCommandLine) {
      return $false
    }
    $liveDotNet = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $liveDotNet) {
      return $false
    }
    $diffMs = [math]::Abs(($liveDotNet.StartTime - $ExpectedCreationDate).TotalMilliseconds)
    if ($diffMs -gt 50) {
      return $false
    }
    if ($ExpectedCreationFileTime -gt 0) {
      $ftAfter = [LtsGuardNativePath]::GetProcessCreationFileTime($ProcessId)
      if ($ftAfter -ne $ExpectedCreationFileTime) {
        return $false
      }
      $ftDiffMs = [math]::Abs(([DateTime]::FromFileTimeUtc($ftAfter) - $ExpectedCreationDate.ToUniversalTime()).TotalMilliseconds)
      if ($ftDiffMs -gt 50) {
        return $false
      }
    }
    return $true
  } catch {
    return $false
  } finally {
    if ($null -ne $liveDotNet) {
      try { $liveDotNet.Dispose() } catch { }
    }
  }
}

try {
  try {
    $hasLock = $guardMutex.WaitOne(0, $false)
  } catch [System.Threading.AbandonedMutexException] {
    $hasLock = $true
  }
  if (-not $hasLock) {
    Write-Host "local_orphan_guard is already running for workspace '$WorkspaceRoot' (mutex=$mutexName)."
    exit 0
  }

  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $logPath) | Out-Null
  Write-GuardLog "Started local_orphan_guard (root=$WorkspaceRoot poll=${PollSeconds}s max_ws=${MaxWorkingSetMB}MB max_priv=${MaxPrivateMB}MB dry_run=$($DryRun.IsPresent))"
  if (-not $script:NativePathHelperReady) {
    Write-GuardLog "WARN: Native Win32 helper unavailable; falling back to Path.GetFullPath (8.3/junction resolution reduced) and disabling unverified process termination."
  }

  $lastOuterErrUtc = [DateTime]::MinValue

  while ($true) {
    try {
      $allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
      if ($allProcs) {
        $procCreated = @{}
        foreach ($p in $allProcs) {
          $procCreated[[int]$p.ProcessId] = $p.CreationDate
          if ($script:GuardParentPid -le 0 -and [int]$p.ProcessId -eq $PID -and [int]$p.ParentProcessId -gt 0) {
            $script:GuardParentPid = [int]$p.ParentProcessId
          }
        }

        foreach ($p in $allProcs) {
          if ($p.Name -notmatch '(?i)^python.*\.exe$') { continue }
          $pid0 = [int]$p.ProcessId
          if ($pid0 -le 4 -or $pid0 -eq $PID -or ($script:GuardParentPid -gt 0 -and $pid0 -eq $script:GuardParentPid)) { continue }
          if (-not $p.CreationDate) { continue }

          $cmdRaw = [string]$p.CommandLine
          if (-not $cmdRaw) { continue }

          $ep = Get-PythonEntrypoint -CommandLine $cmdRaw
          if (Test-WhitelistedEntrypoint -Entrypoint $ep) { continue }
          if (-not (Test-InSolverScope -Entrypoint $ep -ExecutablePath ([string]$p.ExecutablePath))) { continue }

          $ppid0 = [int]$p.ParentProcessId
          $parentDead = -not $procCreated.ContainsKey($ppid0)
          if (-not $parentDead -and $procCreated[$ppid0]) {
            # Detect Windows PID reuse: if current holder of PPID started AFTER child, original parent died
            if ($procCreated[$ppid0] -gt $p.CreationDate) {
              $parentDead = $true
            }
          }

          $wsMB = 0
          $privMB = 0
          $startTime = $null
          $rootCreationFt = [long]0
          $dotNetP = $null
          try {
            $dotNetP = Get-Process -Id $pid0 -ErrorAction Stop
            if (-not $dotNetP) { continue }
            $startTime = $dotNetP.StartTime
            if ([math]::Abs(($startTime - $p.CreationDate).TotalMilliseconds) -gt 50) {
              continue
            }
            if ($script:NativePathHelperReady) {
              $rootCreationFt = [LtsGuardNativePath]::GetProcessCreationFileTime($pid0)
              if ($rootCreationFt -le 0) { continue }
              $ftDiffMs = [math]::Abs(([DateTime]::FromFileTimeUtc($rootCreationFt) - $p.CreationDate.ToUniversalTime()).TotalMilliseconds)
              if ($ftDiffMs -gt 50) { continue }
            }
            $wsMB = [math]::Round($dotNetP.WorkingSet64 / 1MB, 0)
            $privMB = [math]::Round($dotNetP.PrivateMemorySize64 / 1MB, 0)
          } catch {
            continue
          } finally {
            if ($null -ne $dotNetP) {
              try { $dotNetP.Dispose() } catch { }
            }
          }

          $reason = ''
          if ($wsMB -gt $MaxWorkingSetMB -or $privMB -gt $MaxPrivateMB) {
            $reason = "RUNAWAY_RAM (ws=${wsMB}MB priv=${privMB}MB)"
          } elseif ($parentDead) {
            $ageSec = ((Get-Date) - $startTime).TotalSeconds
            if ($ageSec -ge $MinOrphanAgeSeconds) {
              $reason = "DEAD_PARENT_ORPHAN (ppid=$ppid0 age=$([math]::Round($ageSec,0))s ws=${wsMB}MB priv=${privMB}MB)"
            }
          }

          if ($reason) {
            $snippet = Hide-SensitiveCmdText -Text $cmdRaw
            if ($snippet.Length -gt 140) { $snippet = $snippet.Substring(0, 140) }

            # Re-verify PID identity (CreationDate + CommandLine + StartTime + Win32 FILETIME) immediately before termination
            if (-not (Confirm-ProcessIdentity -ProcessId $pid0 -ExpectedCreationDate $p.CreationDate -ExpectedCommandLine $cmdRaw -ExpectedCreationFileTime $rootCreationFt)) {
              Write-GuardLog "SKIPPING pid=$pid0 (process exited or PID recycled before termination) reason=$reason"
              continue
            }

            if ($DryRun) {
              Write-GuardLog "[DRY-RUN] WOULD KILL pid=$pid0 reason=$reason cmd=$snippet"
            } elseif (-not $script:NativePathHelperReady -or $rootCreationFt -le 0) {
              Write-GuardLog "WARN: Native Win32 process helper unavailable; refusing unverified termination for pid=$pid0 reason=$reason"
            } else {
              Write-GuardLog "KILLING pid=$pid0 reason=$reason cmd=$snippet"
              try {
                $killRes = [LtsGuardNativePath]::TerminateProcessTree($pid0, $rootCreationFt)
                if ($killRes.TargetCount -eq 0) {
                  Write-GuardLog "SKIPPING pid=$pid0 (process exited, protected, or PID recycled during snapshot)"
                } elseif (-not $killRes.RootTerminated -and $killRes.TerminatedCount -eq 0) {
                  Write-GuardLog "WARN: native TerminateProcessTree terminated 0/$($killRes.TargetCount) processes for pid=$pid0 (skipped_or_failed=$($killRes.SkippedOrFailedCount))"
                } else {
                  Write-GuardLog "KILLED pid=$pid0 tree (terminated=$($killRes.TerminatedCount)/$($killRes.TargetCount) root_terminated=$($killRes.RootTerminated) skipped_or_failed=$($killRes.SkippedOrFailedCount))"
                }
              } catch {
                Write-GuardLog "WARN: native TerminateProcessTree failed for pid=$pid0 ($($_.Exception.Message))"
              }
            }
          }
        }
      }
    } catch {
      $nowUtc = [DateTime]::UtcNow
      if (($nowUtc - $lastOuterErrUtc).TotalSeconds -ge 60) {
        $lastOuterErrUtc = $nowUtc
        Write-GuardLog "ERROR: orphan guard poll cycle failed: $($_.Exception.Message)"
      }
    }
    Start-Sleep -Seconds $PollSeconds
  }
} finally {
  if ($hasLock) {
    try { $guardMutex.ReleaseMutex() } catch { }
  }
  $guardMutex.Dispose()
}
