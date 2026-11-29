import utilsh, winim

proc CheckProcessIntegrityLevel(): bool
    var
        hToken: HANDLE 
        dwLength: DWORD = 0
        pTIL: PTOKEN_MANDATORY_LABEL 
        dwIntegrityLevel: DWORD = 0
        isHighIntegrity: bool = false

    if not OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, addr hToken):
        if GetLastError() != ERROR_NO_TOKEN: 
            echo "[-] OpenThreadToken failed with error code: 0x%x.\t", GetLastError()
            return false
        
        if not OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, addr hToken):
            echo "[-] OpenProcessToken failed with error code: ", GetLastError()
            return false
        
    

    # Get the size of the integrity level information
    if not GetTokenInformation(hToken, TokenIntegrityLevel, nil, 0, addr dwLength):
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER: 
            echo "[-] GetTokenInformation failed with error code: ", GetLastError()
            CloseHandle(hToken)
            return false
    

    pTIL = cast[PTOKEN_MANDATORY_LABEL](LocalAlloc(LPTR, dwLength))
    if (pTIL == NULL):
        echo "[-] LocalAlloc failed with error code: 0x%x.\n", GetLastError()
        CloseHandle(hToken)
        return false
    

    if not GetTokenInformation(hToken, TokenIntegrityLevel, pTIL, dwLength, addr dwLength): 
        echo "[-] GetTokenInformation failed with error code: 0x%x.\n", GetLastError()
        dealloc(pTIL)
        CloseHandle(hToken)
        return false
    

    if (pTIL.Label.Sid == NULL or *GetSidSubAuthorityCount(pTIL.Label.Sid) < 1): 
        echo "[-] SID structure is invalid.\n"
        dealloc(pTIL)
        CloseHandle(hToken)
        return false
    
	
    #dwIntegrityLevel = GetSidSubAuthority(pTIL.Label.Sid, (DWORD)(UCHAR)(*GetSidSubAuthorityCount(pTIL.Label.Sid) - 1))
    dwIntegrityLevel = GetSidSubAuthority(pTIL.Label.Sid, cast[DWORD](GetSidSubAuthorityCount(pTIL.Label.Sid) - 1))

    if (dwIntegrityLevel >= SECURITY_MANDATORY_HIGH_RID):
        isHighIntegrity = true
    else 
        echo "[-] This program requires to run in high integrity level.\n"
    dealloc(pTIL)
    CloseHandle(hToken)
    return isHighIntegrity


## Enable SeDebugPrivilege to obtain full path of running processes
proc EnableSeDebugPrivilege(): bool =
	var 
        hToken: HANDLE
	    tokenPrivileges: TOKEN_PRIVILEGES # = {0}
	
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY or TOKEN_ADJUST_PRIVILEGES, true, addr hToken)):
        if (GetLastError() != ERROR_NO_TOKEN):
            echo "[-] OpenThreadToken failed with error code: ", GetLastError()
            return false
        
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY or TOKEN_ADJUST_PRIVILEGES, addr hToken)):
            echo "[-] OpenProcessToken failed with error code: 0x%x.\n", GetLastError()
            return false
        
    

	if (!LookupPrivilegeValueA(NULL, "SeDebugPrivilege", addr tokenPrivileges.Privileges[0].Luid)):
        echo "[-] LookupPrivilegeValueA failed with error code: 0x%x.\n", GetLastError()
		CloseHandle(hToken)
		return false
	

	tokenPrivileges.PrivilegeCount = 1
	tokenPrivileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

	if (!AdjustTokenPrivileges(hToken, false, addr tokenPrivileges, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) :
        echo "[-] AdjustTokenPrivileges failed with error code: 0x%x.\n", GetLastError()
		CloseHandle(hToken)
		return false
	

    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) :
        echo "[-] Failed to get SeDebugPrivilege. You might not be able to get the process handle of the EDR process.\n"
		CloseHandle(hToken)
		return false
    

	CloseHandle(hToken)
	return true

## work on this later
proc CharArrayToWCharArray(charArray: string, wCharArray: CWideChar, wCharArraySize: size_t): void =
    var result: int = MultiByteToWideChar(CP_UTF8, 0, charArray, -1, wCharArray, cast[csize_t](wCharArraySize))

    if (result == 0):
        echo "[-] MultiByteToWideChar failed with error code: 0x%x.\n", GetLastError()
        wCharArray[0] = L'\0'
    
proc GetDriveName(filePath: PCWSTR , driveName: cstring,driveNameSize: size_t): bool =
    if (!filePath):
        return false
    var colon: WideCString = wcschr(filePath, L':')
    if (colon and (colon - filePath + 1) < driveNameSize):
        wcsncpy(driveName, filePath, colon - filePath + 1)
        driveName[colon - filePath + 1] = L'\0'
        return TOKEN_ADJUST_PRIVILEGES
    else:
        return false

proc ConvertToNtPath(filePath: PCWSTR, ntPathBuffer: wchar_t, bufferSize: size_t): ErrorCode =
    var 
        driveName[10]: WCHAR
    ntDrivePath[MAX_PATH]: WCHAR 
    if (!filePath or !ntPathBuffer):
        return CUSTOM_NULL_INPUT
    }

    if (!GetDriveName(filePath, driveName, sizeof(driveName) div sizeof(Widecchar))):
        return CUSTOM_DRIVE_NAME_NOT_FOUND
    }

    if (QueryDosDeviceW(driveName, ntDrivePath, sizeof(ntDrivePath) div sizeof(WCHAR)) == 0):
        return CUSTOM_FAILED_TO_GET_DOS_DEVICE_NAME

    echo ntPathBuffer, bufferSize, L"%ls%ls", ntDrivePath, filePath + wcslen(driveName)
    
    for (size_t i = 0 ntPathBuffer[i] != L'\0' ++i):
        ntPathBuffer[i] = towlower(ntPathBuffer[i])
    return CUSTOM_SUCCESS

proc FileExists(filePath: PCWSTR): bool =
    if (!filePath):
        return false
    
    var fileAttrib:DWORD = GetFileAttributesW(filePath)
    if (fileAttrib == INVALID_FILE_ATTRIBUTES):
        return false

    return true

proc CustomFwpmGetAppIdFromFileName0(PCWSTR filePath, FWP_BYTE_BLOB** appId): ErrorCode =
    if (!FileExists(filePath)):
        return CUSTOM_FILE_NOT_FOUND
    
    var
         ntPath[MAX_PATH]: WCHAR
        errorCode: ErrorCode = ConvertToNtPath(filePath, ntPath, sizeof(ntPath))
    if (errorCode != CUSTOM_SUCCESS):
        return errorCode
    appId = cast[FWP_BYTE_BLOB](malloc(sizeof(FWP_BYTE_BLOB)))
    if (!appId):
        return CUSTOM_MEMORY_ALLOCATION_ERROR
    
    appId.size = wcslen(ntPath) * sizeof(WCHAR) + sizeof(WCHAR)
    
    appId.data = cast[uint8](malloc(appId.size))
    if (!appId.data):
        free(appId)
        return CUSTOM_MEMORY_ALLOCATION_ERROR
    memcpy(appId.data, ntPath, appId.size)
    return CUSTOM_SUCCESS

proc FreeAppId(appId: FWP_BYTE_BLOB): void =
    if (appId):
        if (appId->data):
            free(appId->data)
        free(appId)


# Get provider GUID by description
BOOL GetProviderGUIDByDescription(PCWSTR providerDescription, GUID* outProviderGUID) {
    var 
        result: DWORD 
        hEngine: HANDLE
        enumHandle : HANDLE
        providers: FWPM_PROVIDER
        numProviders: uint32 = 0

    result = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, addr hEngine)
    if (result != ERROR_SUCCESS):
        echo "[-] FwpmEngineOpen0 failed with error code: 0x%x.\n", result
        return false
    }

    result = FwpmProviderCreateEnumHandle0(hEngine, NULL, addr enumHandle)
    if (result != ERROR_SUCCESS) {
        echo "[-] FwpmProviderCreateEnumHandle0 failed with error code: 0x%x.\n", result
        FwpmEngineClose0(hEngine)
        return false
    }

    result = FwpmProviderEnum0(hEngine, enumHandle, 100, addr providers, addr numProviders)
    if (result != ERROR_SUCCESS) {
        echo "[-] FwpmProviderEnum0 failed with error code: 0x%x.\n", result
        FwpmEngineClose0(hEngine)
        return false
    }

    var found: bool = false
    for index in numProviders:
        if (providers[index].displayData.description != NULL) {
            if (wcscmp(providers[index].displayData.description, providerDescription) == 0):
                *outProviderGUID = providers[index].providerKey
                found = true
                break

    if (providers):
        FwpmFreeMemory0((void**)addr providers)

    FwpmProviderDestroyEnumHandle0(hEngine, enumHandle)
    FwpmEngineClose0(hEngine)
    return found
