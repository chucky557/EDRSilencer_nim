import winim/com #inc/[fwpmu, tlhelp32]


const FWPM_CONDITION_ALE_APP_ID: GUID = GUID(
   Data1: 0xd78e1e87'i32,
   Data2: 0x8644'u16,
   Data3: 0x4ea5'u16,
   Data4: [0x94'u8, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71]
)


const FWPM_LAYER_ALE_AUTH_CONNECT_V4: GUID = GUID(
   Data1: 0xc38d57d1'i32,
   Data2: 0x05a7'u16,
   Data3: 0x4c33'u16,
   Data4: [0x90'u8, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82]
)

# 4a72393b-319f-44bc-84c3-ba54dcb3b6b4

const FWPM_LAYER_ALE_AUTH_CONNECT_V6: GUID = GUID(
   Data1: 0x4a72393b'i32,
   Data2: 0x319f'u16,
   Data3: 0x44bc'u16,
   Data4: [0x84'u8, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4]
)

type ErrorCode* = enum
   CUSTOM_SUCCESS = cast[cint](0),
   CUSTOM_FILE_NOT_FOUND = 0x1,
   CUSTOM_MEMORY_ALLOCATION_ERROR = 0x2,
   CUSTOM_NULL_INPUT = 0x3,
   CUSTOM_DRIVE_NAME_NOT_FOUND = 0x4,
   CUSTOM_FAILED_TO_GET_DOS_DEVICE_NAME = 0x5

const FWPM_FILTER_FLAG_PERSISTENT   = 0x00000001
const FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001

CheckProcessIntegrityLevel() {.importc.}#: BOOL
EnableSeDebugPrivilege(){.importc.}#: BOOL

CharArrayToWCharArray(const charArray[]: cchar,wCharArray[]:  WCHAR ,wCharArraySize: csize_t){.importc.}#: void
GetDriveName(fileName: PCWSTR ,driveName: ptr wchar_t, driveNameSize: csize_t){.importc.}#: BOOL